import json
import unittest
from unittest.mock import patch
import httpx
from fastapi.testclient import TestClient
from sentinel.app import app
from sentinel.source_audit import analyze_sources, dependencies
from sentinel.intelligence import osv_lookup, reputation_lookup

SAMPLE='''
@csrf_exempt
def handler(user_id, url, template, upload):
    user = User.query.get(user_id)
    price = request.json['price']
    cursor.execute(f"SELECT * FROM users WHERE id={user_id}")
    content = Markup(request.args['message'])
    page = render_template_string(template)
    data = requests.get(url)
    subprocess.run(url, shell=True)
    stream = open(request.args['path'])
    upload.save(upload.filename)
    token = jwt.decode(request.args['token'], options={'verify_signature': False})
'''
class SourceTests(unittest.TestCase):
    def test_all_python_categories_and_locations(self):
        r=analyze_sources([{'name':'test.py','content':SAMPLE}])
        self.assertEqual(len(r['findings']),11)
        self.assertEqual(len({f['category'] for f in r['findings']}),11)
        self.assertTrue(all(f['file']=='test.py' and f['line']>0 for f in r['findings']))
    def test_bound_sql_is_not_flagged(self):
        r=analyze_sources([{'name':'safe.py','content':'def handler(user_id):\n    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'}])
        self.assertEqual(r['findings'],[])
    def test_comments_do_not_create_python_findings(self):
        r=analyze_sources([{'name':'safe.py','content':'# cursor.execute(request.args["x"])\n"os.system(request.args)"'}])
        self.assertEqual(r['findings'],[])
    def test_syntax_error_is_skipped_not_clean(self):
        r=analyze_sources([{'name':'bad.py','content':'def x('}])
        self.assertFalse(r['files'])
        self.assertEqual(len(r['skipped']),1)
    def test_no_code_execution_or_literal_leak(self):
        r=analyze_sources([{'name':'untrusted.py','content':'raise Exception("NEVER_EXECUTE")\ndef f(url):\n    requests.get(url, headers={"Authorization":"UNIQUE_SECRET_VALUE"})'}])
        self.assertEqual(len(r['findings']),1)
        self.assertNotIn('UNIQUE_SECRET_VALUE',json.dumps(r))
    def test_js_weakness_and_scope(self):
        r=analyze_sources([{'name':'test.ts','content':'node.innerHTML = req.body.text;\nfetch(req.query.url);'}])
        self.assertEqual({f['category'] for f in r['findings']},{'XSS','SSRF'})
        self.assertTrue(all('data flow not verified' in f['confidence'] for f in r['findings']))
    def test_dependency_parsing_does_not_guess_ranges(self):
        packages,skips=dependencies([{'name':'requirements.txt','content':'Flask==0.12.0\nDjango>=4.0\n-r other.txt\n# comment'}])
        self.assertEqual(len(packages),1)
        self.assertEqual(packages[0]['version'],'0.12.0')
        self.assertEqual(len(skips),2)
    def test_lockfile_exact_transitive_versions(self):
        packages,skips=dependencies([{'name':'package-lock.json','content':json.dumps({'packages':{'node_modules/a':{'version':'1.2.3'},'node_modules/a/node_modules/b':{'version':'2.3.4'},'node_modules/@scope/c':{'version':'3.0.0'}}})}])
        self.assertEqual({p['name'] for p in packages},{'a','b','@scope/c'})
    def test_source_api_requires_auth_and_respects_consent(self):
        client=TestClient(app)
        token=client.get('/api/config').json()['token']
        payload={'files':[{'name':'test.py','content':SAMPLE}],'authorized':True}
        self.assertEqual(client.post('/api/source',json=payload).status_code,403)
        r=client.post('/api/source',headers={'X-Sentinel-Token':token},json=payload)
        self.assertEqual(r.status_code,200)
        self.assertEqual(len(r.json()['findings']),11)
        self.assertEqual(r.json()['dependency_result']['status'],'Not requested')
    def test_source_api_limits(self):
        client=TestClient(app)
        token=client.get('/api/config').json()['token']
        r=client.post('/api/source',headers={'X-Sentinel-Token':token},json={'files':[{'name':'x.py','content':'x'*100001}],'authorized':True})
        self.assertEqual(r.status_code,422)
    def test_reputation_consent(self):
        client=TestClient(app)
        token=client.get('/api/config').json()['token']
        self.assertEqual(client.post('/api/reputation',headers={'X-Sentinel-Token':token},json={'url':'https://example.com'}).status_code,400)

class IntelligenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_osv_matches_and_cve_alias(self):
        async def handler(request):
            if request.url.path.endswith('querybatch'):
                body=json.loads(request.content)
                self.assertEqual(body['queries'][0]['package']['name'],'Flask')
                return httpx.Response(200,json={'results':[{'vulns':[{'id':'TEST-1'}]}]})
            return httpx.Response(200,json={'aliases':['CVE-TEST-1'],'summary':'Fixture advisory'})
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        with patch('sentinel.intelligence.httpx.AsyncClient',return_value=client):
            r=await osv_lookup([{'name':'Flask','version':'0.12.0','ecosystem':'PyPI','location':'requirements.txt:1'}])
        self.assertEqual(r['status'],'Completed')
        self.assertEqual(r['matches'][0]['aliases'],['CVE-TEST-1'])
    async def test_osv_failure_is_unknown(self):
        client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r:httpx.Response(503)))
        with patch('sentinel.intelligence.httpx.AsyncClient',return_value=client):
            r=await osv_lookup([{'name':'Flask','version':'0.12.0','ecosystem':'PyPI'}])
        self.assertEqual(r['status'],'Unavailable')
    async def test_osv_pagination_is_partial(self):
        client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r:httpx.Response(200,json={'results':[{'next_page_token':'next'}]})))
        with patch('sentinel.intelligence.httpx.AsyncClient',return_value=client):
            r=await osv_lookup([{'name':'a','version':'1','ecosystem':'PyPI'}])
        self.assertEqual(r['status'],'Partial')
    async def test_vt_without_key_makes_no_request(self):
        with patch.dict('os.environ',{},clear=True), patch('sentinel.intelligence.httpx.AsyncClient') as client:
            r=await reputation_lookup('https://example.com')
            client.assert_not_called()
            self.assertEqual(r['status'],'Not configured')
    async def test_vt_unknown_does_not_submit_scan(self):
        def handler(request):
            self.assertEqual(request.method,'GET')
            return httpx.Response(404)
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        with patch.dict('os.environ',{'SENTINEL_VT_API_KEY':'fixture-key'}),patch('sentinel.intelligence.httpx.AsyncClient',return_value=client):
            r=await reputation_lookup('https://example.com')
        self.assertEqual(r['status'],'Unknown')
