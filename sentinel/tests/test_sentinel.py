import unittest
from unittest.mock import patch
import ssl
from fastapi.testclient import TestClient
from sentinel.app import app
from sentinel.scanner import normalize, redact, public_addresses, inspect, Page, assess, ScanError

class ScannerTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize('example.com'), 'https://example.com/')
        for url in ['file:///etc/passwd', 'https://user:password@example.com', 'https://example.com:22', 'https://example.com\\@localhost', 'https://example.com/\nfoo']:
            with self.subTest(url=url), self.assertRaises(ScanError): normalize(url)
    def test_query_redaction(self):
        self.assertNotIn('sensitivevalue', redact('https://example.com/?token=sensitivevalue&x=sensitivevalue'))
    def test_private_and_mixed_dns_blocked(self):
        for ips in [['127.0.0.1'], ['169.254.169.254'], ['::1'], ['10.0.0.1'], ['93.184.216.34', '192.168.1.1']]:
            records = [(2,1,6,'',(ip,443)) for ip in ips]
            with self.subTest(ips=ips), patch('sentinel.scanner.socket.getaddrinfo', return_value=records), self.assertRaises(ScanError): public_addresses('example.com',443)
    def test_link_mode_never_fetches(self):
        def no_fetch(*args): self.fail('Link mode contacted a website')
        result = assess('https://example.com/?token=secret', 'link', no_fetch)
        self.assertEqual(len(result['findings']), 1)
        self.assertNotIn('secret', result['target'])
    def test_cross_host_redirect_stops(self):
        calls = []
        def fake(url, deadline):
            calls.append(url)
            return Page(url,302,[('Location','http://127.0.0.1/private')],'')
        result = assess('https://example.com','assessment',fake)
        self.assertEqual(len(calls),1)
        self.assertIn('authorized hostname',result['findings'][0]['title'])
    def test_redirect_bound(self):
        calls = []
        def fake(url, deadline):
            calls.append(url)
            return Page(url,302,[('Location','/next')],'')
        result = assess('https://example.com','assessment',fake)
        self.assertEqual(len(calls),4)
        self.assertTrue(any('limit' in s for s in result['limitations']))
    def test_tls_failure_is_reported(self):
        def fake(*args): raise ssl.SSLCertVerificationError('bad cert')
        self.assertEqual(assess('https://example.com','assessment',fake)['findings'][0]['severity'],'high')
    def test_network_failure_is_not_safe(self):
        def fake(*args): raise OSError('private system detail')
        result=assess('https://example.com','assessment',fake)
        self.assertIn('not established',result['safety'])
        self.assertTrue(any('incomplete' in x for x in result['limitations']))
        self.assertNotIn('private system detail',str(result))
    def test_cookie_values_omitted_and_mixed_content(self):
        result=inspect(Page('https://example.com',200,[('Set-Cookie','session=private-cookie')],'<script src="http://example.com/a.js"></script>'))
        self.assertNotIn('private-cookie',str(result))
        self.assertTrue(any('HTTP resource' in f['title'] for f in result))
    def test_hardened_response(self):
        headers=[('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'"),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('Strict-Transport-Security','max-age=1000'),('Set-Cookie','session=x; Secure; HttpOnly; SameSite=Lax')]
        self.assertEqual(inspect(Page('https://example.com',200,headers,'')),[])

class APITests(unittest.TestCase):
    def setUp(self):
        self.client=TestClient(app)
        self.token=self.client.get('/api/config').json()['token']
    def test_home_and_security_headers(self):
        response=self.client.get('/')
        self.assertEqual(response.status_code,200)
        self.assertIn("frame-ancestors 'none'",response.headers['content-security-policy'])
    def test_token_required(self):
        self.assertEqual(self.client.post('/api/scan',json={'url':'example.com'}).status_code,403)
    def test_permission_required(self):
        self.assertEqual(self.client.post('/api/scan',headers={'X-Sentinel-Token':self.token},json={'url':'example.com','mode':'assessment'}).status_code,400)
    def test_scan(self):
        r=self.client.post('/api/scan',headers={'X-Sentinel-Token':self.token},json={'url':'example.com','mode':'link'})
        self.assertEqual(r.status_code,200)
        self.assertIn('checks',r.json())
        self.assertEqual(r.json()['completion'],'complete')
    def test_dns_rebinding_host_rejected(self):
        self.assertEqual(self.client.get('/',headers={'Host':'attacker.example'}).status_code,400)
    def test_invalid_mode(self):
        self.assertEqual(self.client.post('/api/scan',headers={'X-Sentinel-Token':self.token},json={'url':'example.com','mode':'exploit'}).status_code,422)

class AutomaticTests(unittest.TestCase):
    def test_csp_and_debug_detection(self):
        from sentinel.automatic import additional_checks
        f,c = additional_checks(Page('https://example.com',200,[('Content-Security-Policy',"script-src * 'unsafe-eval'"),('Access-Control-Allow-Origin','*')], 'Traceback (most recent call last):'))
        self.assertEqual(len(f),4)
        self.assertTrue(all(x['location']=='https://example.com' for x in f))
    def test_clean_response_has_no_extra_findings(self):
        from sentinel.automatic import additional_checks
        f,c = additional_checks(Page('https://example.com',200,[], '<h1>Hello</h1>'))
        self.assertEqual(f,[])
        self.assertEqual(len(c),8)
    def test_dns_failure_is_incomplete(self):
        import socket
        def fake(*args): raise socket.gaierror('private error')
        r=assess('https://example.com','assessment',fake)
        self.assertEqual(r['completion'],'incomplete')
        self.assertEqual(r['verdict'],'Assessment incomplete')
        self.assertIn('DNS lookup failed',r['checks'][-1]['detail'])
    def test_skipped_html_is_not_reported_as_completed(self):
        r=assess('https://example.com','assessment',lambda url, deadline: Page(url,200,[], '',html_inspected=False))
        self.assertEqual(r['completion'],'partial')
        self.assertNotIn('Static HTML configuration',r['coverage'])
        statuses={c['name']:c['status'] for c in r['checks']}
        self.assertEqual(statuses['Form transport'],'Skipped')
        self.assertEqual(statuses['Possible debug or database error disclosure'],'Skipped')
        self.assertEqual(statuses['Cookie attributes'],'Not applicable')
    def test_missing_csp_is_not_a_successful_directive_check(self):
        from sentinel.automatic import additional_checks
        _,checks=additional_checks(Page('https://example.com',200,[],''))
        self.assertTrue(all(c['status']=='Not applicable' for c in checks if c['name'].startswith('CSP permits')))
    def test_default_requires_authorization(self):
        client=TestClient(app)
        token=client.get('/api/config').json()['token']
        r=client.post('/api/scan',headers={'X-Sentinel-Token':token},json={'url':'example.com'})
        self.assertEqual(r.status_code,400)
    def test_error_response_is_partial(self):
        r=assess('https://example.com','assessment',lambda url, deadline: Page(url,403,[],''))
        self.assertEqual(r['completion'],'partial')

class WorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_hard_timeout_kills_worker(self):
        import asyncio
        from unittest.mock import AsyncMock, MagicMock
        from sentinel.app import run_scan
        from fastapi import HTTPException
        process=MagicMock()
        process.returncode=None
        process.communicate=AsyncMock(side_effect=asyncio.TimeoutError)
        process.wait=AsyncMock()
        with patch('sentinel.app.asyncio.create_subprocess_exec',new=AsyncMock(return_value=process)):
            with self.assertRaises(HTTPException) as raised: await run_scan('https://example.com','assessment')
        self.assertEqual(raised.exception.status_code,504)
        process.kill.assert_called_once()
        process.wait.assert_awaited_once()

if __name__ == '__main__': unittest.main()
