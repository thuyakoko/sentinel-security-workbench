import unittest
from unittest.mock import patch
from sentinel.scanner import Page
from sentinel.crawler import crawl, candidate

class CrawlTests(unittest.TestCase):
    def fixture(self, pages):
        calls=[]
        def fetch(url, deadline):
            calls.append(url)
            value=pages[url]
            if isinstance(value,Exception): raise value
            return value if isinstance(value,Page) else Page(url,200,[],value)
        return calls,fetch
    def test_follows_pages_deduplicates_and_inventories_content(self):
        calls,fetch=self.fixture({'https://example.com/':'<title>Home</title><a href="/about">A</a><a href="/about#section">A</a><a href="#top">Top</a>', 'https://example.com/about':'<title>About</title><a href="/">Home</a><form><input type="password"></form><img src="x.png"><script src="x.js"></script>', 'https://example.com/x.js':Page('https://example.com/x.js',200,[], 'console.log(1)',content_type='text/javascript',html_inspected=False)})
        result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(calls,['https://example.com/','https://example.com/about','https://example.com/x.js'])
        self.assertEqual(result['crawl']['pages_scanned'],2)
        self.assertEqual(result['pages'][1]['forms'],1)
        self.assertEqual(result['pages'][1]['password_fields'],1)
        self.assertEqual(result['pages'][1]['assets'],{'img':1,'script':1})
        self.assertEqual({f['location'] for f in result['findings']},set(calls[:2]))
    def test_external_assets_queries_and_actions_not_fetched(self):
        calls,fetch=self.fixture({'https://example.com/':'<a href="https://other.example/">x</a><a href="/logout">x</a><a href="/a?token=UNIQUE_SECRET_97">x</a><a href="/file.pdf">x</a>'})
        result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),1)
        self.assertEqual(sum(result['crawl']['skipped_counts'].values()),4)
        self.assertNotIn('UNIQUE_SECRET_97',str(result))
    def test_limit_returns_partial_and_pending(self):
        calls,fetch=self.fixture({'https://example.com/':'<a href="/a">A</a><a href="/b">B</a>','https://example.com/a':'<h1>A</h1>'})
        result=crawl('https://example.com/',2,fetch,0)
        self.assertEqual(len(calls),2)
        self.assertEqual(result['completion'],'partial')
        self.assertEqual(result['crawl']['pending'],1)
    def test_blocked_redirect_not_followed(self):
        calls,fetch=self.fixture({'https://example.com/':Page('https://example.com/',302,[('Location','/logout')],'')})
        result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),1)
        self.assertEqual(result['pages'][0]['completion'],'incomplete')
    def test_redirect_target_is_not_fetched_twice(self):
        calls,fetch=self.fixture({'https://example.com/':'<a href="/old">old</a><a href="/new">new</a>', 'https://example.com/old':Page('https://example.com/old',302,[('Location','/new')],''),'https://example.com/new':'<h1>New</h1>'})
        result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(calls.count('https://example.com/new'),1)
        self.assertEqual(len(result['pages']),2)
    def test_one_page_failure_does_not_abort_others(self):
        calls,fetch=self.fixture({'https://example.com/':'<a href="/a">A</a><a href="/b">B</a>','https://example.com/a':OSError('failure'),'https://example.com/b':'<h1>B</h1>'})
        result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),3)
        self.assertEqual(result['completion'],'partial')
        self.assertEqual(result['pages'][1]['status'],None)
    def test_respects_base_href_without_cross_origin_fetch(self):
        calls,fetch=self.fixture({'https://example.com/':'<base href="https://external.example/"><a href="/page">page</a>'})
        result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),1)
        self.assertTrue(result['crawl']['skipped_counts'])
    def test_nonhtml_does_not_create_links(self):
        calls,fetch=self.fixture({'https://example.com/':Page('https://example.com/',200,[], '<a href="/x">x</a>',html_inspected=False)})
        result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),1)
        self.assertEqual(result['pages'][0]['links_found'],0)
    def test_request_budget(self):
        calls,fetch=self.fixture({'https://example.com/':'<a href="/a">A</a>'})
        with patch('sentinel.crawler.MAX_REQUESTS',1): result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),1)
        self.assertEqual(result['crawl']['pending'],1)
    def test_time_budget_stops_requests(self):
        calls,fetch=self.fixture({})
        with patch('sentinel.crawler.CRAWL_SECONDS',0): result=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(calls,[])
        self.assertEqual(result['completion'],'incomplete')
    def test_script_patterns_are_observations_not_exploits(self):
        calls,fetch=self.fixture({'https://example.com/':'<script src="/bundle.js"></script>', 'https://example.com/bundle.js':Page('https://example.com/bundle.js',200,[], 'node.innerHTML = value; eval(value)',html_inspected=False,content_type='text/javascript')})
        r=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(r['scripts'][0]['observations']),2)
        self.assertEqual(len(r['findings']),6)
        self.assertEqual(r['findings'][-1]['category'],'XSS')
        self.assertIn('data flow not verified',r['findings'][-1]['confidence'])
        self.assertIn('not a confirmed',r['scripts'][0]['observations'][0]['confidence'])
    def test_inline_code_reports_html_line_and_page(self):
        calls,fetch=self.fixture({'https://example.com/':'<html>\n<script>\nnode.innerHTML = userInput;\n</script></html>'})
        r=crawl('https://example.com/',25,fetch,0)
        f=next(f for f in r['findings'] if f.get('source'))
        self.assertEqual(f['line'],3)
        self.assertEqual(f['location'],'https://example.com/:3')
        self.assertEqual(f['affected_pages'],['https://example.com/'])
    def test_literal_modules_discovered_once(self):
        calls,fetch=self.fixture({'https://example.com/':'<script src="/entry.js"></script>',
          'https://example.com/entry.js':Page('https://example.com/entry.js',200,[], 'import{a}from"./part.js"; import("./part.js");',html_inspected=False,content_type='text/javascript'),
          'https://example.com/part.js':Page('https://example.com/part.js',200,[], 'node.innerHTML = value;',html_inspected=False,content_type='text/javascript')})
        r=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(calls.count('https://example.com/part.js'),1)
        self.assertEqual(len(r['scripts']),2)
        self.assertTrue(any(f.get('location')=='https://example.com/part.js:1' for f in r['findings']))
    def test_version_banner_inventory_without_guessing(self):
        calls,fetch=self.fixture({'https://example.com/':'<script src="/entry.js"></script>',
          'https://example.com/entry.js':Page('https://example.com/entry.js',200,[], '/*! jQuery v3.3.1 */',html_inspected=False,content_type='text/javascript')})
        r=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(r['component_inventory'][0]['version'],'3.3.1')
        self.assertEqual(r['component_inventory'][0]['name'],'jquery')
    def test_external_module_never_fetched(self):
        calls,fetch=self.fixture({'https://example.com/':'<script src="/entry.js"></script>',
          'https://example.com/entry.js':Page('https://example.com/entry.js',200,[], 'import "https://external.example/module.js";',html_inspected=False,content_type='text/javascript')})
        r=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),2)
        self.assertIn('External or restricted module reference',r['crawl']['skipped_counts'])
    def test_external_scripts_are_not_fetched(self):
        calls,fetch=self.fixture({'https://example.com/':'<script src="https://external.example/bundle.js"></script>'})
        r=crawl('https://example.com/',25,fetch,0)
        self.assertEqual(len(calls),1)
        self.assertEqual(r['scripts'],[])
    def test_encoded_action_and_downgrade(self):
        for path in ['/log%6fut','http://example.com/page']:
            accepted,reason=candidate(path,'https://example.com/',('https','example.com'))
            self.assertIsNone(accepted)

if __name__=='__main__': unittest.main()
