"""Bounded same-origin public HTML crawler. Never submits forms or runs scripts."""
from collections import Counter, deque
from html.parser import HTMLParser
import re
import http.client
import time
from urllib.parse import urljoin, urlsplit, unquote
from .scanner import assess, fetch, normalize, redact, ScanError

MAX_DISCOVERED = 1000
MAX_REQUESTS = 75
CRAWL_SECONDS = 60
ACTION = re.compile(r'(?:^|[/_.-])(logout|logoff|signout|delete|remove|unsubscribe|checkout|purchase|reset|activate|confirm)(?:$|[/_.-])', re.I)
ASSET = re.compile(r'\.(?:pdf|zip|gz|tar|exe|dmg|apk|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|webp|ico|mp[34]|wav|woff2?|ttf|css|js|json|xml|csv)(?:$)', re.I)

class Inventory(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.links_truncated = False
        self.assets = Counter()
        self.scripts = []
        self.inline_scripts = []
        self.inline_buffer = None
        self.inline_line = 1
        self.forms = 0
        self.password_fields = 0
        self.title = ''
        self.in_title = False
        self.base = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'title': self.in_title = True
        if tag == 'script' and not attrs.get('src') and attrs.get('type','').lower() in ('','module','text/javascript','application/javascript'):
            self.inline_buffer = ''
            self.inline_line = self.getpos()[0]
        if tag == 'base' and self.base is None: self.base = attrs.get('href')
        if tag == 'a' and attrs.get('href'):
            if len(self.links) < MAX_DISCOVERED:
                self.links.append(attrs['href'])
            else:
                self.links_truncated = True
        if tag == 'script' and attrs.get('src') and len(self.scripts) < 20:
            self.scripts.append(attrs['src'])
        if tag in ('script','img','iframe','video','audio'):
            self.assets[tag] += 1
        if tag == 'form': self.forms += 1
        if tag == 'input' and attrs.get('type','').lower() == 'password': self.password_fields += 1
    def handle_endtag(self, tag):
        if tag == 'title': self.in_title = False
        if tag == 'script' and self.inline_buffer is not None:
            if len(self.inline_scripts)<20 and self.inline_buffer.strip():
                self.inline_scripts.append((self.inline_line,self.inline_buffer))
            self.inline_buffer = None
    def handle_data(self, data):
        if self.in_title: self.title = (self.title + data)[:160]
        if self.inline_buffer is not None:
            if not self.inline_buffer: self.inline_line = self.getpos()[0]
            self.inline_buffer += data

def candidate(raw, base, origin):
    """Return eligible same-origin page links with explicit reasons for exclusions."""
    try:
        value = normalize(urljoin(base, raw))
        p = urlsplit(value)
        if (p.scheme,p.netloc) != origin:
            return None, 'External host or different scheme'
        if p.query:
            return None, 'Query URL (not followed automatically)'
        path = unquote(p.path)
        if ACTION.search(path): return None, 'Potential state-changing route'
        if ASSET.search(path): return None, 'Non-page asset or document'
        if len(value) > 2048: return None, 'URL too long'
        return value, None
    except (ValueError, UnicodeError):
        return None, 'Unsupported or malformed URL'

def crawl(raw, max_pages=25, fetcher=fetch, pause=0.15):
    """Collect bounded page and script evidence without submitting forms or executing code."""
    if not 1 <= max_pages <= 50: raise ScanError('Choose between 1 and 50 pages.')
    seed = normalize(raw)
    origin = (urlsplit(seed).scheme, urlsplit(seed).netloc)
    started = time.monotonic()
    deadline = started + CRAWL_SECONDS
    queue = deque([seed])
    discovered = {seed}
    responses = {}
    pages = []
    findings, checks, redirects, coverage, notes = [], [], [], [], []
    skipped = []
    skipped_counts = Counter()
    request_count = 0
    script_queue = {}
    script_reports = []
    public_components = []
    from .source_audit import analyze_sources
    def code_findings(url, content, page_urls, line_offset=0):
        review = analyze_sources([{'name':'public-script.js','content':content}])
        output=[]
        for item in review['findings']:
            item.update(file=url, line=item['line']+line_offset, location=f"{url}:{item['line']+line_offset}", affected_pages=page_urls, source='Public JavaScript pattern analysis')
            output.append(item)
        return output
    discovery_capped = False
    completed_targets = set()
    def skip(raw_url, reason):
        skipped_counts[reason] += 1
        if len(skipped) < 100:
            try: shown = redact(normalize(raw_url))
            except ValueError: shown = '(unsupported URL)'
            skipped.append({'url': shown, 'reason': reason})
    def bounded_fetch(url, page_deadline, asset=False):
        nonlocal request_count
        # Redirects are subject to the same route and network boundaries as links.
        if url != seed:
            accepted, reason = candidate(url, seed, origin)
            if not accepted and not (asset and reason == 'Non-page asset or document'):
                raise ScanError('Redirect skipped: ' + reason)
        if url in responses: return responses[url]
        if request_count >= MAX_REQUESTS: raise ScanError('Crawl request limit reached.')
        if time.monotonic() >= deadline: raise ScanError('Crawl time budget reached.')
        if request_count and pause: time.sleep(min(pause,max(0,deadline-time.monotonic())))
        request_count += 1
        page = fetcher(url,min(deadline,page_deadline))
        responses[url] = page
        return page
    while queue and len(pages) < max_pages and request_count < MAX_REQUESTS and time.monotonic() < deadline:
        target = queue.popleft()
        if target in completed_targets: continue
        result = assess(target,'assessment',bounded_fetch)
        final_url = result['redirects'][-1]['url'] if result['redirects'] else redact(target)
        # Find the raw response without using a redacted URL as a request target.
        final_page = next((p for u,p in reversed(list(responses.items())) if redact(u) == final_url), None)
        if final_page and final_page.url in completed_targets:
            continue
        completed_targets.add(target)
        if final_page: completed_targets.add(final_page.url)
        inventory = Inventory()
        if final_page and final_page.html_inspected and 200 <= final_page.status < 300:
            inventory.feed(final_page.body)
            if inventory.links_truncated: discovery_capped = True
        pages.append({'url':redact(target),'final_url':final_url,'status':final_page.status if final_page else None,'completion':result['completion'],'title':inventory.title.strip(),'finding_count':len(result['findings']),'links_found':len(inventory.links),'forms':inventory.forms,'password_fields':inventory.password_fields,'assets':dict(inventory.assets),'html_inspected':bool(final_page and final_page.html_inspected),'notes':[n for n in result['limitations'] if 'No exploitation' not in n]})
        findings.extend(dict(f,location=f.get('location',final_url)) for f in result['findings'])
        for line,code in inventory.inline_scripts:
            items = code_findings(final_url,code,[final_url],line-1)
            findings.extend(items)
            pages[-1]['finding_count'] += len(items)
            checks.append({'name':'Inline JavaScript code patterns','status':'Potential weakness' if items else 'No rule match — not cleared','detail':f'Inline script starting at HTML line {line}; scripts were not executed.','location':final_url})
        if inventory.inline_scripts: coverage.append('Inline JavaScript code patterns')
        checks.extend(dict(c,location=final_url) for c in result['checks'])
        redirects.extend(result['redirects'])
        coverage.extend(result['coverage'])
        for note in result['limitations']:
            if 'No exploitation' not in note and 'Link mode' not in note: notes.append(note)
        base = final_page.url if final_page else target
        if inventory.base:
            base = urljoin(base,inventory.base)
        for script in inventory.scripts:
            try:
                script_url = normalize(urljoin(base,script))
                p = urlsplit(script_url)
                if (p.scheme,p.netloc) != origin or p.query or ACTION.search(unquote(p.path)):
                    skip(script_url,'External or restricted script reference')
                elif script_url in script_queue or len(script_queue) < 10:
                    script_queue.setdefault(script_url,[]).append(final_url)
                elif script_url not in script_queue:
                    skip(script_url,'Script inspection limit (10 files)')
            except ValueError:
                skip(script,'Malformed script reference')
        for link in inventory.links:
            absolute = urljoin(base,link)
            accepted, reason = candidate(link,base,origin)
            if not accepted:
                skip(absolute,reason)
                continue
            if accepted in discovered or accepted in completed_targets: continue
            if len(discovered) >= MAX_DISCOVERED:
                discovery_capped = True
                break
            discovered.add(accepted)
            queue.append(accepted)
    script_pending = deque(script_queue)
    script_seen = set()
    while script_pending:
        script_url = script_pending.popleft()
        if script_url in script_seen: continue
        script_seen.add(script_url)
        referring_pages = script_queue[script_url]
        record = {'url':redact(script_url),'pages':referring_pages,'status':'Skipped','detail':'Crawl time or request budget exhausted.','observations':[]}
        if request_count < MAX_REQUESTS and time.monotonic() < deadline:
            try:
                script = bounded_fetch(script_url,deadline,asset=True)
                if not 200 <= script.status < 300:
                    record['detail'] = 'Script returned HTTP ' + str(script.status) + '; redirects are not followed for assets.'
                elif not any(kind in script.content_type for kind in ('javascript','ecmascript','text/plain')) or not script.body:
                    record['detail'] = 'No supported uncompressed JavaScript text was available.'
                else:
                    record['status'] = 'Partial' if script.truncated else 'Inspected'
                    record['detail'] = 'Static text inspection only; script not executed.' + (' First 512 KiB only.' if script.truncated else '')
                    for package,pattern in [('jquery',r'jQuery\s+v(\d+\.\d+\.\d+)'),('lodash',r'lodash(?:\.js)?\s+(?:v)?(\d+\.\d+\.\d+)')]:
                        banner=re.search(pattern,script.body[:4000],re.I)
                        if banner:
                            public_components.append({'name':package,'version':banner[1],'ecosystem':'npm','location':redact(script_url),'confidence':'Declared script banner; not independently verified deployment'})
                    items = code_findings(redact(script_url),script.body,referring_pages)
                    findings.extend(items)
                    record['potential_weaknesses'] = len(items)
                    for page_record in pages:
                        if page_record['final_url'] in referring_pages:
                            page_record['finding_count'] += len(items)
                    # Literal module references only. Never evaluate JavaScript or guess routes.
                    module_pattern = r'''\b(?:import|export)\s*(?:[^;\n]{0,300}?\bfrom\s*)?["']([^"'\\]{1,2048})["']|\bimport\s*\(\s*["']([^"'\\]{1,2048})["']'''
                    for match in list(re.finditer(module_pattern,script.body))[:100]:
                        ref = match[1] or match[2]
                        if not ref.startswith(('./','../','/','https://','http://')): continue
                        try:
                            module_url=normalize(urljoin(script_url,ref))
                            parsed=urlsplit(module_url)
                            if (parsed.scheme,parsed.netloc)!=origin or parsed.query or ACTION.search(unquote(parsed.path)):
                                skip(module_url,'External or restricted module reference')
                            elif module_url not in script_queue:
                                if len(script_queue)<10:
                                    script_queue[module_url]=list(referring_pages)
                                    script_pending.append(module_url)
                                else: skip(module_url,'Script inspection limit (10 files)')
                            else:
                                for referrer in referring_pages:
                                    if referrer not in script_queue[module_url]: script_queue[module_url].append(referrer)
                        except ValueError: skip(ref,'Malformed module reference')
                    patterns = [
                        ('Dynamic code evaluation', r'\b(?:eval|Function)\s*\(', 'Avoid evaluating untrusted strings as code; use structured data and fixed functions.'),
                        ('HTML-writing browser APIs', r'\.innerHTML\s*=|\.outerHTML\s*=|\binsertAdjacentHTML\s*\(', 'Ensure untrusted content cannot reach HTML-writing APIs; use textContent or a vetted sanitizer where needed.'),
                    ]
                    for name, pattern, prevention in patterns:
                        matches = list(re.finditer(pattern,script.body))
                        if matches:
                            observation = {'name':name,'count':len(matches),'lines':list(dict.fromkeys(script.body.count('\n',0,m.start())+1 for m in matches[:20])),'prevention':prevention,'confidence':'Heuristic — not a confirmed vulnerability'}
                            record['observations'].append(observation)
                    checks.append({'name':'JavaScript static inspection','status':'Completed','detail':record['detail'] + ' API matches do not establish exploitable XSS; bundled framework code can match.','location':redact(script_url)})
                    coverage.extend(['Linked same-origin JavaScript text','Public JavaScript code patterns'])
            except (OSError,ValueError,http.client.HTTPException):
                record['detail'] = 'Script could not be inspected: timeout, blocked destination or connection error.'
        script_reports.append(record)
    pending = [u for u in queue if u not in completed_targets]
    limited = bool(pending or discovery_capped)
    if pending:
        limit = 'Page limit' if len(pages) >= max_pages else 'Request limit' if request_count >= MAX_REQUESTS else 'Time budget'
        notes.append(f'{limit} reached; {len(pending)} discovered page(s) remain unscanned.')
    if discovery_capped: notes.append('Link discovery limit reached; additional links were not queued.')
    for url in pending[:100]: skip(url,'Discovered but not scanned within limits')
    complete = bool(pages) and all(p['completion']=='complete' for p in pages) and not limited and all(s['status']=='Inspected' for s in script_reports)
    from .automatic import UNSUPPORTED
    notes.extend(['Only linked public HTML pages on the exact starting origin are discoverable. This is not a complete site or source-code audit.', 'Login-only pages, JavaScript-rendered routes, unlinked pages, query URLs, action routes, downloadable documents and non-script asset contents are not crawled.', 'No form submissions, exploit payloads, login attempts or JavaScript execution are performed. Up to 10 linked or literally imported same-origin JavaScript files and inline scripts are inspected as text. Other resource contents are not inspected; no malware engine is connected.'])
    return {'target':redact(seed),'mode':'assessment','completion':'complete' if complete else 'partial' if pages and any(p['completion']!='incomplete' for p in pages) else 'incomplete','verdict':'Public-page crawl completed' if complete else 'Partial website assessment','safety':'Only discovered public pages were assessed; whole-site security is not established.','findings':findings,'checks':checks,'not_tested':UNSUPPORTED,'coverage':list(dict.fromkeys(coverage)),'limitations':list(dict.fromkeys(notes)),'redirects':list({(r['url'],r['status']):r for r in redirects}.values()),'elapsed_ms':round((time.monotonic()-started)*1000),'pages':pages,'scripts':script_reports,'component_inventory':public_components,'crawl':{'max_pages':max_pages,'pages_scanned':len(pages),'pages_discovered':len(discovered),'requests':request_count,'pending':len(pending),'discovery_capped':discovery_capped,'skipped_counts':dict(skipped_counts),'skipped_examples':skipped,'time_budget_seconds':CRAWL_SECONDS}}
