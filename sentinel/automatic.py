"""Automatic checks against the retrieved response, without exploit requests."""
import re
from urllib.parse import urljoin, urlsplit
from .scanner import Markup, finding, redact

UNSUPPORTED = ['XSS execution', 'SQL injection', 'Broken access control / IDOR', 'Authentication bypass', 'CSRF exploitability', 'SSRF', 'Command / template injection', 'Path traversal / file inclusion', 'Unsafe upload execution', 'Component CVE verification', 'Business logic abuse', 'Phishing / malware / scam reputation']

def additional_checks(page):
    headers = {k.lower(): v for k,v in page.headers}
    findings = []
    checks = []
    def check(name, detected, evidence, fix, severity='low'):
        checks.append({'name':name,'status':'Finding' if detected else 'No signal observed','detail':evidence if detected else 'No matching signal in this response; this is not proof of absence.'})
        if detected:
            f = finding(name, severity, evidence, fix, 'Automatically evaluated the retrieved response; no exploit requests were sent.')
            f['location'] = redact(page.url)
            findings.append(f)
    csp = headers.get('content-security-policy','')
    directives = {parts[0]: parts[1:] for item in csp.split(';') if (parts := item.strip().lower().split())}
    scripts = directives.get('script-src',directives.get('default-src',[]))
    check('CSP permits unsafe script evaluation', "'unsafe-eval'" in scripts, "The effective script directive contains 'unsafe-eval'.", 'Remove unsafe-eval and refactor dynamic code evaluation.')
    check('CSP permits broad script sources', '*' in scripts or 'https:' in scripts or 'http:' in scripts, 'The effective script directive permits a wildcard or an entire URL scheme.', 'Restrict script origins and use nonces or hashes where appropriate.')
    check('Unexpected MIME sniffing policy', 'x-content-type-options' in headers and headers['x-content-type-options'].strip().lower() != 'nosniff', 'X-Content-Type-Options is present but not set to nosniff.', 'Set X-Content-Type-Options: nosniff.')
    hsts = headers.get('strict-transport-security','')
    check('HSTS is explicitly disabled', bool(re.search(r'(?:^|;)\s*max-age\s*=\s*0(?:\s*;|\s*$)',hsts,re.I)), 'Strict-Transport-Security has max-age=0.', 'Use a positive HSTS max-age after verifying HTTPS coverage.')
    check('CORS allows every origin', headers.get('access-control-allow-origin','').strip() == '*', 'Access-Control-Allow-Origin is *. Public APIs may intentionally allow this; no private-data access was confirmed.', 'Use an explicit origin allowlist for private resources; document public endpoints.', 'info')
    check('Technology version exposed in headers', any(re.search(r'\d+\.\d+',headers.get(k,'')) for k in ['server','x-powered-by']), 'A Server or X-Powered-By header includes a version number. No CVE match was performed.', 'Minimize unnecessary version banners and keep dependencies patched.', 'info')
    debug = bool(re.search(r'Traceback \(most recent call last\):|Microsoft OLE DB Provider for SQL Server|You have an error in your SQL syntax|django\.views\.debug|Werkzeug Debugger',page.body,re.I))
    check('Possible debug or database error disclosure', debug, 'The HTML matches a known traceback, debugger or SQL error signature. Documentation pages can produce false positives; raw content is omitted.', 'Disable production debug output and return generic errors; keep diagnostic details in protected logs.', 'medium')
    parser = Markup()
    parser.feed(page.body)
    cross = []
    for form in parser.forms:
        action = urljoin(page.url,form.get('action',''))
        try:
            if urlsplit(action).hostname and urlsplit(action).hostname != urlsplit(page.url).hostname:
                cross.append(action)
        except ValueError:
            continue
    check('Form submits to another hostname', bool(cross), f'{len(cross)} form action(s) point to a different hostname. This may be intentional; no form was submitted.', 'Verify external form processors and use trusted HTTPS destinations.', 'info')
    for item in checks:
        if item['name'].startswith('CSP permits') and not csp:
            item.update(status='Not applicable', detail='CSP is absent; its absence is reported as a separate finding.')
        if item['name'] in ('Possible debug or database error disclosure', 'Form submits to another hostname') and not page.html_inspected:
            item.update(status='Skipped', detail='An uncompressed HTML body was not available.')
    return findings, checks
