"""Bounded, non-executing inspection. No scripts, forms, or exploit payloads run."""
from __future__ import annotations
import http.client
import ipaddress
import socket
import ssl
import time
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit, urlunsplit, urljoin, parse_qsl, urlencode

MAX_BODY = 512 * 1024
REFERENCE = 'https://owasp.org/www-project-web-security-testing-guide/'

class ScanError(ValueError):
    pass

# Each worker may opt into one exact loopback origin, never arbitrary private networks.
from contextvars import ContextVar
from contextlib import contextmanager
LOCAL_ORIGIN = ContextVar('local_origin', default=None)

def origin(url):
    p = urlsplit(url)
    return (p.scheme, p.hostname, p.port or (443 if p.scheme == 'https' else 80))

@contextmanager
def local_target(raw):
    """Temporarily authorize one loopback origin; restore policy even after errors."""
    p = urlsplit(raw.strip())
    if p.scheme not in ('http', 'https') or p.hostname not in ('localhost', '127.0.0.1', '::1'):
        raise ScanError('Local testing requires localhost, 127.0.0.1 or [::1].')
    if p.port == 0:
        raise ScanError('Use a port between 1 and 65535.')
    token = LOCAL_ORIGIN.set(origin(raw.strip()))
    try:
        normalize(raw)
        yield
    finally:
        LOCAL_ORIGIN.reset(token)

def normalize(raw: str) -> str:
    """Validate HTTP URL syntax and enforce the active public or loopback scope."""
    raw = raw.strip()
    if any(ord(c) < 33 or ord(c) == 127 for c in raw) or '\\' in raw:
        raise ScanError('Use a URL without spaces, control characters or backslashes.')
    if '://' not in raw:
        raw = 'https://' + raw
    try:
        p = urlsplit(raw)
        if p.scheme not in ('http', 'https') or not p.hostname:
            raise ScanError('Only HTTP and HTTPS website URLs are supported.')
        if p.username is not None or p.password is not None:
            raise ScanError('Remove embedded usernames and passwords before checking this URL.')
        if LOCAL_ORIGIN.get() is not None and origin(raw) != LOCAL_ORIGIN.get():
            raise ScanError('Local testing stays on the exact selected scheme, hostname and port.')
        if LOCAL_ORIGIN.get() is None and p.port not in (None, 80 if p.scheme == 'http' else 443):
            raise ScanError('Only standard website ports 80 and 443 are supported.')
        host = p.hostname.encode('idna').decode('ascii').lower()
        authority = '[' + host + ']' if ':' in host else host
        if p.port is not None and p.port != (443 if p.scheme == 'https' else 80):
            authority += ':' + str(p.port)
        return urlunsplit((p.scheme, authority, p.path or '/', p.query, ''))
    except (ValueError, UnicodeError) as exc:
        raise ScanError(str(exc)) from None

def redact(url: str) -> str:
    p = urlsplit(url)
    # All query values are private, including fields whose names are unfamiliar.
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode([(k, '[redacted]') for k, _ in parse_qsl(p.query, keep_blank_values=True)]), ''))

def finding(title, severity, evidence, fix, test, category='Configuration'):
    return dict(title=title, severity=severity, evidence=evidence, remediation=fix, test=test, category=category, confidence='Observed', reference=REFERENCE)

def url_findings(url: str):
    p = urlsplit(url)
    out = []
    if p.scheme == 'http':
        out.append(finding('URL uses unencrypted HTTP', 'medium', 'The submitted URL starts with http://.', 'Use HTTPS and redirect HTTP to HTTPS; enable HSTS after validation.', 'Check the HTTPS version and HTTP redirect with browser developer tools.', 'Transport'))
    if 'xn--' in p.hostname:
        out.append(finding('Internationalized domain needs review', 'info', 'The hostname includes an IDNA/punycode label. This is not proof of phishing.', 'Verify the exact domain through an independently trusted channel.', 'Compare the decoded hostname with the organization’s published domain.', 'Link risk'))
    if len(p.hostname.split('.')) > 4:
        out.append(finding('Deeply nested hostname', 'info', 'The hostname contains more than four labels; a brand name in a subdomain does not establish ownership.', 'Verify the registered domain independently.', 'Read the hostname from right to left and compare with a trusted source.', 'Link risk'))
    keys = [k for k, _ in parse_qsl(p.query) if re.search(r'password|passwd|token|secret|api.?key|auth|email', k, re.I)]
    if keys:
        out.append(finding('Potential sensitive data in query parameters', 'medium', 'Sensitive-looking parameter names: ' + ', '.join(keys), 'Remove secrets from URLs; rotate real exposed credentials and use appropriate authorization headers.', 'Review URL handling and logs with the owner; values are redacted in this report.', 'Data exposure'))
    return out

@dataclass
class Page:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: str
    truncated: bool = False
    html_inspected: bool = True
    content_type: str = "text/html"

class Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.mixed = 0
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form':
            self.forms.append(a)
        if tag in ('script', 'img', 'iframe', 'link') and (a.get('src', a.get('href', ''))).startswith('http://'):
            self.mixed += 1

def inspect(page: Page):
    headers = {k.lower(): v for k, v in page.headers}
    out = []
    checks = [('content-security-policy', 'Content Security Policy is absent', 'Deploy a tested Content-Security-Policy that limits scripts and framing.'), ('x-content-type-options', 'MIME sniffing protection is absent', 'Set X-Content-Type-Options: nosniff.'), ('referrer-policy', 'Explicit referrer policy is absent', 'Set Referrer-Policy: strict-origin-when-cross-origin or a stricter suitable policy.')]
    if page.url.startswith('https:'):
        checks.append(('strict-transport-security', 'HSTS is absent', 'Enable Strict-Transport-Security after confirming HTTPS coverage.'))
    for key, title, fix in checks:
        if key not in headers:
            out.append(finding(title, 'low', f'{key} was absent from this response (HTTP {page.status}). This is a hardening observation, not proof of an exploit.', fix, 'Inspect response headers on representative pages and authenticated routes.'))
    if 'x-frame-options' not in headers and 'frame-ancestors' not in headers.get('content-security-policy', '').lower():
        out.append(finding('No framing restriction observed', 'low', 'Neither X-Frame-Options nor CSP frame-ancestors was observed.', 'Configure CSP frame-ancestors for the intended embedding policy.', 'On a local test page, verify whether sensitive application pages can be framed.'))
    for key, val in page.headers:
        if key.lower() == 'set-cookie':
            flags = {part.strip().split('=', 1)[0].lower() for part in val.split(';')[1:]}
            missing = [flag for flag in ('secure', 'httponly', 'samesite') if flag not in flags]
            if missing:
                out.append(finding('Cookie attributes need review', 'low', 'A response cookie lacks: ' + ', '.join(missing) + '. Cookie values are omitted; not every cookie is a session cookie.', 'Apply Secure, HttpOnly and a suitable SameSite policy to session cookies; document intentional exceptions.', 'Classify the cookie’s purpose and examine its attributes in browser storage.', 'Session'))
    parser = Markup()
    parser.feed(page.body)
    if page.url.startswith('https:') and parser.mixed:
        out.append(finding('HTTP resource references on an HTTPS page', 'medium', f'{parser.mixed} resource reference(s) use explicit HTTP URLs. Browser blocking was not tested.', 'Serve resources over HTTPS.', 'Review the browser console and network panel for mixed content.', 'Transport'))
    for form in parser.forms:
        action = urljoin(page.url, form.get('action', ''))
        if urlsplit(action).scheme == 'http':
            out.append(finding('Form targets unencrypted HTTP', 'medium', 'An HTML form action resolves to HTTP. Its fields were not submitted.', 'Send forms over HTTPS and enforce HTTPS server-side.', 'Inspect the form action and confirm the endpoint redirects or rejects HTTP.', 'Transport'))
    return out

def public_addresses(host: str, port: int) -> list[str]:
    """Reject any disallowed DNS answer before selecting an address to connect to."""
    addresses = list(dict.fromkeys(item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    local = LOCAL_ORIGIN.get()
    if local is not None:
        if (host, port) != local[1:] or not addresses or any(not ipaddress.ip_address(ip).is_loopback for ip in addresses):
            raise ScanError('Local testing only permits the selected loopback destination.')
        return addresses
    if not addresses or any(not ipaddress.ip_address(ip).is_global for ip in addresses):
        raise ScanError('Local, private, reserved and mixed public/private destinations are blocked.')
    return addresses

def fetch(url: str, deadline: float) -> Page:
    """Fetch bounded text using a validated IP while preserving Host and TLS identity."""
    p = urlsplit(normalize(url))
    port = p.port or (443 if p.scheme == 'https' else 80)
    addresses = public_addresses(p.hostname, port)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ScanError('Assessment time limit reached.')
    conn = http.client.HTTPConnection(p.hostname, port, timeout=min(5, remaining))
    try:
        # Connect directly to the validated IP: no second DNS lookup/rebinding window.
        sock = socket.create_connection((addresses[0], port), timeout=min(5, remaining))
        conn.sock = sock
        if p.scheme == 'https':
            conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=p.hostname)
        path = urlunsplit(('', '', p.path or '/', p.query, ''))
        conn.request('GET', path, headers={'Host': p.netloc, 'User-Agent': 'Sentinel-Educational-Inspector/1.0', 'Accept': 'text/html', 'Accept-Encoding': 'identity', 'Connection': 'close'})
        response = conn.getresponse()
        headers = response.getheaders()
        content_type = response.getheader('Content-Type', '').lower()
        body = bytearray()
        html_inspected = 'text/html' in content_type and not response.getheader('Content-Encoding')
        readable = html_inspected or (any(kind in content_type for kind in ('javascript', 'ecmascript', 'text/css', 'text/plain')) and not response.getheader('Content-Encoding'))
        if readable:
            while len(body) <= MAX_BODY:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ScanError('Assessment time limit reached.')
                if conn.sock:
                    conn.sock.settimeout(min(5, remaining))
                chunk = response.read1(min(16384, MAX_BODY + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
        return Page(url, response.status, headers, bytes(body[:MAX_BODY]).decode('utf-8', errors='replace'), len(body) > MAX_BODY, bool(html_inspected), content_type)
    finally:
        conn.close()

def assess(raw: str, mode: str, fetcher=fetch):
    start = time.monotonic()
    url = normalize(raw)
    results = url_findings(url)
    chain = []
    coverage = ['URL structure']
    checks = [{'name': 'URL structure', 'status': 'Finding' if results else 'No signal observed', 'detail': 'Local URL analysis completed.'}]
    completion = 'complete' if mode == 'link' else 'incomplete'
    notes = ['No reputation or malware intelligence provider is connected. Phishing, scams and malware status remain unknown.', 'No exploitation, form submission, JavaScript execution, authentication or crawling is performed.', 'URLs in paths may still contain sensitive data; review exports before sharing.']
    if mode == 'assessment':
        current = url
        for hop in range(4):
            try:
                page = fetcher(current, start + 20)
                chain.append({'url': redact(current), 'status': page.status})
                headers = {k.lower(): v for k, v in page.headers}
                if page.status in (301, 302, 303, 307, 308) and 'location' in headers:
                    target = normalize(urljoin(current, headers['location']))
                    if urlsplit(target).hostname != urlsplit(url).hostname:
                        results.append(finding('Redirect leaves the authorized hostname', 'info', 'The response points to ' + redact(target) + '. The destination was not fetched; this is not proof of malice.', 'Confirm the destination is intentional and separately authorized.', 'Inspect the Location header and verify the destination owner.', 'Redirect'))
                        notes.append('Stopped at a cross-host redirect; destination content was not assessed.')
                        break
                    if current.startswith('https:') and target.startswith('http:'):
                        results.append(finding('HTTPS redirects to HTTP', 'medium', 'An HTTPS response redirects to unencrypted HTTP.', 'Remove HTTPS-to-HTTP redirects.', 'Review the redirect configuration.', 'Transport'))
                        notes.append('Stopped before following the HTTP downgrade.')
                        break
                    if hop == 3:
                        notes.append('Redirect limit reached; final page was not assessed.')
                        break
                    current = target
                    continue
                from .automatic import additional_checks
                observed = inspect(page)
                extra, automatic = additional_checks(page)
                for item in observed:
                    item['location'] = redact(current)
                results.extend(observed + extra)
                checks.extend(automatic)
                for name, titles in [
                    ('Security headers', ['Content Security Policy is absent', 'MIME sniffing protection is absent', 'Explicit referrer policy is absent', 'HSTS is absent', 'No framing restriction observed']),
                    ('Cookie attributes', ['Cookie attributes need review']),
                    ('Mixed content references', ['HTTP resource references on an HTTPS page']),
                    ('Form transport', ['Form targets unencrypted HTTP'])]:
                    matches = [f for f in observed if f['title'] in titles]
                    status = 'Finding' if matches else 'No signal observed'
                    detail = f'{len(matches)} finding(s) in the retrieved response.'
                    if name == 'Cookie attributes' and not any(k.lower() == 'set-cookie' for k,v in page.headers):
                        status, detail = 'Not applicable', 'No Set-Cookie header was returned; authenticated session cookies were not assessed.'
                    if name in ('Mixed content references', 'Form transport') and not page.html_inspected:
                        status, detail = 'Skipped', 'An uncompressed HTML body was not available.'
                    checks.append({'name': name, 'status': status, 'detail': detail})
                completion = 'complete' if 200 <= page.status < 300 else 'partial'
                coverage.extend(['Response headers', 'Cookie attributes', 'CSP directive analysis', 'CORS policy'])
                if page.html_inspected:
                    coverage.extend(['Static HTML configuration', 'Error disclosure signatures', 'External form actions'])
                else:
                    completion = 'partial'
                    notes.append('HTML checks skipped: the response was compressed or did not declare text/html.')
                if current.startswith('https:'):
                    coverage.append('TLS certificate chain and hostname verified')
                    checks.append({'name': 'TLS certificate', 'status': 'Verified', 'detail': 'Certificate chain and hostname validated using the system trust store.'})
                if page.truncated:
                    completion = 'partial'
                    notes.append('HTML inspection limited to the first 512 KiB.')
                if page.status >= 400:
                    notes.append('An error response was inspected; findings may not represent normal application pages.')
                break
            except ssl.SSLCertVerificationError:
                results.append(finding('TLS certificate verification failed', 'high', 'The system trust store could not validate the certificate and hostname. No insecure retry was made.', 'Install a valid certificate with the correct hostname and complete chain.', 'Check certificate validity, hostname, intermediate chain and the scanner’s trust store.', 'Transport'))
                break
            except (OSError, ValueError, http.client.HTTPException) as exc:
                if isinstance(exc, socket.gaierror):
                    reason = 'DNS lookup failed: this hostname could not be resolved.'
                elif isinstance(exc, (TimeoutError, socket.timeout)):
                    reason = 'The website did not respond before the network timeout.'
                elif isinstance(exc, ScanError):
                    reason = str(exc)
                else:
                    reason = 'The website connection failed or returned an unsupported response.'
                notes.append('Remote inspection was incomplete. ' + reason)
                checks.append({'name': 'Website connection', 'status': 'Incomplete', 'detail': reason})
                break
    else:
        notes.append('Link mode performs local URL analysis only; the website was not contacted. Redirects and TLS were not checked.')
    from .automatic import UNSUPPORTED
    return {'completion': completion, 'checks': checks, 'not_tested': UNSUPPORTED, 'target': redact(url), 'mode': mode, 'findings': results, 'redirects': chain, 'coverage': coverage, 'limitations': notes, 'elapsed_ms': round((time.monotonic() - start) * 1000), 'verdict': ('Assessment incomplete' if completion == 'incomplete' else 'Partial assessment' if completion == 'partial' else 'Review signals found' if results else 'Scan complete — no signals found'), 'safety': 'Safety and application security are not established.'}
