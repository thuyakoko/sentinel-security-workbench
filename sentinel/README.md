# Sentinel

A Python/FastAPI educational website-security workbench with a responsive browser interface. This is a working local first release, not a complete penetration-testing platform or a commercially audited product.

## Run

From the repository root, after completing the quick start:

```sh
.venv/bin/python -m uvicorn sentinel.app:app --host 127.0.0.1 --port 8765
```

Open http://127.0.0.1:8765. For a fresh environment install `sentinel/requirements.txt` in a Python 3.11+ virtual environment, then run the same module command using that environment's Python.

## Included

- The UI now defaults to automatic public-page crawling (25 pages; selectable 10/25/50). The API also retains `mode: "link"` for local checks for HTTP, internationalized hostname labels, nested hostnames and sensitive-looking query parameter names. It makes no network requests to the target.
- Website mode: follows linked public HTML pages on the exact starting origin. Each page gets HTTPS, cookie, header, HTML and additional automatic checks. Reports include page titles, link/form/password-field counts, resource-reference counts, per-page findings and skip reasons.
- Page filters and exports preserve each finding’s location. Query URLs, state-changing route patterns, documents and media downloads are skipped.
- Expanded findings with page location, evidence and prevention recommendations; automatic check statuses, severity filters, JSON and Markdown owner-report exports.
- Clearly marked synthetic demonstration report.
- Automatic CSP, CORS, HSTS disablement, MIME-policy, technology version banner, debug/SQL-error signature and external form action checks. Unsupported exploit tests are explicitly listed; the manual playbook is removed from the UI.
- Immediate progress, elapsed time, automatic scroll to results, specific connection errors, refreshed UI tokens and a 75-second worker lifetime.
- Query values redacted in reports; no stored scan history, telemetry, external fonts or JavaScript CDNs. Scan URLs are sent in POST bodies, not request paths.

## Interpretation and limits

No verdict establishes that a website is safe. URL crawling itself has no reputation feed. The separate optional VirusTotal lookup described below can retrieve existing provider reports. IDNA and deeply nested hostnames are review signals, not proof of deception. No comprehensive brand impersonation or typo-squatting detection is implemented.

The crawler reads linked unauthenticated pages, with up to four responses per redirect chain. It does not execute JavaScript, download executable files, submit forms, authenticate, probe hidden files, guess credentials or send exploit payloads. Header observations are hardening findings, not proof of XSS or another exploitable vulnerability. Cookie purpose cannot be inferred reliably. Status codes and redirects are reported so incomplete assessments remain visible.

The automatic response checks do **not** establish exploitability of XSS, SQL injection, IDOR, CSRF, SSRF, command injection or business logic flaws. These remain explicitly outside the scan. See the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/).

Public mode supports HTTP/HTTPS on default ports. Explicit local-testing mode allows one loopback origin on a custom port. Other private, reserved and mixed public/private DNS answers are blocked. The connection is pinned to a validated IP while HTTPS preserves hostname verification and SNI. Cross-host redirects and HTTPS downgrades stop the assessment. Proxy environment variables are not used. Responses are limited to 512 KiB of uncompressed supported text; compressed and unsupported content types are skipped. Four responses maximum; socket operations use up to five-second timeouts and body reading checks a twenty-second deadline. The crawl stops at 60 seconds, 75 network requests, 1,000 discovered URLs, or the selected page limit. Each scan runs in a child process with a hard 75-second lifetime, covering stalled DNS and response headers; timed-out workers are killed and reaped. Three inspections can run concurrently per API process. A child process is a lifetime boundary, not an OS security sandbox.

URL paths and query parameter names can still contain personal information. Review and redact exports before sharing them. The original URL remains visible in the input field until cleared. Reports stay in browser memory until exported or reloaded.

## Verification

```sh
.venv/bin/python -m unittest discover -s sentinel/tests -v
node --check sentinel/static/app.js
```

Tests use controlled fixtures and mocked networking, not third-party penetration tests. They cover URL parsing, secret redaction, private/mixed destination rejection, redirect boundaries, certificate failure handling, cookie privacy, header analysis, permission and local API protections.

## Before selling or hosting

Keep this release bound to localhost. The per-process UI token and trusted-host checks are browser-origin protections, not user authentication. Do not expose it through a public tunnel or reverse proxy as a SaaS product.

A commercial version still needs account authentication, tenant isolation, persistent authorization scope/ownership verification, isolated scan workers with network egress policy and hard time limits, global/per-target rate limits, durable jobs with cancellation, abuse controls, encrypted report storage and retention controls, monitoring, dependency locking and vulnerability review, performance/load testing, independent security review and validated detection accuracy. Validate provider licensing, source-analysis accuracy, authenticated testing and broader SBOM coverage before commercial claims. Decide the intended market and approved test depth before adding active testing modules.

Report only reproducible evidence to the owner's published security contact. Use synthetic accounts and data, explain scope and uncertainty, agree on remediation, and retest. This app exports a draft report; it does not send reports to anyone.

## Structure

- `app.py`: local API, validation, concurrency limits and browser protections.
- `scanner.py`: URL analysis, bounded network requests and evidence extraction.
- `automatic.py`: automatic response checks and explicit unsupported-test inventory.
- `worker.py`: child-process scan entry point.
- `crawler.py`: same-origin link discovery, inventory and aggregate reports.
- `guides.py`: legacy reference content, no longer exposed by the app.
- `static/`: dependency-free interface.
- `tests/`: scanner and API regression tests.

SSRF design reference: [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

## Crawl coverage

A finished crawl means the eligible discovered queue was exhausted within configured limits, not that every page on the website was found. Login-only pages, unlinked URLs, sitemaps, JavaScript routes, external subdomains, query URLs and binary/file contents are outside coverage. Starting from the home page generally discovers more links. Fragment links on a single-page site do not count as separate pages. Link and page inventories are bounded; skips and pending pages are reported. Up to 10 directly linked same-origin JavaScript files are fetched as text within the shared crawl budget. Static API patterns are reported as heuristic observations, not confirmed XSS. Scripts are never executed. Image/media/document contents are not downloaded or malware-scanned. The route-name filter reduces accidental action requests but cannot guarantee that a poorly designed GET endpoint has no side effects.

JavaScript-only applications may expose no crawlable HTML links. In this case the report may contain one HTML page plus its linked script inspection. It does not discover routes created by executing scripts. Literal same-origin JavaScript module imports are followed within the shared 10-script budget.

## Source-assisted analysis (v0.4)

Open **Code & dependencies** in the sidebar. Select Python (`.py`), JavaScript/TypeScript (`.js`, `.jsx`, `.ts`, `.tsx`) source and, optionally, `requirements.txt` or npm `package-lock.json` v2/v3. Confirm authorization and select **Analyze files**. Limits: 20 files, 100,000 characters per file, 1,000,000 total. Files are sent only to this local app, held in memory for the request, never executed, and not saved. Do not upload secrets unnecessarily. The **educational sample** is synthetic and is parsed without execution or external lookups.

Python AST rules identify potential request/parameter flows into SQL, HTML, template rendering, outbound HTTP, shell execution, filesystem access and object lookups; explicit JWT-signature disabling, CSRF exemptions, original upload filenames and financial-value assignments are also checked. Every result includes file/line, evidence, possible impact, prevention and a validation plan. Raw code and literal values are omitted from reports. Python taint tracking is function-local and conservative; middleware, service-layer authorization, imports, aliases and sanitizers across files are not resolved. JavaScript/TypeScript uses shallow line patterns with explicitly lower confidence. A match is not a confirmed vulnerability; no match is not a security clearance. Dynamic XSS, authenticated IDOR, login bypass, upload execution and workflow exploitation are still not executed by this app.

The source worker has a hard 30-second lifetime. At most 150 findings per file are reported. Only the supported source languages are analyzed; unsupported and unparseable files are reported as skipped. Runtime isolation remains the responsibility of a production deployment: a worker process is not an OS security sandbox.

### Dependency advisories

Enable **Check exact component versions with OSV** to opt in to sending package names, ecosystems and exact versions to `api.osv.dev`. Source code is not sent. The parser supports simple `name==version` Python requirement pins and npm lockfile v2/v3 `packages` entries, up to 100 unique components. Ranges, include files, environment markers, editable installs and unsupported manifests are reported as skipped, not guessed. Dependencies are not installed.

OSV batch results identify known advisories affecting supplied versions. Details and CVE aliases are retrieved for at most 20 unique advisories; provider pagination makes results partial. Matching a dependency does not establish that it is deployed or exploitable. Provider errors and timeout states cannot establish a clean result. Review advisory-specific remediation and the vendor's fixed versions before updating.

Reference: https://google.github.io/osv.dev/post-v1-querybatch/

### URL reputation

The **Threat reputation** form retrieves an existing VirusTotal URL report only after explicit consent to share that URL. Configure `SENTINEL_VT_API_KEY` in the server's environment before starting it. Never put API keys in source files, screenshots, chat messages or the form. The browser receives only a configured/not-configured indication, never the key.

Missing keys, absent reports, quota problems and provider failures are explicitly labeled. The app does not submit URLs for new scans. Detection counts and provider analysis timestamps are shown; neither a zero count nor an old report proves safety, and scam detection is not comprehensive. Review provider terms and licensing before commercial distribution.

Reference: https://docs.virustotal.com/reference/url-info

## URL-based deeper checks (v0.5)

The main **Analyze website** button automatically applies source-pattern rules to public inline scripts, linked JavaScript and literal same-origin module imports. No upload is required. Findings include the public URL and source line, affected pages, heuristic confidence, impact and prevention. Browser scripts are inspected as text, not executed. Framework bundles may produce benign matches; these are not proof of XSS execution or other runtime exploits.

Optional checkboxes on the URL form integrate OSV and VirusTotal directly into the same report. OSV receives recognized public script-version banners only (currently explicit jQuery/lodash banners); server dependencies and versions are not guessed. Banner evidence is not independently verified deployment. VirusTotal receives the submitted URL only with the checkbox selected and a server-side key available. Optional providers may add up to 45 seconds after the bounded crawl. Network failures and missing versions/keys remain unknown, not passed.

Uploaded source/dependency files remain optional for URL crawling, but are necessary to examine private backend code and exact dependency inventories. IDOR, authentication bypass, business logic and backend injection exploitability are not established by inspecting public JavaScript.

### Local website testing
Enable **Local testing** in the website URL form to inspect `http://127.0.0.1:8766/`, `http://localhost:3000/`, or an IPv6 loopback URL such as `http://[::1]:8080/`. The port is preserved in connections and Host headers. Only the exact selected scheme, hostname and port are allowed, including redirects and scripts. DNS must resolve entirely to loopback addresses. LAN/private network and metadata addresses remain blocked. Leave external intelligence options off in this mode. Local means the computer running Sentinel; TLS certificate verification remains enabled.
