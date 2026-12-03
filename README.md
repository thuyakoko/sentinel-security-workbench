# Sentinel Security Workbench

A local Python security assessment app for inspecting authorized websites, reviewing source-code patterns, and checking exact dependency versions against advisory data. The browser interface explains observed evidence, affected locations, confidence, potential impact and prevention steps.

**Status:** educational prototype. Results are observations and review points, not proof that a website is secure or exploitable. This is not an independently audited commercial product.

## UI preview

![Sentinel dashboard showing the website URL form, local testing option and navigation](docs/images/sentinel-ui.jpg)

The browser interface brings together **Overview** for website assessments, **Code & dependencies** for source review, and **Threat reputation** for optional provider lookups. Enter a URL, choose your scan scope, and review findings with evidence and prevention guidance.

## Quick start

Requires Python 3.11 or newer. Node.js is optional and used only for JavaScript syntax checks.

```sh
git clone https://github.com/thuyakoko/sentinel-security-workbench.git
cd sentinel-security-workbench
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r sentinel/requirements.txt
python -m uvicorn sentinel.app:app --host 127.0.0.1 --port 8765
```

On Windows, activate the environment with `.venv\Scripts\activate` instead. Open [Sentinel](http://127.0.0.1:8765/) in your browser. Keep the server bound to loopback; the app does not provide multi-user authentication or tenant isolation.

## What it does

- **Website URL assessment:** crawls discovered same-origin HTML pages and inspects response headers, TLS validation, redirects, cookie attributes, forms, error signatures and configuration signals.
- **Public JavaScript inspection:** reads inline scripts, linked scripts and literal module imports; findings include URLs and line numbers. Scripts are never executed.
- **Local development assessment:** supports `http://127.0.0.1:8766/`, localhost and IPv6 loopback with an explicit local-testing option and an exact-origin boundary.
- **Source review:** accepts Python, JavaScript and TypeScript files and reports potential weaknesses with explanations, remediation and validation guidance.
- **Dependency advisories:** optionally sends exact package names/versions to OSV. Supports simple pinned Python requirements and npm lockfiles v2/v3. Uploaded dependencies are never installed.
- **Threat reputation:** optionally retrieves existing VirusTotal URL reports with explicit consent and a server-side API key. It does not submit new scans.
- **Readable evidence:** page inventory, confidence labels, severity/page filters, coverage limits and downloadable JSON or Markdown reports.

## How to use it

1. Start Sentinel and enter a website URL you own or have permission to inspect.
2. Choose the page limit and confirm authorization.
3. For a loopback website, enable **Local testing** and leave external intelligence options off.
4. Select **Analyze website**. Review both findings and skipped/incomplete checks.
5. Optionally use **Code & dependencies** to review backend code or dependency manifests that cannot be obtained from a public URL.
6. Export an owner report after reviewing it for sensitive information.

## What results mean

Missing headers are hardening observations. JavaScript patterns can match ordinary framework internals and are not confirmed XSS. A dependency advisory match does not prove deployment or exploitability. Empty findings, provider failures and completed crawl queues never establish whole-site safety.

The app does not execute XSS or injection payloads, bypass authentication, submit forms, test cross-account access, execute uploaded files, or exploit business workflows. It does not discover all JavaScript-generated, authenticated or unlinked pages. Phishing, scam and malware detection are not comprehensive.

## Limits and privacy

Public crawls allow up to 50 pages, 75 requests, 1,000 discovered URLs and 10 external same-origin script files within a 60-second crawl budget. A worker has a 75-second hard lifetime; optional intelligence lookups add time afterward. Response text is bounded to 512 KiB.

Source review accepts 20 files, 100,000 characters per file and 1,000,000 characters total, with a 30-second worker lifetime. Python analysis is function-local; JavaScript/TypeScript uses shallow patterns.

Reports and source inputs are not persisted by the application. Exported reports are saved by the browser. Query values are redacted, but paths and filenames can still be sensitive. OSV receives package metadata only when enabled. VirusTotal receives the submitted URL only when enabled. Source code is not sent to those providers.

For VirusTotal, configure `SENTINEL_VT_API_KEY` in the server process environment before launch. Never commit the key. No API key is needed for ordinary URL crawling or source review.

## Development and tests

```sh
python -m unittest discover -s sentinel/tests -v
node --check sentinel/static/app.js
node --check sentinel/static/source.js
```

The automated suite uses fixtures and mocked networking rather than scanning third-party websites. See [architecture and security boundaries](docs/ARCHITECTURE.md), [contributing](CONTRIBUTING.md), [security reporting](SECURITY.md), and the [detailed guide](sentinel/README.md).

## Responsible use and distribution

Only assess systems within your authorization. A permission checkbox records user intent; it does not independently verify ownership. Do not expose this prototype as a public scanning service. Production hosting requires authentication, isolation, abuse controls, operational hardening and independent review.

This repository is public for review. No open-source license has been selected; public visibility alone does not grant broad reuse rights.
