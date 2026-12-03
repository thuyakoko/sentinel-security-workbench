# Architecture and security boundaries

## Request flow

The browser obtains an ephemeral UI token from `/api/config`. `/api/scan` validates that token and the requested permission flag, then starts `sentinel.worker` with a bounded JSON request on standard input. The worker invokes the crawler or URL-only analysis. Results return as JSON and are rendered as escaped text by the interface.

The crawler discovers eligible links breadth-first, collects bounded page inventories and examines supported JavaScript as text. `scanner.py` owns URL policy, DNS checks, pinned socket connections and response limits. `automatic.py` adds response-level configuration checks. `source_audit.py` provides heuristic code rules; it does not execute uploaded code. `source_worker.py` enforces a separate analysis lifetime through the API parent.

## Network boundary

Public scans reject private, reserved and mixed DNS answers and pin the connection to a validated address. TLS retains the original hostname and certificate verification. Local mode uses a context-local policy permitting one exact loopback origin. Scheme, hostname and port changes remain blocked, and all resolved addresses must remain loopback. Context restoration is guaranteed with a finally block.

## Process boundary

The API limits concurrent workers. Workers are killed and reaped when their deadlines expire. This contains job lifetime but is not a permission or filesystem isolation mechanism. Do not run a public multi-tenant service without stronger process and network isolation.

## Optional providers

`intelligence.py` uses fixed provider endpoints and opt-in requests. OSV receives package identifiers and exact versions. VirusTotal receives a URL identifier and the server-held API credential. Local scan mode rejects external intelligence options. Provider failures are reported as unknown or incomplete rather than safe.

## Module guide

- `app.py`: FastAPI endpoints, request validation, browser protections and worker supervision.
- `scanner.py`: normalization, address policy, HTTP/TLS retrieval, headers and basic HTML evidence.
- `crawler.py`: link discovery, budgets, inline/external script inventory and aggregation.
- `automatic.py`: additional configuration signals and unsupported-check inventory.
- `source_audit.py`: Python AST review, JS/TS patterns and dependency parsing.
- `intelligence.py`: opt-in OSV and VirusTotal integration.
- `static/app.js`: URL form, results, filtering and exports.
- `static/source.js`: source upload, educational sample and reputation forms.
- `guides.py`: legacy reference material, not exposed by the current interface.
- `tests/`: deterministic network, API, crawler, source and local-scope regressions.
