# Architecture

## Overview

The OSINT Domain Intelligence Dashboard is a single-process desktop application written in Python. The user interface is Tkinter, and all data sources are called from worker threads coordinated by a `ThreadPoolExecutor`. Results are aggregated into a single dictionary keyed by source name, then rendered into seven tabs and made available to the export module.

## Modules

### `osint_dashboard.py` (entry point)

A 10-line shim that imports `launch_app` from `src.gui` and runs it. Keeping this thin lets the GUI module be unit-testable in isolation if needed and lets users invoke the program with `python osint_dashboard.py` from the project root.

### `src.utils`

Pure functions, no I/O. Provides:

- `is_valid_domain`, `is_valid_ipv4`, `is_valid_ipv6`, `is_valid_ip`, `is_valid_target`, `classify_target` for input validation.
- `now_iso`, `parse_iso_date`, `days_between` for date arithmetic used by the analysis module.
- Module-level constants `USER_AGENT` and `HTTP_TIMEOUT` shared by every collector.

### `src.collectors`

The base class `Collector` defines the contract every source must implement: a single `collect(target: str) -> dict` method. On any failure, the returned dictionary contains an `error` key and a `source` key. This invariant is what makes the GUI rendering uniform across sources.

The four concrete collectors:

1. `RdapCollector` (rdap.org). Picks the right endpoint (`/domain/` or `/ip/`) based on `classify_target`, parses RDAP entities to extract registrar, registrant country, and abuse email, and returns the raw response under the `raw` key for the Raw JSON tab.
2. `DnsCollector` (Google Public DNS over HTTPS). Issues seven parallel queries (six record types plus a separate query for `_dmarc.{domain}`) inside an internal `ThreadPoolExecutor`, then aggregates them. Avoids the dnspython dependency entirely.
3. `IpGeoCollector` (ip-api.com). If the target is a domain, it first delegates to a `DnsCollector` instance to resolve the domain to an A record, then queries ip-api.com with the resulting IP.
4. `CrtShCollector` (crt.sh). Fetches issued certificates, deduplicates subdomains, and extracts CA short names from each issuer's RFC 4514 distinguished name. Returns a `not_applicable` flag for IP targets so the GUI can show a friendly message instead of an error.

### `src.analysis`

Stateless. The headline function is `compute_threat_score`, which accepts the aggregated results dictionary and returns a 0 to 100 score, a category (Low, Medium, High, Critical), a factor list with weights and trigger flags, and a summary string. The rule list is intentionally short and explicit so the scoring is easy to audit.

Helper functions: `summarize_dns`, `summarize_certs`, `record_type_counts` produce small dictionaries the GUI uses for chart data and for one-line summaries.

### `src.exporter`

Two functions: `export_json` writes the full results dictionary as pretty-printed JSON with an `_exported_at` timestamp, and `export_csv` flattens the results into a long-format CSV (`source`, `field`, `value`) using pandas. Complex values (lists and dicts) are serialized as JSON strings so the output is round-trip-safe.

### `src.gui`

The bulk of the project. Responsible for:

- Building the input bar, notebook, status bar, and the seven tabs.
- Coordinating the parallel collector run via `ThreadPoolExecutor` and pushing per-source completion notices into the status bar.
- Rendering each tab from the aggregated results.
- Drawing the simplified world map and the three Analysis charts using `matplotlib.figure.Figure` and `FigureCanvasTkAgg`.
- File-save dialogs for JSON and CSV export.

## Concurrency Model

All collector calls run in a `ThreadPoolExecutor` with `max_workers` equal to the number of collectors. Each collector is independent and returns within ten seconds, so the wall-clock investigation time is bounded by the slowest single source rather than by the sum of all sources.

The Tk main loop owns the GUI. The investigation runs synchronously inside an `after(50, ...)` callback, which is enough deferral to let the status label update before the work begins. While the work runs, periodic `update_idletasks` calls keep the UI responsive.

## Error Handling

Every collector catches `requests.exceptions.RequestException` (and `requests.exceptions.Timeout` specifically where useful) plus `ValueError` for JSON decoding. On error, it returns the standard `{"source": <name>, "error": "..."}` shape. The GUI checks for `error` first when rendering each tab. The Summary tab shows per-source success/failure with the elapsed time.

## Why these data sources

These four sources cover the four pillars of cheap, public OSINT for an arbitrary internet identifier: who registered it, where it points, where it lives, and what TLS certificates have been issued for it. None of them require an account or an API key, which keeps the project self-contained and reproducible by graders or future students.
