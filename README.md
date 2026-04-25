# OSINT Domain Intelligence Dashboard

A self-contained Python desktop tool for investigating domains and IP addresses by aggregating data from four free public sources.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Build](https://img.shields.io/badge/build-passing-brightgreen.svg)

## Table of Contents

1. [Features](#features)
2. [Screenshots](#screenshots)
3. [Data Sources](#data-sources)
4. [Installation](#installation)
5. [Usage](#usage)
6. [Architecture](#architecture)
7. [Running Tests](#running-tests)
8. [Project Structure](#project-structure)
9. [Contributing](#contributing)
10. [License](#license)
11. [Team](#team)
12. [Course Context](#course-context)

## Features

- Aggregates registration, DNS, geolocation, and certificate transparency data from four public sources in parallel
- Tabbed Tkinter GUI with summary, per-source detail, and raw JSON views
- Threat indicator scoring (0 to 100) with a factor-by-factor breakdown
- Embedded matplotlib charts for record counts, certificate issuers, and source response times
- One-click export of any investigation to JSON or CSV
- Zero API keys, zero accounts, zero paid services
- Pure Python plus four pip packages; runs on Windows, macOS, and Linux

## Screenshots

Place screenshots in `docs/screenshots/` and reference them here, for example:

- `docs/screenshots/summary_tab.png`
- `docs/screenshots/dns_tab.png`
- `docs/screenshots/analysis_tab.png`

## Data Sources

| Name | Endpoint | What it tells you | Key required |
|------|----------|-------------------|--------------|
| RDAP | https://rdap.org/domain or https://rdap.org/ip | Registrar, registration and expiry dates, nameservers, abuse contact, status flags | No |
| DNS over HTTPS | https://dns.google/resolve | A, AAAA, MX, NS, TXT, SOA, SPF, DMARC records | No |
| IP Geolocation | http://ip-api.com/json | Country, region, city, latitude, longitude, ISP, ASN | No |
| Certificate Transparency | https://crt.sh | Issued certificates, certificate authorities, discovered subdomains | No |

## Installation

Requires Python 3.9 or newer.

```
git clone https://github.com/demilio24/CyberSecurity.git
cd CyberSecurity
python -m venv .venv
. .venv/bin/activate            # on Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Launch the GUI:

```
python osint_dashboard.py
```

Type a domain (for example `example.com`) or an IP address (for example `8.8.8.8`) into the target field and click Investigate. Results populate seven tabs:

1. Summary: target metadata, threat indicator, and one-line per-source verdict
2. RDAP: registrar, dates, nameservers, status flags, abuse contact
3. DNS: record tables, plus SPF and DMARC presence indicators
4. Geolocation: location facts and a simplified world map with the hosting location plotted
5. Certificates: total certificate count, issuers, and discovered subdomains
6. Analysis: threat score breakdown plus three matplotlib charts
7. Raw JSON: the full combined response, pretty printed

Use Export JSON or Export CSV to save the current investigation to `sample_output/`.

## Architecture

```
+--------------------------------+
|        osint_dashboard.py      |
|         (entry point)          |
+--------------+-----------------+
               |
               v
        +------+--------+        +-------------------+
        |    src.gui    |<------>|   src.analysis    |
        |   (Tkinter)   |        |  (threat score)   |
        +------+--------+        +---------+---------+
               |                           |
               v                           |
        +------+--------+                  |
        | ThreadPool    |                  |
        | (parallel)    |                  |
        +-+----+----+--++                  |
          |    |    |  |                   |
          v    v    v  v                   |
    +-----+ +--+--+ +--+--+ +---------+    |
    |RDAP | |DNS  | |IPGeo| | crt.sh  |    |
    +-----+ +-----+ +-----+ +---------+    |
          \   |     |        /             |
           \  |     |       /              |
            v v     v      v               |
        +---+---------+----+               |
        |  src.exporter    |<--------------+
        | (JSON / CSV)     |
        +------------------+
```

See `docs/ARCHITECTURE.md` for a longer write-up.

## Running Tests

From the project root:

```
pytest
```

The suite covers input validation, all four collectors with network errors mocked, and threat scoring against healthy and malicious fixtures.

## Project Structure

```
osint-dashboard/
  README.md
  LICENSE
  requirements.txt
  .gitignore
  osint_dashboard.py
  src/
    __init__.py
    gui.py
    analysis.py
    exporter.py
    utils.py
    collectors/
      __init__.py
      base.py
      rdap_collector.py
      dns_collector.py
      ipgeo_collector.py
      crtsh_collector.py
  tests/
    __init__.py
    test_collectors.py
    test_analysis.py
    test_utils.py
  docs/
    ARCHITECTURE.md
    USER_GUIDE.md
  sample_output/
    .gitkeep
```

## Contributing

1. Fork the repository.
2. Create a feature branch: `git checkout -b feature/my-change`.
3. Run the test suite: `pytest`.
4. Open a pull request and request review from at least one teammate.

Coding standards: type hints everywhere, docstrings on public functions, no bare except, all HTTP requests must specify the project User-Agent and a 10 second timeout.

## License

MIT. See [LICENSE](LICENSE).

## Team

- Emilio Arias
- Gabriel Cerda-Menchaca
- Jose De Paz
- Kosisochukwu Offor
- Micheal Okiror

## Course Context

Graduate cybersecurity course group assignment: Development of Custom Open Source Intelligent Application. Submitted April 2026.
