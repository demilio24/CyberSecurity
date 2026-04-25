# User Guide

## Quick start

1. Install Python 3.9 or newer.
2. From the project root, install dependencies: `pip install -r requirements.txt`.
3. Launch the application: `python osint_dashboard.py`.
4. Type a domain or IP into the target field and click Investigate.

## The interface

### Top input bar

- Target field: accepts a domain name (for example `example.com`) or an IPv4 / IPv6 address (for example `8.8.8.8` or `2001:4860:4860::8888`). Press Enter or click Investigate to start.
- Investigate: starts a parallel query against all four sources.
- Clear: empties the target field and resets every tab.
- Export JSON: saves the current investigation to a JSON file.
- Export CSV: saves the current investigation to a long-format CSV file.

### Tabs

1. **Summary**: target name, target type, timestamp, threat indicator, domain age and days to expiry where applicable, and a one-line OK or FAILED line per source with its elapsed query time.
2. **RDAP**: registrar, creation, expiry, last updated, registrant country, abuse contact email, status flags, and name servers.
3. **DNS**: A, AAAA, MX, NS, TXT, SOA records, plus SPF and DMARC presence markers. SPF and DMARC are flagged `[OK]` or `[MISSING]`.
4. **Geolocation**: country, region, city, latitude, longitude, timezone, ISP, organization, and ASN. Below the facts is a simplified world map with the location plotted.
5. **Certificates**: total certificate count, issuer list, and a scrollable list of every unique subdomain seen in CT logs. For IP targets the tab shows a friendly note that CT lookups are not applicable.
6. **Analysis**: the threat indicator score with category and a checklist of every factor showing what triggered. Below the breakdown are three charts: DNS record counts, certificate issuers, and per-source response time.
7. **Raw JSON**: the full combined response, sorted by key, pretty-printed.

### Status bar

The bottom status bar shows the current operation (for example `Querying RDAP ...`), and at the end of an investigation it displays a final summary line such as `Done. 4 of 4 sources succeeded in 3.2s`.

## Threat indicator scoring

The threat indicator is a 0 to 100 score computed from RDAP, DNS, certificate, and geolocation data. The categories are:

- 0 to 19: Low
- 20 to 49: Medium
- 50 to 79: High
- 80 to 100: Critical

Factors that add points when triggered:

| Factor | Weight |
|--------|--------|
| Domain age under 30 days | 25 |
| Domain age under 90 days | 10 |
| Missing SPF record | 10 |
| Missing DMARC record | 10 |
| More than 50 unique subdomains in CT logs | 5 |
| Hosted in high-risk country (configurable, default empty) | 0 |
| No abuse contact email in RDAP | 5 |
| Status flags include clientHold or serverHold | 20 |
| Domain expires in fewer than 30 days | 15 |

The list is intentionally simple and auditable. Edit `HIGH_RISK_COUNTRY_CODES` in `src/analysis.py` to enable the country-based factor.

## Tips and limitations

- The first DNS lookup against a fresh resolver can take a few hundred milliseconds; subsequent lookups are usually fast.
- crt.sh occasionally rate-limits or returns no data for very young domains. The collector catches this gracefully and reports it as an error in the Summary tab.
- ip-api.com's free tier allows 45 requests per minute. This tool is interactive, so that limit is comfortable for normal use.
- The world map drawing is a stylized rectangle approximation, not a real coastline. It is included for visual context, not for cartographic accuracy.

## Exporting

Click Export JSON or Export CSV after an investigation completes. The default save location is `sample_output/<target>_<timestamp>.<extension>`. JSON is the lossless format; CSV is flat and is easier to open in spreadsheet tools.
