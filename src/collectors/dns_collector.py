"""DNS collector using Google Public DNS over HTTPS."""
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import requests

from ..utils import HTTP_TIMEOUT, USER_AGENT
from .base import Collector

DOH_ENDPOINT = "https://dns.google/resolve"
RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA"]


class DnsCollector(Collector):
    """Collect DNS records via Google's DNS over HTTPS endpoint."""

    name: str = "DNS"

    def collect(self, target: str) -> Dict[str, Any]:
        """Query A, AAAA, MX, NS, TXT, SOA records and DMARC for the target."""
        target = target.strip().lower()
        try:
            with ThreadPoolExecutor(max_workers=len(RECORD_TYPES) + 1) as pool:
                futures = {rtype: pool.submit(self._query, target, rtype) for rtype in RECORD_TYPES}
                futures["DMARC"] = pool.submit(self._query, f"_dmarc.{target}", "TXT")
                results = {key: future.result() for key, future in futures.items()}
        except requests.exceptions.RequestException as exc:
            return self._error(f"DNS request failed: {exc}")

        a_records = self._answers(results.get("A"))
        aaaa_records = self._answers(results.get("AAAA"))
        ns_records = [r.rstrip(".") for r in self._answers(results.get("NS"))]
        txt_records = [self._strip_quotes(r) for r in self._answers(results.get("TXT"))]
        mx_records = self._parse_mx(self._answers(results.get("MX")))
        soa_record = self._parse_soa(self._answers(results.get("SOA")))
        dmarc_records = [self._strip_quotes(r) for r in self._answers(results.get("DMARC"))]

        has_spf = any(r.lower().startswith("v=spf1") for r in txt_records)
        has_dmarc = any(r.lower().startswith("v=dmarc1") for r in dmarc_records)

        return {
            "source": self.name,
            "a_records": a_records,
            "aaaa_records": aaaa_records,
            "mx_records": mx_records,
            "ns_records": ns_records,
            "txt_records": txt_records,
            "soa_record": soa_record,
            "has_spf": has_spf,
            "has_dmarc": has_dmarc,
            "dmarc_records": dmarc_records,
        }

    @staticmethod
    def _query(name: str, rtype: str) -> Dict[str, Any]:
        """Query a single record type via DNS over HTTPS."""
        try:
            response = requests.get(
                DOH_ENDPOINT,
                params={"name": name, "type": rtype},
                headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"},
                timeout=HTTP_TIMEOUT,
            )
            response.raise_for_status()
            return response.json()
        except (requests.exceptions.RequestException, ValueError):
            return {}

    @staticmethod
    def _answers(payload: Optional[Dict[str, Any]]) -> List[str]:
        """Extract answer strings from a DoH response."""
        if not payload:
            return []
        return [a.get("data", "") for a in payload.get("Answer", []) if a.get("data")]

    @staticmethod
    def _strip_quotes(value: str) -> str:
        """Strip surrounding double quotes from a TXT record."""
        value = value.strip()
        if value.startswith('"') and value.endswith('"'):
            return value[1:-1]
        return value

    @staticmethod
    def _parse_mx(rows: List[str]) -> List[Dict[str, Any]]:
        """Parse MX records into {priority, host} dicts."""
        out: List[Dict[str, Any]] = []
        for row in rows:
            parts = row.split()
            if len(parts) >= 2:
                try:
                    priority = int(parts[0])
                except ValueError:
                    continue
                host = parts[1].rstrip(".")
                out.append({"priority": priority, "host": host})
        return sorted(out, key=lambda m: m["priority"])

    @staticmethod
    def _parse_soa(rows: List[str]) -> Optional[Dict[str, Any]]:
        """Parse the first SOA record into a structured dict."""
        if not rows:
            return None
        parts = rows[0].split()
        if len(parts) < 7:
            return {"raw": rows[0]}
        return {
            "primary_ns": parts[0].rstrip("."),
            "responsible": parts[1].rstrip("."),
            "serial": parts[2],
            "refresh": parts[3],
            "retry": parts[4],
            "expire": parts[5],
            "minimum": parts[6],
        }
