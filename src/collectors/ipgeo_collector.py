"""IP geolocation collector via ip-api.com (free, keyless, 45 req/min limit)."""
from typing import Any, Dict, Optional

import requests

from ..utils import HTTP_TIMEOUT, USER_AGENT, classify_target
from .base import Collector
from .dns_collector import DnsCollector

IPAPI_ENDPOINT = "http://ip-api.com/json/{target}"
FIELDS = "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query"


class IpGeoCollector(Collector):
    """Collect geolocation data for an IP address."""

    name: str = "IPGeolocation"

    def __init__(self, dns_collector: Optional[DnsCollector] = None) -> None:
        self._dns = dns_collector or DnsCollector()

    def collect(self, target: str) -> Dict[str, Any]:
        """Resolve a domain to an A record if needed, then query ip-api.com."""
        target = target.strip().lower()
        kind = classify_target(target)
        if kind is None:
            return self._error("Invalid target")

        ip = target if kind in ("ipv4", "ipv6") else self._resolve_to_ip(target)
        if not ip:
            return self._error(f"Could not resolve {target} to an IP")

        try:
            response = requests.get(
                IPAPI_ENDPOINT.format(target=ip),
                params={"fields": FIELDS},
                headers={"User-Agent": USER_AGENT},
                timeout=HTTP_TIMEOUT,
            )
            response.raise_for_status()
            data = response.json()
        except requests.exceptions.Timeout:
            return self._error("IP geolocation request timed out")
        except requests.exceptions.RequestException as exc:
            return self._error(f"IP geolocation request failed: {exc}")
        except ValueError as exc:
            return self._error(f"Could not parse IP geolocation response: {exc}")

        if data.get("status") != "success":
            return self._error(data.get("message", "IP geolocation lookup failed"))

        return {
            "source": self.name,
            "ip": data.get("query", ip),
            "country": data.get("country"),
            "country_code": data.get("countryCode"),
            "region": data.get("regionName"),
            "region_code": data.get("region"),
            "city": data.get("city"),
            "zip_code": data.get("zip"),
            "latitude": data.get("lat"),
            "longitude": data.get("lon"),
            "timezone": data.get("timezone"),
            "isp": data.get("isp"),
            "organization": data.get("org"),
            "asn": data.get("as"),
        }

    def _resolve_to_ip(self, domain: str) -> Optional[str]:
        """Resolve a domain to its first A record using the DNS collector."""
        dns_data = self._dns.collect(domain)
        a_records = dns_data.get("a_records", []) if isinstance(dns_data, dict) else []
        return a_records[0] if a_records else None
