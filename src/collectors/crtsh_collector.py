"""Certificate Transparency collector via crt.sh."""
from typing import Any, Dict, List, Optional

import requests

from ..utils import HTTP_TIMEOUT, USER_AGENT, classify_target  # noqa: F401
from .base import Collector

CRTSH_ENDPOINT = "https://crt.sh/"
MAX_CERTS = 100


class CrtShCollector(Collector):
    """Collect certificate transparency data for a domain."""

    name: str = "CertificateTransparency"

    def collect(self, target: str) -> Dict[str, Any]:
        """Query crt.sh for issued certificates and extract subdomains."""
        target = target.strip().lower()
        kind = classify_target(target)
        if kind is None:
            return self._error("Invalid target")
        if kind != "domain":
            return {
                "source": self.name,
                "not_applicable": True,
                "message": "Certificate Transparency lookup is not applicable to IP addresses",
                "total_certificates": 0,
                "unique_subdomains": [],
                "issuers": [],
                "earliest_cert_date": None,
                "latest_cert_date": None,
            }

        try:
            response = requests.get(
                CRTSH_ENDPOINT,
                params={"q": target, "output": "json"},
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                timeout=HTTP_TIMEOUT,
            )
            if response.status_code != 200:
                return self._error(f"crt.sh returned HTTP {response.status_code}")
            text = response.text.strip()
            if not text:
                return {
                    "source": self.name,
                    "total_certificates": 0,
                    "unique_subdomains": [],
                    "issuers": [],
                    "earliest_cert_date": None,
                    "latest_cert_date": None,
                }
            data = response.json()
        except requests.exceptions.Timeout:
            return self._error("crt.sh request timed out")
        except requests.exceptions.RequestException as exc:
            return self._error(f"crt.sh request failed: {exc}")
        except ValueError as exc:
            return self._error(f"Could not parse crt.sh response: {exc}")

        if not isinstance(data, list):
            return self._error("Unexpected crt.sh response format")

        total = len(data)
        recent = data[:MAX_CERTS]

        subdomains: set = set()
        issuers_set: set = set()
        earliest: Optional[str] = None
        latest: Optional[str] = None

        for cert in recent:
            for raw_name in (cert.get("name_value") or "").split("\n"):
                cleaned = raw_name.strip().lower().lstrip("*.")
                if cleaned and cleaned != target and cleaned.endswith(target):
                    subdomains.add(cleaned)
            issuer = cert.get("issuer_name") or ""
            issuer_short = self._short_issuer(issuer)
            if issuer_short:
                issuers_set.add(issuer_short)
            not_before = cert.get("not_before")
            not_after = cert.get("not_after")
            if not_before and (earliest is None or not_before < earliest):
                earliest = not_before
            if not_after and (latest is None or not_after > latest):
                latest = not_after

        return {
            "source": self.name,
            "total_certificates": total,
            "unique_subdomains": sorted(subdomains),
            "issuers": sorted(issuers_set),
            "earliest_cert_date": earliest,
            "latest_cert_date": latest,
        }

    @staticmethod
    def _short_issuer(issuer: str) -> str:
        """Extract a short issuer name from an X.500 issuer string."""
        for piece in issuer.split(","):
            piece = piece.strip()
            if piece.upper().startswith("O="):
                return piece[2:].strip().strip('"')
        return issuer.split(",")[0].strip().strip('"') if issuer else ""
