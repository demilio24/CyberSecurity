"""RDAP collector. Queries rdap.org for domain or IP registration data."""
from typing import Any, Dict, List, Optional

import requests

from ..utils import HTTP_TIMEOUT, USER_AGENT, classify_target
from .base import Collector


class RdapCollector(Collector):
    """Collect registration data from rdap.org."""

    name: str = "RDAP"
    DOMAIN_URL: str = "https://rdap.org/domain/{target}"
    IP_URL: str = "https://rdap.org/ip/{target}"

    def collect(self, target: str) -> Dict[str, Any]:
        """Query RDAP for the target. Returns parsed registration data."""
        target = target.strip().lower()
        kind = classify_target(target)
        if kind is None:
            return self._error("Invalid target")

        url = (self.IP_URL if kind in ("ipv4", "ipv6") else self.DOMAIN_URL).format(target=target)
        try:
            response = requests.get(
                url,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                timeout=HTTP_TIMEOUT,
            )
            if response.status_code == 404:
                return self._error("Target not found in RDAP")
            response.raise_for_status()
            data = response.json()
        except requests.exceptions.Timeout:
            return self._error("RDAP request timed out")
        except requests.exceptions.RequestException as exc:
            return self._error(f"RDAP request failed: {exc}")
        except ValueError as exc:
            return self._error(f"Could not parse RDAP response: {exc}")

        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) or []}
        nameservers: List[str] = [
            ns.get("ldhName") for ns in data.get("nameservers", []) or [] if ns.get("ldhName")
        ]
        registrar: Optional[str] = None
        country: Optional[str] = None
        abuse_email: Optional[str] = None

        for entity in data.get("entities", []) or []:
            roles = entity.get("roles") or []
            vcard = entity.get("vcardArray")
            name = self._vcard_value(vcard, "fn")
            email = self._vcard_value(vcard, "email")
            country_value = self._vcard_country(vcard)
            if "registrar" in roles and name and not registrar:
                registrar = name
            if "registrant" in roles and country_value and not country:
                country = country_value
            if "abuse" in roles and email and not abuse_email:
                abuse_email = email
            for sub in entity.get("entities", []) or []:
                if "abuse" in (sub.get("roles") or []) and not abuse_email:
                    sub_email = self._vcard_value(sub.get("vcardArray"), "email")
                    if sub_email:
                        abuse_email = sub_email

        return {
            "source": self.name,
            "registrar": registrar,
            "created": events.get("registration"),
            "expires": events.get("expiration"),
            "updated": events.get("last changed"),
            "nameservers": nameservers,
            "status": data.get("status", []) or [],
            "country": country,
            "abuse_email": abuse_email,
            "raw": data,
        }

    @staticmethod
    def _vcard_value(vcard: Any, field_name: str) -> Optional[str]:
        """Extract a simple field value from a vCard array."""
        if not isinstance(vcard, list) or len(vcard) < 2:
            return None
        for field in vcard[1] or []:
            if isinstance(field, list) and field and field[0] == field_name and len(field) > 3:
                value = field[3]
                if isinstance(value, str):
                    return value
        return None

    @staticmethod
    def _vcard_country(vcard: Any) -> Optional[str]:
        """Extract the country from a vCard adr field."""
        if not isinstance(vcard, list) or len(vcard) < 2:
            return None
        for field in vcard[1] or []:
            if isinstance(field, list) and field and field[0] == "adr" and len(field) > 3:
                value = field[3]
                if isinstance(value, list) and len(value) >= 7:
                    country = value[6]
                    if isinstance(country, str) and country:
                        return country
        return None
