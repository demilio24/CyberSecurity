"""Input validation and helper utilities."""
import ipaddress
import re
from datetime import datetime, timezone
from typing import Optional

USER_AGENT: str = "OSINT-Dashboard/1.0 (Educational; github.com/demilio24/CyberSecurity)"
HTTP_TIMEOUT: int = 10

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)


def is_valid_domain(value: str) -> bool:
    """Return True if value is a syntactically valid domain name (RFC 1035 simplified)."""
    if not isinstance(value, str):
        return False
    value = value.strip().lower()
    if not value or len(value) > 253:
        return False
    return bool(DOMAIN_REGEX.match(value))


def is_valid_ipv4(value: str) -> bool:
    """Return True if value is a valid IPv4 address."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def is_valid_ipv6(value: str) -> bool:
    """Return True if value is a valid IPv6 address."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv6Address(value.strip())
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def is_valid_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    return is_valid_ipv4(value) or is_valid_ipv6(value)


def classify_target(value: str) -> Optional[str]:
    """Classify input as 'domain', 'ipv4', 'ipv6', or None for invalid input."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if is_valid_ipv4(value):
        return "ipv4"
    if is_valid_ipv6(value):
        return "ipv6"
    if is_valid_domain(value):
        return "domain"
    return None


def is_valid_target(value: str) -> bool:
    """Return True if value is a valid domain, IPv4, or IPv6 address."""
    return classify_target(value) is not None


def now_iso() -> str:
    """Return current UTC time as an ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_iso_date(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO 8601 date string. Return None if value is None or unparseable."""
    if not value:
        return None
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None


def days_between(start: Optional[datetime], end: Optional[datetime]) -> Optional[int]:
    """Return the number of days between two datetimes, or None if either is missing."""
    if start is None or end is None:
        return None
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    return (end - start).days
