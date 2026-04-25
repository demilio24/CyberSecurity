"""Threat scoring and summarization helpers."""
from datetime import datetime, timezone
from typing import Any, Dict, List

from .utils import days_between, parse_iso_date

HIGH_RISK_COUNTRY_CODES: List[str] = []

CATEGORIES = [
    (0, 19, "Low"),
    (20, 49, "Medium"),
    (50, 79, "High"),
    (80, 100, "Critical"),
]


def _category(score: int) -> str:
    """Map a numeric score to its category label."""
    score = max(0, min(100, score))
    for low, high, label in CATEGORIES:
        if low <= score <= high:
            return label
    return "Low"


def compute_threat_score(results: Dict[str, Any]) -> Dict[str, Any]:
    """Compute a 0 to 100 threat indicator score from collector results.

    Args:
        results: a dictionary keyed by collector source name.

    Returns:
        A dictionary with score, category, factors, and a summary string.
    """
    rdap = results.get("RDAP", {}) if isinstance(results, dict) else {}
    dns_data = results.get("DNS", {}) if isinstance(results, dict) else {}
    cert = results.get("CertificateTransparency", {}) if isinstance(results, dict) else {}
    geo = results.get("IPGeolocation", {}) if isinstance(results, dict) else {}

    now = datetime.now(timezone.utc)
    created = parse_iso_date(rdap.get("created"))
    expires = parse_iso_date(rdap.get("expires"))
    age_days = days_between(created, now) if created else None
    days_to_expiry = days_between(now, expires) if expires else None

    factors: List[Dict[str, Any]] = []
    score = 0

    if age_days is not None and age_days < 30:
        factors.append({"factor": "Domain age under 30 days", "weight": 25, "triggered": True})
        score += 25
    else:
        factors.append({"factor": "Domain age under 30 days", "weight": 25, "triggered": False})

    if age_days is not None and 30 <= age_days < 90:
        factors.append({"factor": "Domain age under 90 days", "weight": 10, "triggered": True})
        score += 10
    else:
        factors.append({"factor": "Domain age under 90 days", "weight": 10, "triggered": False})

    has_spf = bool(dns_data.get("has_spf")) if isinstance(dns_data, dict) else False
    if dns_data and not dns_data.get("error") and not has_spf:
        factors.append({"factor": "Missing SPF record", "weight": 10, "triggered": True})
        score += 10
    else:
        factors.append({"factor": "Missing SPF record", "weight": 10, "triggered": False})

    has_dmarc = bool(dns_data.get("has_dmarc")) if isinstance(dns_data, dict) else False
    if dns_data and not dns_data.get("error") and not has_dmarc:
        factors.append({"factor": "Missing DMARC record", "weight": 10, "triggered": True})
        score += 10
    else:
        factors.append({"factor": "Missing DMARC record", "weight": 10, "triggered": False})

    subdomains = cert.get("unique_subdomains", []) if isinstance(cert, dict) else []
    many_subdomains = len(subdomains) > 50
    factors.append({
        "factor": "More than 50 unique subdomains in CT logs",
        "weight": 5,
        "triggered": many_subdomains,
    })
    if many_subdomains:
        score += 5

    geo_country = (geo.get("country_code") or "").upper() if isinstance(geo, dict) else ""
    high_risk_country = bool(HIGH_RISK_COUNTRY_CODES) and geo_country in HIGH_RISK_COUNTRY_CODES
    factors.append({
        "factor": "Hosted in high-risk country (configurable, default empty)",
        "weight": 0,
        "triggered": high_risk_country,
    })

    abuse_email = rdap.get("abuse_email") if isinstance(rdap, dict) else None
    if isinstance(rdap, dict) and not rdap.get("error") and not abuse_email:
        factors.append({"factor": "No abuse contact email in RDAP", "weight": 5, "triggered": True})
        score += 5
    else:
        factors.append({"factor": "No abuse contact email in RDAP", "weight": 5, "triggered": False})

    status_flags = [s.lower() for s in (rdap.get("status") or [])] if isinstance(rdap, dict) else []
    has_hold = any("clienthold" in s or "serverhold" in s for s in status_flags)
    factors.append({
        "factor": "Status flags include clientHold or serverHold",
        "weight": 20,
        "triggered": has_hold,
    })
    if has_hold:
        score += 20

    expires_soon = days_to_expiry is not None and 0 <= days_to_expiry < 30
    factors.append({
        "factor": "Domain expires in fewer than 30 days",
        "weight": 15,
        "triggered": expires_soon,
    })
    if expires_soon:
        score += 15

    score = max(0, min(100, score))
    category = _category(score)
    triggered_count = sum(1 for f in factors if f["triggered"])
    summary = (
        f"Threat indicator: {category} ({score}/100). "
        f"{triggered_count} of {len(factors)} risk factors triggered."
    )

    return {
        "score": score,
        "category": category,
        "factors": factors,
        "summary": summary,
        "age_days": age_days,
        "days_to_expiry": days_to_expiry,
    }


def summarize_dns(dns_data: Dict[str, Any]) -> Dict[str, Any]:
    """Return a brief summary dictionary for DNS data."""
    if not isinstance(dns_data, dict) or dns_data.get("error"):
        return {"error": dns_data.get("error", "No DNS data") if isinstance(dns_data, dict) else "No DNS data"}
    return {
        "a_count": len(dns_data.get("a_records", [])),
        "aaaa_count": len(dns_data.get("aaaa_records", [])),
        "mx_count": len(dns_data.get("mx_records", [])),
        "ns_count": len(dns_data.get("ns_records", [])),
        "txt_count": len(dns_data.get("txt_records", [])),
        "has_soa": dns_data.get("soa_record") is not None,
        "has_spf": bool(dns_data.get("has_spf")),
        "has_dmarc": bool(dns_data.get("has_dmarc")),
    }


def summarize_certs(cert_data: Dict[str, Any]) -> Dict[str, Any]:
    """Return a brief summary dictionary for certificate data."""
    if not isinstance(cert_data, dict) or cert_data.get("error"):
        return {"error": cert_data.get("error", "No cert data") if isinstance(cert_data, dict) else "No cert data"}
    return {
        "total_certificates": cert_data.get("total_certificates", 0),
        "unique_subdomain_count": len(cert_data.get("unique_subdomains", [])),
        "issuer_count": len(cert_data.get("issuers", [])),
        "earliest": cert_data.get("earliest_cert_date"),
        "latest": cert_data.get("latest_cert_date"),
    }


def record_type_counts(dns_data: Dict[str, Any]) -> Dict[str, int]:
    """Return record counts per DNS type for chart rendering."""
    if not isinstance(dns_data, dict) or dns_data.get("error"):
        return {"A": 0, "AAAA": 0, "MX": 0, "NS": 0, "TXT": 0, "SOA": 0}
    return {
        "A": len(dns_data.get("a_records", [])),
        "AAAA": len(dns_data.get("aaaa_records", [])),
        "MX": len(dns_data.get("mx_records", [])),
        "NS": len(dns_data.get("ns_records", [])),
        "TXT": len(dns_data.get("txt_records", [])),
        "SOA": 1 if dns_data.get("soa_record") else 0,
    }
