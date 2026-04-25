"""Tests for analysis.compute_threat_score."""
from datetime import datetime, timedelta, timezone

from src.analysis import (
    compute_threat_score,
    record_type_counts,
    summarize_certs,
    summarize_dns,
)


def _iso(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")


def _healthy_fixture() -> dict:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return {
        "RDAP": {
            "source": "RDAP",
            "registrar": "Healthy Registrar",
            "created": _iso(now - timedelta(days=365 * 5)),
            "expires": _iso(now + timedelta(days=365)),
            "updated": _iso(now - timedelta(days=10)),
            "nameservers": ["ns1.example.com", "ns2.example.com"],
            "status": ["clientTransferProhibited"],
            "country": "US",
            "abuse_email": "abuse@example.com",
        },
        "DNS": {
            "source": "DNS",
            "a_records": ["93.184.216.34"],
            "aaaa_records": [],
            "mx_records": [{"priority": 10, "host": "mail.example.com"}],
            "ns_records": ["ns1.example.com"],
            "txt_records": ["v=spf1 -all"],
            "soa_record": {"primary_ns": "ns1.example.com"},
            "has_spf": True,
            "has_dmarc": True,
            "dmarc_records": ["v=DMARC1; p=reject"],
        },
        "IPGeolocation": {
            "source": "IPGeolocation",
            "country": "United States",
            "country_code": "US",
        },
        "CertificateTransparency": {
            "source": "CertificateTransparency",
            "total_certificates": 12,
            "unique_subdomains": ["www.example.com"],
            "issuers": ["Let's Encrypt"],
        },
    }


def _critical_fixture() -> dict:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return {
        "RDAP": {
            "source": "RDAP",
            "registrar": "Suspicious Reg",
            "created": _iso(now - timedelta(days=10)),
            "expires": _iso(now + timedelta(days=15)),
            "updated": _iso(now - timedelta(days=2)),
            "nameservers": [],
            "status": ["clientHold"],
            "country": "ZZ",
            "abuse_email": None,
        },
        "DNS": {
            "source": "DNS",
            "a_records": ["1.2.3.4"],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": [],
            "txt_records": [],
            "soa_record": None,
            "has_spf": False,
            "has_dmarc": False,
            "dmarc_records": [],
        },
        "IPGeolocation": {
            "source": "IPGeolocation",
            "country": "Nowhere",
            "country_code": "ZZ",
        },
        "CertificateTransparency": {
            "source": "CertificateTransparency",
            "total_certificates": 200,
            "unique_subdomains": [f"sub{i}.example.com" for i in range(75)],
            "issuers": ["Unknown CA"],
        },
    }


def test_threat_score_low_for_healthy_domain():
    result = compute_threat_score(_healthy_fixture())
    assert result["category"] == "Low"
    assert result["score"] < 20


def test_threat_score_critical_for_bad_fixture():
    result = compute_threat_score(_critical_fixture())
    assert result["score"] >= 80
    assert result["category"] == "Critical"


def test_threat_score_returns_factor_breakdown():
    result = compute_threat_score(_healthy_fixture())
    factors = {f["factor"]: f for f in result["factors"]}
    assert "Missing SPF record" in factors
    assert "Missing DMARC record" in factors
    assert factors["Missing SPF record"]["triggered"] is False


def test_summarize_dns_counts():
    summary = summarize_dns(_healthy_fixture()["DNS"])
    assert summary["a_count"] == 1
    assert summary["mx_count"] == 1
    assert summary["has_spf"] is True


def test_summarize_certs_counts():
    summary = summarize_certs(_healthy_fixture()["CertificateTransparency"])
    assert summary["total_certificates"] == 12
    assert summary["unique_subdomain_count"] == 1


def test_record_type_counts_returns_all_keys():
    counts = record_type_counts(_healthy_fixture()["DNS"])
    for key in ["A", "AAAA", "MX", "NS", "TXT", "SOA"]:
        assert key in counts
