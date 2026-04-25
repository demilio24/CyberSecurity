"""Tests that each collector handles network errors gracefully."""
from unittest.mock import MagicMock, patch

import requests

from src.collectors import (
    CrtShCollector,
    DnsCollector,
    IpGeoCollector,
    RdapCollector,
)


def _connection_error(*_args, **_kwargs):
    raise requests.exceptions.ConnectionError("simulated network failure")


def test_rdap_collector_handles_network_error():
    collector = RdapCollector()
    with patch("src.collectors.rdap_collector.requests.get", side_effect=_connection_error):
        result = collector.collect("example.com")
    assert "error" in result
    assert result["source"] == "RDAP"


def test_rdap_collector_handles_invalid_input():
    collector = RdapCollector()
    result = collector.collect("not a target")
    assert "error" in result
    assert result["source"] == "RDAP"


def test_dns_collector_handles_network_error():
    collector = DnsCollector()
    with patch("src.collectors.dns_collector.requests.get", side_effect=_connection_error):
        result = collector.collect("example.com")
    assert result.get("a_records") == []
    assert result.get("aaaa_records") == []
    assert result.get("has_spf") is False
    assert result.get("has_dmarc") is False


def test_dns_collector_parses_mock_response():
    collector = DnsCollector()
    mock_response = MagicMock()
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = {
        "Answer": [{"data": "93.184.216.34", "type": 1}]
    }
    with patch("src.collectors.dns_collector.requests.get", return_value=mock_response):
        result = collector.collect("example.com")
    assert "93.184.216.34" in result["a_records"]


def test_ipgeo_collector_handles_network_error():
    collector = IpGeoCollector(dns_collector=DnsCollector())
    with patch("src.collectors.ipgeo_collector.requests.get", side_effect=_connection_error), \
         patch("src.collectors.dns_collector.requests.get", side_effect=_connection_error):
        result = collector.collect("8.8.8.8")
    assert "error" in result
    assert result["source"] == "IPGeolocation"


def test_ipgeo_collector_handles_invalid_target():
    collector = IpGeoCollector()
    result = collector.collect("garbage input")
    assert "error" in result


def test_crtsh_collector_handles_network_error():
    collector = CrtShCollector()
    with patch("src.collectors.crtsh_collector.requests.get", side_effect=_connection_error):
        result = collector.collect("example.com")
    assert "error" in result
    assert result["source"] == "CertificateTransparency"


def test_crtsh_collector_skips_ip_targets():
    collector = CrtShCollector()
    result = collector.collect("8.8.8.8")
    assert result.get("not_applicable") is True
    assert result["source"] == "CertificateTransparency"
