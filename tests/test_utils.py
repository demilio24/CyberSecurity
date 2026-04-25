"""Tests for src.utils."""
import pytest

from src.utils import (
    classify_target,
    is_valid_domain,
    is_valid_ip,
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_target,
)


@pytest.mark.parametrize("value", ["example.com", "sub.example.co.uk", "a-b.example.org", "google.com"])
def test_valid_domains(value):
    assert is_valid_domain(value)


@pytest.mark.parametrize("value", ["", "not a domain", "...", "-bad.com", "a..b.com", "example", "999.999.999.999"])
def test_invalid_domains(value):
    assert not is_valid_domain(value)


def test_valid_ipv4():
    assert is_valid_ipv4("8.8.8.8")
    assert is_valid_ipv4("0.0.0.0")
    assert is_valid_ipv4("255.255.255.255")


def test_invalid_ipv4():
    assert not is_valid_ipv4("999.999.999.999")
    assert not is_valid_ipv4("1.2.3")
    assert not is_valid_ipv4("not.an.ip")
    assert not is_valid_ipv4("")


def test_valid_ipv6():
    assert is_valid_ipv6("2001:4860:4860::8888")
    assert is_valid_ipv6("::1")


def test_invalid_ipv6():
    assert not is_valid_ipv6("2001::abcd::1234")
    assert not is_valid_ipv6("not-an-ipv6")


def test_is_valid_ip_combined():
    assert is_valid_ip("8.8.8.8")
    assert is_valid_ip("2001:4860:4860::8888")
    assert not is_valid_ip("example.com")


def test_is_valid_target_accepts_all_valid_kinds():
    assert is_valid_target("example.com")
    assert is_valid_target("8.8.8.8")
    assert is_valid_target("2001:4860:4860::8888")


def test_is_valid_target_rejects_invalid():
    assert not is_valid_target("")
    assert not is_valid_target("999.999.999.999")
    assert not is_valid_target("not a domain")


def test_classify_target():
    assert classify_target("example.com") == "domain"
    assert classify_target("8.8.8.8") == "ipv4"
    assert classify_target("2001:4860:4860::8888") == "ipv6"
    assert classify_target("garbage input") is None
