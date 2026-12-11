from __future__ import annotations

from elliot_by_vision.core.intel import (
    is_public_ip,
    normalise_domain,
    read_domain_profile,
    read_ip_profile,
)
from elliot_by_vision.tests.common import C2_IP, HIGH_RISK_DOMAIN, RESOLVER_IP, fixture


def test_c2_profile() -> None:
    facts = read_ip_profile(C2_IP, fixture("ip_c2.json"))

    assert facts.high
    assert facts.c2_family == "Adaptix"
    assert facts.class_tags[0][1] == "Vision: C2 (Adaptix)"


def test_public_resolver_is_not_high_risk() -> None:
    facts = read_ip_profile(RESOLVER_IP, fixture("ip_resolver.json"))

    assert not facts.high


def test_high_risk_domain_profile() -> None:
    facts = read_domain_profile(HIGH_RISK_DOMAIN, fixture("domain_high_risk.json"))

    assert facts.high
    assert "suspicious-tld" in facts.tags


def test_public_ip_filter() -> None:
    assert is_public_ip(C2_IP)
    assert not is_public_ip("10.0.0.1")
    assert not is_public_ip("203.0.113.5")
    assert not is_public_ip("224.0.0.1")
    assert not is_public_ip("not-an-ip")


def test_normalise_domain() -> None:
    assert normalise_domain(" Login.Example.COM. ") == "login.example.com"
