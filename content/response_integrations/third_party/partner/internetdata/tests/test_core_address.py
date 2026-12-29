from __future__ import annotations

import pytest

from internetdata.core.address import (
    PLAN_FLAGS,
    detections,
    fields,
    insight,
    is_partial,
    is_suspicious,
    properties,
    public_address,
    unchecked,
)

ALL = ("vpn", "tor", "resproxy", "dcproxy", "mobproxy", "ispproxy", "pubproxy", "relay", "hosting", "cdn", "bot")


def answer(*found: str, **more: object) -> dict:
    return {f"is_{flag}": flag in found for flag in ALL} | more


@pytest.mark.parametrize("flag", ["vpn", "tor", "resproxy", "dcproxy", "mobproxy", "ispproxy", "pubproxy"])
def test_an_anonymizer_is_suspicious(flag: str) -> None:
    assert is_suspicious(answer(flag))


@pytest.mark.parametrize("flag", ["relay", "hosting", "cdn", "bot"])
def test_the_rest_are_only_shown(flag: str) -> None:
    assert not is_suspicious(answer(flag))
    assert len(detections(answer(flag))) == 1


def test_a_relay_counts_as_a_relay_alone() -> None:
    assert not is_suspicious(answer("relay", "resproxy", "pubproxy", "hosting"))
    assert is_suspicious(answer("relay", "vpn"))


def test_a_flag_the_plan_leaves_out_is_never_a_no() -> None:
    free = {"is_tor": False, "is_relay": False}
    assert is_partial(free)
    assert fields(free)["Detections"] == "None of those checked"
    assert "leaves some checks out" in insight(free)
    assert fields(answer())["Detections"] == "None"
    assert "leaves some checks out" not in insight(answer())


def test_a_name_is_never_markup() -> None:
    shown = insight(answer(company={"name": "<script>alert(1)</script>"}))
    assert "<script>" not in shown
    assert "&lt;script&gt;" in shown


def test_what_is_empty_is_left_out() -> None:
    found = properties(answer(location={"country": "SE", "country_name": "Sweden", "city": ""}, asn=None, company=None))
    assert found == {
        "InternetData_Detections": "None",
        "InternetData_Country": "Sweden",
        "InternetData_Country_Code": "SE",
    }


@pytest.mark.parametrize(
    ("text", "address"),
    [
        (" 45.83.91.1 ", "45.83.91.1"),
        ("::ffff:45.83.91.1", "45.83.91.1"),
        ("2606:4700::1111", "2606:4700::1111"),
        ("10.0.0.1", None),
        ("::ffff:10.0.0.1", None),
        ("fe80::1", None),
        ("224.0.0.251", None),
        ("ff02::1", None),
        ("example.com", None),
        ("", None),
    ],
)
def test_only_a_public_address_is_looked_up(text: str, address: str | None) -> None:
    assert public_address(text) == address


def test_a_finding_this_plan_never_checked_stays() -> None:
    earlier = {"InternetData_Detections": "VPN, Tor, Hosting", "InternetData_VPN_Provider": "NordVPN"}
    free = {"is_tor": False, "is_relay": False}
    assert unchecked(free, earlier) == {
        "InternetData_Detections": "VPN, Hosting",
        "InternetData_VPN_Provider": "NordVPN",
    }
    paid = free | {f"is_{flag}": False for flag in PLAN_FLAGS}
    assert unchecked(paid, earlier) == {}
