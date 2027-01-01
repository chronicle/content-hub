"""Summarize IoC on an IP inside a remembered too-large WHOIS range."""

from __future__ import annotations

from group_ib_ti.core.enrichment import KIND_IP, WHOIS_INSIDE_TOO_LARGE
from group_ib_ti.core.ioc_summary import summary_text
from group_ib_ti.core.transport import RESPONSE_BYTE_CAPS


def test_an_ip_inside_a_too_large_range_is_said_not_asked() -> None:
    # The line must not say "only the part before the history was read" when nothing was asked
    # (such an IP is not sent and gets no inherited range or provider).
    cap = RESPONSE_BYTE_CAPS["utils/graph"] // (1024 * 1024)
    whois = {
        "too_large": "True",
        "found": "",
        "notes": WHOIS_INSIDE_TOO_LARGE.format(cap),
        "checked_at": "2026-11-05T00:00:00+00:00",
    }
    text, _verdict, _not_run = summary_text(KIND_IP, "198.51.100.7", {"ioc": None, "score": None, "whois": whois})
    assert "WHOIS: not asked: inside a range whose WHOIS record is too large" in text
    assert "only the part before the history was read" not in text


def test_a_too_large_answer_still_says_what_was_read() -> None:
    whois = {
        "too_large": "True",
        "found": "",
        "range": "198.51.100.0 - 198.51.100.255",
        "provider": "Example ISP",
        "checked_at": "2026-11-05T00:00:00+00:00",
    }
    text, _verdict, _not_run = summary_text(KIND_IP, "198.51.100.7", {"ioc": None, "score": None, "whois": whois})
    assert "only the part before the history was read" in text
