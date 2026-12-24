"""``Summarize IoC`` on a value the lookups never sent: the summary says why, and claims no lookup that did not happen.

An internal address or host name is skipped by Enrich IoC, Get Risk Score and Get WHOIS alike. "not looked up" alone
does not say why, "no WHOIS record" reads as an asked question, and a "Checked" time reads as a lookup.
"""

from __future__ import annotations

import pytest
from integration_testing.platform.script_output import MockActionOutput

from ..common import EntityType
from ..conftest import PlatformWrites
from .enrich_helpers import run
from .test_summarize_ioc import IOC, SCORE, WHOIS_IP, _entity, _insights, _module

PRIVATE_IP = "10.0.0.28"
IPV6 = "2001:db8::7"
SKIPPED_IOC = {
    "found": "False",
    "score": "",
    "is_suspicious": "False",
    "looked_up": "False",
    "threshold": "60",
    "enriched_at": "2026-11-20T12:09:08+00:00",
}
SKIPPED_SCORE = {
    "score": "",
    "score_source": "none",
    "is_suspicious": "False",
    "looked_up": "False",
    "threshold": "60",
    "scored_at": "2026-11-20T12:09:12+00:00",
}
SKIPPED_WHOIS = {
    "found": "False",
    "too_large": "False",
    "checked_at": "2026-11-20T12:09:21+00:00",
    "notes": "not looked up: private, loopback or link-local address: Group-IB has no intelligence on it",
}
IP_WHY = "private, loopback or link-local address, not sent to Group-IB: there is no intelligence on it"
HOST_WHY = "internal or single-label host name, not sent to Group-IB: there is no intelligence on it"


def _text(platform: PlatformWrites) -> str:
    (text,) = _insights(platform).values()
    return text


class TestAnInternalValue:
    def test_a_private_ip_all_three_actions_skipped(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(
            _module(),
            [_entity(PRIVATE_IP, EntityType.ADDRESS, ioc=SKIPPED_IOC, score=SKIPPED_SCORE, whois=SKIPPED_WHOIS)],
        )

        assert _text(platform) == "\n".join([
            f"Group-IB TI summary - IP {PRIVATE_IP}",
            f"Verdict: no verdict - {IP_WHY}",
            "Not looked up for that reason: Enrich IoC, Get Risk Score, Get WHOIS",
        ])

    def test_no_whois_answer_and_no_checked_time_is_claimed(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(
            _module(),
            [_entity(PRIVATE_IP, EntityType.ADDRESS, ioc=SKIPPED_IOC, score=SKIPPED_SCORE, whois=SKIPPED_WHOIS)],
        )

        text = _text(platform)
        assert "no WHOIS record" not in text and "Checked:" not in text and "2026-11-20" not in text

    def test_an_action_that_did_not_run_is_still_named_as_not_run(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(_module(), [_entity(PRIVATE_IP, EntityType.ADDRESS, ioc=SKIPPED_IOC)])

        lines = _text(platform).split("\n")
        assert lines[1] == f"Verdict: no verdict - {IP_WHY}"
        assert (
            lines[2] == "Not looked up for that reason: Enrich IoC" and lines[3] == "Not run: Get Risk Score, Get WHOIS"
        )

    def test_an_internal_host_name(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(_module(), [_entity("fileserver.corp", EntityType.HOSTNAME, ioc=SKIPPED_IOC, score=SKIPPED_SCORE)])

        lines = _text(platform).split("\n")
        assert (
            lines[1] == f"Verdict: no verdict - {HOST_WHY}"
            and lines[2] == "Not looked up for that reason: Enrich IoC, Get Risk Score"
        )

    def test_a_url_on_an_internal_host(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(_module(), [_entity("http://10.0.0.28/login", EntityType.URL, ioc=SKIPPED_IOC, score=SKIPPED_SCORE)])

        assert _text(platform).split("\n")[1] == f"Verdict: no verdict - the URL's host is a {IP_WHY}"

    def test_the_json_verdict_is_unchanged(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(
            _module(),
            [_entity(PRIVATE_IP, EntityType.ADDRESS, ioc=SKIPPED_IOC, score=SKIPPED_SCORE, whois=SKIPPED_WHOIS)],
        )

        (row,) = action_output.results.json_output.json_result["entities"]
        assert row["verdict"] == "no_verdict" and row["not_run"] == []


class TestOnePartSkipped:
    def test_an_ipv6_address_is_not_scored_and_the_line_says_so(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(_module(), [_entity(IPV6, EntityType.ADDRESS, ioc=IOC, score=SKIPPED_SCORE, whois=WHOIS_IP)])

        text = _text(platform)
        verdict = next(line for line in text.split("\n") if line.startswith("Verdict:"))
        assert (
            "Get Risk Score: not looked up (IPv6 addresses are not scored)" in verdict
            and "Enrich IoC 95/100" in verdict
        )
        assert "Not looked up for that reason" not in text
        checked = next(line for line in text.split("\n") if line.startswith("Checked:"))
        assert "Enrich IoC" in checked and "WHOIS" in checked and "Get Risk Score" not in checked

    @pytest.mark.parametrize("part", ["ioc", "score"])
    def test_a_public_value_skipped_for_an_unknown_reason_keeps_the_plain_words(
        self, part, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        parts = {"ioc": IOC, "score": SCORE, part: SKIPPED_IOC if part == "ioc" else SKIPPED_SCORE}
        run(_module(), [_entity("198.51.100.7", EntityType.ADDRESS, **parts)])

        name = "Enrich IoC" if part == "ioc" else "Get Risk Score"
        assert f"{name}: not looked up" in _text(platform) and f"{name}: not looked up (" not in _text(platform)
