"""Insights without a condition on Enrich IoC, Get Risk Score, Search Compromised Email and Search CVE.

- With `Create insight` on, every entity the action looked up gets exactly one insight, whatever the outcome.
- Entities not looked up (private / internal values, IPv6 on Get Risk Score, an unscorable URL host) get none;
  `GIB_TI_<prefix>_looked_up` says which.
- The suspicious flag still follows the threshold: `GIB_TI_<prefix>_threshold`.
- The first sentence of each outcome's text (texts).
- An insight's text never reaches a log line.
"""

from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import enrich_ioc, get_risk_score, search_compromised_email, search_cve
from group_ib_ti.core.enrichment import PREFIX_CVE, PREFIX_EMAIL, PREFIX_IOC, PREFIX_SCORE

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..fixtures.generate import LOOKUP_CVE, LOOKUP_EMAIL, LOOKUP_IP
from .enrich_helpers import entity, platform_props, run

EMPTY_PAGE = {"count": 0, "items": [], "seqUpdate": 0}


def _messages(platform: PlatformWrites) -> dict[str, str]:
    return {who.lower(): message for who, message, _ in platform.insights}


class TestEnrichIoC:
    def test_suspicious(self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites) -> None:
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        (message,) = _messages(platform).values()
        assert message.startswith(
            f"Group-IB TI: IP {LOOKUP_IP} has risk score 95/100 (Malicious, source: feed) - at or above the threshold "
            f"of 60."
        )
        assert "SynthLoader" in message  # the trailing context is kept on every found form

    def test_not_suspicious_still_gets_one(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": "96"})
        (message,) = _messages(platform).values()
        assert message.startswith(
            f"Group-IB TI: IP {LOOKUP_IP} has risk score 95/100 (Malicious, source: feed) - below the threshold of 96."
        )
        assert platform.updated_entities[0].is_suspicious is False  # The flag still follows the threshold

    def test_found_without_a_score(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = load_fixture("ioc_primary_lookup_ip_hit.json")
        for element in page["items"][0]["ip"]:
            element.pop("riskScore", None)
        gib.set_updated_pages("ioc/primary", [page])
        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        (message,) = _messages(platform).values()
        assert message.startswith(
            f"Group-IB TI: IP {LOOKUP_IP} is in ioc/primary without a risk score - treat as alert-only."
        )

    def test_not_found(self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites) -> None:
        gib.set_updated_pages("ioc/primary", [EMPTY_PAGE])
        run(enrich_ioc, [create_entity("198.51.100.77", EntityType.ADDRESS)])
        assert _messages(platform) == {"198.51.100.77": "Group-IB TI: IP 198.51.100.77 was not found in ioc/primary."}

    def test_entities_not_looked_up_get_none_and_say_so(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("ioc/primary", [EMPTY_PAGE])
        run(
            enrich_ioc,
            [
                create_entity("10.0.0.1", EntityType.ADDRESS),
                create_entity("fileserver.corp.local", EntityType.HOSTNAME),
                create_entity("198.51.100.77", EntityType.ADDRESS),
            ],
        )
        # A value not looked up is told why, once per entity.
        messages = _messages(platform)
        assert set(messages) == {"198.51.100.77", "10.0.0.1", "fileserver.corp.local"}
        assert (
            " was not looked up - private" in messages["10.0.0.1"]
            and " was not looked up - internal" in messages["fileserver.corp.local"]
        )
        rows = action_output.results.json_output.json_result["entities"]
        looked = {r["value"]: platform_props(platform, r)[PREFIX_IOC + "looked_up"] for r in rows}
        assert looked == {"10.0.0.1": "False", "fileserver.corp.local": "False", "198.51.100.77": "True"}

    def test_the_threshold_property(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": "70"})
        assert platform_props(platform, entity(action_output))[PREFIX_IOC + "threshold"] == "70"

    def test_off_writes_none(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("ioc/primary", [EMPTY_PAGE])
        run(enrich_ioc, [create_entity("198.51.100.77", EntityType.ADDRESS)], {"Create insight": "false"})
        assert (
            platform.insights == []
            and platform_props(platform, entity(action_output))[PREFIX_IOC + "looked_up"] == "True"
        )

    def test_no_insight_text_reaches_the_log(
        self,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
        with caplog.at_level("DEBUG"):
            run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": "96"})
        (message,) = _messages(platform).values()
        assert (
            "below the threshold" in message
            and "below the threshold" not in caplog.text
            and "SynthLoader" not in caplog.text
        )


class TestGetRiskScore:
    def test_not_suspicious_still_gets_one(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": "80"})
        (message,) = _messages(platform).values()
        assert message.startswith(
            f"Group-IB TI: IP {LOOKUP_IP} has risk score 75/100 (High, source: api) - below the threshold of 80."
        )
        assert platform.updated_entities[0].is_suspicious is False

    def test_suspicious(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        (message,) = _messages(platform).values()
        assert message.startswith(
            f"Group-IB TI: IP {LOOKUP_IP} has risk score 75/100 (High, source: api) - at or above the threshold of 60."
        )

    def test_ipv6_private_and_internal_are_not_looked_up(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        # Get Risk Score never sends IPv6 (scoring is IPv4 only) - "no score" must not read as a verdict.
        run(
            get_risk_score,
            [
                create_entity("2001:db8::1", EntityType.ADDRESS),
                create_entity("10.0.0.1", EntityType.ADDRESS),
                create_entity("fileserver.corp.local", EntityType.HOSTNAME),
            ],
        )
        # Each is told why it was not looked up - never a score sentence.
        assert len(platform.insights) == 3 and all(
            " was not looked up - " in message and "risk score" not in message for _, message, _ in platform.insights
        )
        rows = action_output.results.json_output.json_result["entities"]
        assert all(platform_props(platform, r)[PREFIX_SCORE + "looked_up"] == "False" for r in rows)

    def test_the_threshold_and_looked_up_properties(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": "65"})
        props = platform_props(platform, entity(action_output))
        assert props[PREFIX_SCORE + "threshold"] == "65" and props[PREFIX_SCORE + "looked_up"] == "True"


class TestGetRiskScoreRows:
    """The Get Risk Score outcomes checked on their exact text."""

    def test_a_whole_route_refusal_writes_no_insight_and_says_so_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.scoring["ip"] = (403, {"code": 403, "message": "synthetic refusal"})
        run(
            get_risk_score,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("example.net", EntityType.HOSTNAME)],
        )
        messages = _messages(platform)
        assert set(messages) == {"example.net"}  # the IP's route refused for the whole run: no insight for it
        assert "scoring/ip answered HTTP 403" in action_output.results.output_message

    def test_a_transient_refusal_gets_the_could_not_score_text(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail("scoring", 403, {"code": 1, "message": "synthetic"}, after=1)
        run(
            get_risk_score, [create_entity(f"198.51.100.{i}", EntityType.ADDRESS) for i in range(1, 52)]
        )  # batches of 50, 1
        messages = _messages(platform)
        assert messages["198.51.100.51"].startswith("Group-IB TI could not score IP 198.51.100.51: ")
        assert "earlier batch" in messages["198.51.100.51"]

    def test_a_score_of_zero_reads_as_no_data(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.scoring["ip"] = (200, {"items": {LOOKUP_IP: {"ip": LOOKUP_IP, "riskScore": 0}}})
        run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert _messages(platform) == {
            LOOKUP_IP: f"Group-IB TI: IP {LOOKUP_IP} has risk score 0/100 (Unknown: no data, not benign)."
        }

    def test_a_url_is_scored_by_its_host_and_says_so(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        url = "http://example.net/path"
        run(get_risk_score, [create_entity(url, EntityType.URL)])
        (message,) = _messages(platform).values()
        assert ", score of its host example.net) - " in message


class TestSearchCompromisedEmail:
    def test_not_found_gets_one(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        other = "user-999@example.invalid"
        gib.set_search_result(
            f"email:{other}", load_fixture("search_200_email.json")
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("updated_compromised_breacheddb_page.json")])
        run(search_compromised_email, [create_entity(other, EntityType.USER)])
        assert _messages(platform) == {
            other: f"Group-IB TI: e-mail {other} - no compromised record carries this address."
        }  # text
        props = platform_props(platform, entity(action_output))
        assert props[PREFIX_EMAIL + "looked_up"] == "True" and PREFIX_EMAIL + "threshold" in props

    def test_found_is_labelled_e_mail(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", load_fixture("search_200_email.json")
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])
        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Suspicious threshold": "90"})
        (message,) = _messages(platform).values()
        assert message.startswith(
            f"Group-IB TI: e-mail {LOOKUP_EMAIL} has risk score 80/100 (Malicious, source: derived) - below the "
            f"threshold of 90."
        )


class TestSearchCVE:
    def test_not_found_gets_one(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [EMPTY_PAGE])
        run(search_cve, [create_entity("CVE-2026-9999", EntityType.CVE)])
        assert _messages(platform) == {
            "cve-2026-9999": "Group-IB TI: CVE CVE-2026-9999 was not found in osi/vulnerability."
        }

    def test_found_without_a_score_gets_one(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The first item of osi_vulnerability_lookup_page.json is the CVE's own record (scored); the "found
        # without
        # a score" case is the unrelated advisory of the mixed page, as in test_search_cve.py.
        page = load_fixture("osi_vulnerability_lookup_mixed_page.json")
        advisory = page["items"][0]
        advisory["cveList"] = ["CVE-2026-0002"]
        page["items"] = [advisory]
        gib.set_updated_pages("osi/vulnerability", [page])
        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])
        (message,) = _messages(platform).values()
        assert message.startswith(f"Group-IB TI: CVE {LOOKUP_CVE} is in Group-IB TI without a risk score.")

    def test_threshold_and_looked_up(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_page.json")])
        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])
        props = platform_props(platform, entity(action_output))
        assert props[PREFIX_CVE + "threshold"] == "60" and props[PREFIX_CVE + "looked_up"] == "True"
