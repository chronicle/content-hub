"""A value the IoC actions do not send to Group-IB: the run says so, and the entity is told once.

Before, Enrich IoC on a private address answered "Enriched 1 of 1 IoC entities" and wrote no insight - the action looked
as if it had done nothing, and its message claimed an enrichment that was never made. Now the message counts only what
was looked up and names what was skipped and why; the entity gets one insight with the reason - once, whichever of
the Group-IB actions reaches it first, and not again on a re-run.
"""

from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from group_ib_ti.actions import enrich_ioc, get_risk_score, get_whois, search_ti

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession
from ..fixtures.generate import LOOKUP_IP
from .enrich_helpers import run

PRIVATE = "192.168.1.85"
WHY_MESSAGE = "private, loopback or link-local address (not sent to Group-IB: there is no intelligence on it)"
INSIGHT = (
    f"Group-IB TI: IP {PRIVATE} was not looked up - private, loopback or link-local address, not sent to "
    f"Group-IB: there is no intelligence on it."
)


def _private():
    return create_entity(PRIVATE, EntityType.ADDRESS)


def _texts(platform: PlatformWrites) -> list[str]:
    return [message for _, message, _ in platform.insights]


class TestTheRunSaysIt:
    def test_enrich_ioc_counts_only_what_it_looked_up_and_names_the_rest(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
    ) -> None:
        run(enrich_ioc, [_private()])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert results.output_message.startswith(
            "Enriched 0 of 1 IoC entities (0 found in Group-IB TI, 0 suspicious at threshold 60)."
        )
        assert f"1 entity not looked up: {WHY_MESSAGE}." in results.output_message
        assert gib_session.request_history == [] or not any(
            "/ioc/primary" in r.request.url.path for r in gib_session.request_history
        )

    def test_a_public_and_a_private_value(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(
            enrich_ioc,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS), _private(), create_entity("10.0.0.9", EntityType.ADDRESS)],
        )

        message = action_output.results.output_message
        assert (
            message.startswith("Enriched 1 of 3 IoC entities")
            and f"2 entities not looked up: {WHY_MESSAGE}." in message
        )

    @pytest.mark.parametrize(
        ("action", "start"),
        [(get_risk_score, "Scored 0 of 1"), (get_whois, "Looked up 0 of 1"), (search_ti, "Searched 0 of 1")],
        ids=["score", "whois", "search"],
    )
    def test_the_other_ioc_actions_give_the_reason_too(
        self, action, start, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(action, [_private()])

        message = action_output.results.output_message
        assert message.startswith(start) and f"1 entity not looked up: {WHY_MESSAGE}." in message, message

    def test_an_internal_host_name_and_an_address_are_named_separately(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(enrich_ioc, [_private(), create_entity("fileserver.corp.local", EntityType.HOSTNAME)])

        message = action_output.results.output_message
        assert f"1 entity not looked up: {WHY_MESSAGE}" in message
        assert (
            "1 entity not looked up: internal or single-label host name (not sent to Group-IB: there is no "
            "intelligence on it)" in message
        )


class TestTheEntityIsToldOnce:
    def test_the_first_action_writes_the_insight(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(enrich_ioc, [_private()])

        assert _texts(platform) == [INSIGHT]

    def test_every_ioc_action_can_be_the_first(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        for action in (get_risk_score, get_whois, search_ti):
            platform.insights.clear()
            run(action, [_private()])
            assert _texts(platform) == [INSIGHT], action.__name__

    def test_the_next_action_on_the_same_entity_stays_quiet(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        target = _private()
        run(enrich_ioc, [target])
        for action in (get_risk_score, get_whois, search_ti):
            run(action, [target])

        assert _texts(platform) == [INSIGHT]

    def test_a_re_run_of_the_same_action_stays_quiet(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        target = _private()
        run(enrich_ioc, [target])
        run(enrich_ioc, [target])

        assert _texts(platform) == [INSIGHT]

    def test_create_insight_off_writes_none(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(enrich_ioc, [_private()], {"Create insight": "false"})

        assert _texts(platform) == [] and "not looked up" in action_output.results.output_message

    def test_an_ipv6_address_get_risk_score_does_not_score_is_told_why(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(get_risk_score, [create_entity("2001:db8::7", EntityType.ADDRESS)])

        assert _texts(platform) == [
            "Group-IB TI: IP 2001:db8::7 was not looked up - IPv6 is not supported by scoring/ip (the API answers a "
            "meaningless 0)."
        ]
        assert "1 entity not looked up: IPv6 is not supported by scoring/ip" in action_output.results.output_message


class TestTheEdges:
    def test_search_ti_first_cannot_mark_the_entity_so_the_next_action_says_it_again(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Search TI writes nothing onto the entity: the documented exception to "once".
        target = _private()
        run(search_ti, [target])
        run(enrich_ioc, [target])
        run(get_whois, [target])

        assert _texts(platform) == [INSIGHT, INSIGHT]

    def test_a_property_of_another_integration_carrying_the_words_does_not_silence_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        target = _private()
        target.additional_properties["OtherVendor_note"] = (
            "private, loopback or link-local address: Group-IB has no intelligence on it"
        )

        run(enrich_ioc, [target])

        assert _texts(platform) == [INSIGHT]

    def test_a_value_that_was_sent_and_not_echoed_is_not_called_not_looked_up(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        from group_ib_ti.core.enrichment import ACTION_SCORE, SOURCE_NONE, Enrichment, Score, skip_reason

        item = Enrichment(LOOKUP_IP, LOOKUP_IP, "ip", 60, action=ACTION_SCORE)
        item.done = item.queried = True
        item.score = Score(None, SOURCE_NONE, "scoring/ip did not return this value")

        assert skip_reason(item) is None
        item.queried = False
        assert skip_reason(item) == "scoring/ip did not return this value"


class TestTheResultCountsWhatTheMessageCounts:
    """``summary.scored`` / ``summary.enriched`` count the values Group-IB was asked about and answered for, as the
    output message does. A value that was never sent is counted in ``summary.not_looked_up``."""

    def _summary(self, action_output: MockActionOutput) -> dict:
        return action_output.results.json_output.json_result["summary"]

    def test_get_risk_score_does_not_count_a_value_it_never_sent(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(get_risk_score, [_private()])

        summary = self._summary(action_output)
        assert action_output.results.output_message.startswith("Scored 0 of 1")
        assert (summary["scored"], summary["not_looked_up"], summary["unavailable"], summary["total"]) == (0, 1, 0, 1)

    def test_an_ipv6_address_is_not_scored_either(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(get_risk_score, [create_entity("2001:db8::1", EntityType.ADDRESS)])

        summary = self._summary(action_output)
        assert (summary["scored"], summary["not_looked_up"]) == (0, 1)

    def test_enrich_ioc_does_not_count_it_as_enriched(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(enrich_ioc, [_private()])

        summary = self._summary(action_output)
        assert action_output.results.output_message.startswith("Enriched 0 of 1")
        assert (summary["enriched"], summary["not_looked_up"], summary["total"]) == (0, 1, 1)

    @pytest.mark.parametrize(("action", "counted"), [(get_risk_score, "scored"), (enrich_ioc, "enriched")])
    def test_the_counters_add_up_to_the_total_on_a_mixed_run(
        self, action, counted, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(
            action,
            [
                create_entity(LOOKUP_IP, EntityType.ADDRESS),
                _private(),
                create_entity("10.0.0.9", EntityType.ADDRESS),
                create_entity("a" * 64, EntityType.FILEHASH) if action is get_risk_score else _private_two(),
            ],
        )

        summary = self._summary(action_output)
        parts = (
            summary[counted]
            + summary.get("unavailable", 0)
            + summary["not_looked_up"]
            + len(summary["pending"])
            + len(summary["skipped"])
        )
        assert parts == summary["total"] == 4 and summary[counted] == 1, summary


def _private_two():
    return create_entity("172.16.0.5", EntityType.ADDRESS)
