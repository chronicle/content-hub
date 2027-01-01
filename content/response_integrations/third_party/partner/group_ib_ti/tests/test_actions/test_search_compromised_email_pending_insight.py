"""``Search Compromised Email``: an address whose lookup was started and not completed gets an insight saying so.

A pending entity gets no verdict (an incomplete answer is not "not found"), and until now no insight either: on the case
the action looked as if it had not run. The insight names the reason in the run's own fixed words, writes no property,
and is not written for an entity the run never reached.
"""

from __future__ import annotations

from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_compromised_email
from group_ib_ti.core.enrichment import PREFIX_EMAIL

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_EMAIL
from .enrich_helpers import EXPIRED_DEADLINE, run

OTHER = "user-777@example.invalid"
START = f"Group-IB TI: the lookup of e-mail {LOOKUP_EMAIL} was not completed in this run, so it has no verdict: "


def _cold_400(gib: MockGroupIBTI) -> None:
    gib.set_search_result(f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/breacheddb", "count": 1}])
    gib.fail_sequence("updated", [(400, ""), (400, ""), (400, "")])


class TestPendingInsight:
    def test_a_started_lookup_that_stays_pending_says_so_on_the_entity(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _cold_400(gib)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.json_output.json_result["summary"][
            "pending"
        ] == [LOOKUP_EMAIL]
        ((who, message, _),) = platform.insights
        assert who.lower() == LOOKUP_EMAIL.lower()
        assert message.startswith(START) and "HTTP 400" in message and message.endswith("Run the action again.")
        assert "not found" not in message and "no compromised record" not in message

    def test_nothing_is_written_onto_the_entity(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _cold_400(gib)
        target = create_entity(LOOKUP_EMAIL, EntityType.USER)
        target.additional_properties.update({
            PREFIX_EMAIL + "found": "True",
            PREFIX_EMAIL + "classification": "Malicious",
        })

        run(search_compromised_email, [target])

        assert (
            platform.updated_entities == []
            and target.additional_properties[PREFIX_EMAIL + "classification"] == "Malicious"
        )
        # The earlier found verdict is still on the entity: the insight must not tell the analyst there is none.
        ((_, message, _),) = platform.insights
        assert "the earlier verdict on the entity is kept: " in message and "no verdict" not in message

    def test_create_insight_off_writes_none(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _cold_400(gib)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Create insight": "false"})

        assert platform.insights == []

    def test_an_entity_the_run_never_reached_gets_none(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(f"email:{LOOKUP_EMAIL}", [])
        gib.set_search_result(LOOKUP_EMAIL, [])

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(OTHER, EntityType.USER)],
            input_context=EXPIRED_DEADLINE,
        )

        assert OTHER in action_output.results.json_output.json_result["summary"]["pending"]
        assert OTHER.lower() not in {who.lower() for who, _, _ in platform.insights}

    def test_a_completed_not_found_keeps_its_own_sentence(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(f"email:{LOOKUP_EMAIL}", [])
        gib.set_search_result(LOOKUP_EMAIL, [])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        ((_, message, _),) = platform.insights
        assert "no compromised record carries this address" in message and "not completed" not in message

    def test_the_reason_carries_no_re_run_twice(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _cold_400(gib)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        ((_, message, _),) = platform.insights
        assert "re-run" not in message and message.count("Run the action again.") == 1

    def test_a_reason_keeps_its_own_parentheses_balanced(self) -> None:
        from group_ib_ti.core.enrichment import ACTION_EMAIL, EARLIER_KEPT, SEARCH_LATE_WHY, Enrichment, pending_insight

        item = Enrichment(LOOKUP_EMAIL, LOOKUP_EMAIL, "email", 60, action=ACTION_EMAIL)
        item.held = True
        item.pending_reason = f"{EARLIER_KEPT} ({SEARCH_LATE_WHY.format(50.3).split(':', 1)[0]})"

        text = pending_insight(item)

        assert text.count("(") == text.count(")") and "its ~50 s limit)" in text and "kept: earlier" not in text

    def test_a_held_reason_with_nothing_in_it_still_reads_as_a_sentence(self) -> None:
        from group_ib_ti.core.enrichment import ACTION_EMAIL, EARLIER_KEPT, Enrichment, pending_insight

        item = Enrichment(LOOKUP_EMAIL, LOOKUP_EMAIL, "email", 60, action=ACTION_EMAIL)
        item.held = True
        item.pending_reason = f"{EARLIER_KEPT} ()"

        assert pending_insight(item).endswith("is kept: this run was incomplete. Run the action again.")
