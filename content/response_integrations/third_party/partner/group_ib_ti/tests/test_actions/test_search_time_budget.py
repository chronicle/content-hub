"""``/search`` answers cut at ~50 s, Search Compromised Email on ``compromised/breacheddb``, the per-entity time
budget on the transport.

What is behind the numbers: ``/search?q=<address>`` stops at
~50 s with ``null`` or a partial list; ``q=email:<address>`` names ``compromised/breached`` in < 5 s; a cold direct
breacheddb pull takes 48-60 s and often answers an empty-body 400 or drops at 60 s.

Every value here is synthetic (example.invalid addresses, TEST-NET IPs).
"""

from __future__ import annotations

import json
import logging

import pytest
import requests
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import enrich_ioc, search_compromised_email, search_ti
from group_ib_ti.core.enrichment import PREFIX_EMAIL

from ..common import INTEGRATION_PATH, EntityType, note_is
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import LOOKUP_EMAIL, LOOKUP_IP, LOOKUP_URL
from .enrich_helpers import FakeClock, deadline_in, entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

EMAIL_Q = f"email:{LOOKUP_EMAIL}"
BREACHED = "compromised/breacheddb"
ACCOUNTS = "compromised/account_group"
DEADLINE_MARKER = "Group-IB run time budget spent"  # core.transport.DEADLINE_MARKER
SLOW_SENTENCE = "Group-IB /search did not finish (~50 s limit): other collections may also mention it"


def _clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    clock = FakeClock()
    monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
    monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
    return clock


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [{"apiPath": path, "count": count} for path, count in pairs]


def _accounts_page() -> dict:
    return load_fixture("updated_compromised_account_group_page.json")


def _breached_page() -> dict:
    return load_fixture("compromised_breacheddb_lookup_email_page.json")


def _search_queries(gib_session: GroupIBTISession) -> list[str]:
    return [query_params(r.request)["q"] for r in gib_session.request_history if r.request.url.path.endswith("/search")]


def _updated_calls(gib_session: GroupIBTISession, collection: str) -> int:
    return len([r for r in gib_session.request_history if r.request.url.path.endswith(f"/{collection}/updated")])


def _ticking_faults(gib: MockGroupIBTI, clock: FakeClock, seconds: float) -> None:
    """Every scripted /updated answer (a 400 included - the mock calls ``on_updated`` for served pages only) costs
    ``seconds`` on the fake clock."""
    original = gib.fault_for

    def fault_for(route: str):
        if route == "updated":
            clock.now += seconds
        return original(route)

    gib.fault_for = fault_for


def _with_earlier_verdict(identifier: str):
    e = create_entity(identifier, EntityType.USER)
    e.additional_properties.update({
        PREFIX_EMAIL + "found": "True",
        PREFIX_EMAIL + "classification": "Malicious",
        PREFIX_EMAIL + "score": "80",
    })
    return e


# -- A timed-out /search is "unknown", never "nothing found" ------------------------------------------------------


class TestSearchCompromisedEmail:
    def test_a_null_after_45_s_is_pending_and_nothing_is_written(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(49.9)
        gib.set_search_result(EMAIL_Q, None)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert (
            "Group-IB /search did not finish (answered after 49.9 s, its ~50 s limit): not searched - re-run"
            in results.output_message
        )
        # A started lookup that stays pending says so on the entity (no verdict, no property).
        assert (
            platform.updated_entities == []
            and [
                m
                for _, m, _ in platform.insights
                if "was not completed in this run, so it has no verdict: " in m and m.endswith("Run the action again.")
            ]
            == [m for _, m, _ in platform.insights]
            and len(platform.insights) == 1
        )

    def test_a_null_in_2_s_is_still_not_found(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(2)
        gib.set_search_result(EMAIL_Q, None)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert item["found"] is False and item["notes"] == [] and len(platform.updated_entities) == 1

    def test_a_list_at_50_s_with_a_hit_is_written_with_a_partial_note(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(50)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [{"collection": ACCOUNTS, "records": 1}]
        assert (
            "partial: Group-IB /search did not finish (50.0 s): other collections may not have been named"
            in item["notes"]
        )
        assert len(platform.updated_entities) == 1

    def test_a_list_at_50_s_whose_pulls_find_nothing_is_pending(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(50)
        other = "user-9@example.invalid"
        gib.set_search_result(f"email:{other}", _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])  # users 1-3 only: nothing carries user-9

        run(search_compromised_email, [create_entity(other, EntityType.USER)])

        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == [other]
        assert "Group-IB /search did not finish" in results.output_message and platform.updated_entities == []


class TestSearchTI:
    def test_a_null_after_45_s_is_never_a_plain_not_found(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(49.9)
        gib.set_search_result(LOOKUP_IP, None)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        # /search is the optional step, so its ~50 s cut does not leave the entity pending. The incomplete answer is
        # never read as "nothing there" - the note and the insight's sentence say /search did not finish.
        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == []
        assert any(
            n.startswith("partial: Group-IB /search did not finish (49.9 s)") for n in entity(action_output)["notes"]
        )
        ((_, message, _),) = platform.insights
        assert message.endswith(SLOW_SENTENCE + ".") and "no collection mentions" not in message

    def test_a_list_at_50_s_with_a_hit_is_found_with_the_partial_note_and_the_sentence(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(50)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages(
            "malware/cnc",
            [{"count": 1, "items": [{"id": "rec-0001", "cnc": LOOKUP_IP, "seqUpdate": 1}], "seqUpdate": 1}],
        )

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert item["found"] is True
        assert any(n.startswith("partial: Group-IB /search did not finish (50.0 s)") for n in item["notes"])
        ((_, message, _),) = platform.insights
        assert SLOW_SENTENCE in message

    def test_a_list_at_50_s_whose_pulls_find_nothing_says_search_did_not_finish(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(50)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages(
            "malware/cnc",
            [{"count": 1, "items": [{"id": "rec-0001", "cnc": "198.51.100.99", "seqUpdate": 1}], "seqUpdate": 1}],
        )

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        # Done with the note and the sentence, not pending.
        assert action_output.results.json_output.json_result["summary"]["pending"] == []
        assert any(
            n.startswith("partial: Group-IB /search did not finish (50.0 s)") for n in entity(action_output)["notes"]
        )
        assert SLOW_SENTENCE in platform.insights[0][1]

    def test_a_late_host_query_makes_the_url_incomplete(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # The URL's second query (its host) follows the same rule; the entity is incomplete if either was.
        clock = _clock(monkeypatch)
        ticks = iter([1, 49.9])
        gib.on_search = lambda: setattr(clock, "now", clock.now + next(ticks))
        gib.set_search_result(f'"{LOOKUP_URL}"', None)
        gib.set_search_result("ioc-00000003.example", None)

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)])

        # Incomplete is the note and the sentence, not a pending entity.
        assert action_output.results.json_output.json_result["summary"]["pending"] == []
        assert SLOW_SENTENCE in platform.insights[0][1]

    def test_a_spent_slice_skips_the_host_query_and_makes_the_url_incomplete(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # The slice is checked before the host query. /search starts only with 55 s left, so the budget here is
        # 0.6 x 200 = 120 s and the quoted /search takes 130 s: the host is never asked. The entity is done with the
        # sentence, not pending.
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(130)
        gib.set_search_result(f'"{LOOKUP_URL}"', None)

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)], input_context=deadline_in(200))

        assert len(_search_queries(gib_session)) == 1
        assert (
            action_output.results.json_output.json_result["summary"]["pending"] == []
            and SLOW_SENTENCE in platform.insights[0][1]
        )


class TestSearchTIWording:
    def test_an_incomplete_list_naming_only_collections_search_ti_does_not_pull_is_done_with_the_sentence(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(50)
        gib.set_search_result(LOOKUP_IP, _hits(("compromised/account_group", 3)))

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == []
        ((_, message, _),) = platform.insights
        assert SLOW_SENTENCE in message and "no collection mentions" not in message

    def test_a_listed_collection_is_pulled_whatever_an_incomplete_search_named(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(50)
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_updated_pages(
            "malware/cnc",
            [{"count": 1, "items": [{"id": "rec-0001", "cnc": LOOKUP_IP, "seqUpdate": 1}], "seqUpdate": 1}],
        )

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "malware/cnc, apt/threat"})

        # Collections is pulled directly, so "not named by /search" does not exist as a state. Never a "(no hit)"
        # either.
        notes = entity(action_output)["notes"]
        assert [c for c, _ in gib.updated_requests if c == "apt/threat"] == ["apt/threat"]
        assert not any("/search did not name" in n or "(no hit)" in n for n in notes)
        assert any(n.startswith("partial: Group-IB /search did not finish (50.0 s)") for n in notes)


# -- The email: form, explicit Collections pulled first -----------------------------------------------------


class TestEmailForm:
    def test_the_search_queries_for_an_email_are_the_email_field_form_then_the_bare_form(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # `email:<address>` first (names breached / account_group fast), then the bare form (the only one that
        # names messenger, git repository and discord).
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert _search_queries(gib_session) == [EMAIL_Q, LOOKUP_EMAIL]
        assert entity(action_output)["found"] is True

    def test_a_breacheddb_listed_in_collections_is_pulled_when_search_names_nothing(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, None)
        gib.set_updated_pages(BREACHED, [_breached_page()])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Collections": BREACHED})

        item = entity(action_output)
        assert _updated_calls(gib_session, BREACHED) >= 1
        assert item["found"] is True and item["collections"] == [{"collection": BREACHED, "records": 1}]

    def test_a_collection_that_is_not_case_shaped_is_still_refused(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # Only CASE_COLLECTIONS are accepted in Collections.
        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Collections": "osi/vulnerability"},
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "osi/vulnerability" in results.output_message
        assert gib_session.request_history == []


BARE_ONLY_NOTE = (
    "Group-IB /search (plain form) did not finish ({} s): messenger, git repository and discord may not "
    "have been named - re-run"
)


class TestBothForms:
    def test_the_named_collections_of_both_forms_merge_with_the_larger_count(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_search_result(LOOKUP_EMAIL, _hits((ACCOUNTS, 1), ("compromised/messenger", 2)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])
        gib.set_updated_pages(
            "compromised/messenger",
            [{"count": 1, "items": [{"id": "m-1", "text": f"contact {LOOKUP_EMAIL}", "seqUpdate": 1}], "seqUpdate": 1}],
        )

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert {c["collection"] for c in item["collections"]} == {ACCOUNTS, "compromised/messenger"}
        assert [c for c, _ in gib.updated_requests].count(ACCOUNTS) == 2  # pulled once (page + terminal page)

    def test_a_late_bare_form_after_a_complete_email_form_with_nothing_found_is_pending_with_the_bare_only_note(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        ticks = iter([1, 50])
        gib.on_search = lambda: setattr(clock, "now", clock.now + next(ticks))
        gib.set_search_result(EMAIL_Q, None)  # a fast null: nothing in the fields the email: form searches
        gib.set_search_result(LOOKUP_EMAIL, None)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL] and platform.updated_entities == []
        )
        assert BARE_ONLY_NOTE.format("50.0") in results.output_message
        assert "answered after" not in results.output_message  # not the whole-entity note: the email: form completed

    def test_a_late_bare_form_beside_a_find_is_written_with_the_bare_only_note(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        ticks = iter([1, 50])
        gib.on_search = lambda: setattr(clock, "now", clock.now + next(ticks))
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["found"] is True and len(platform.updated_entities) == 1
        assert BARE_ONLY_NOTE.format("50.0") in item["notes"]
        assert not any("other collections may not have been named" in n for n in item["notes"])

    def test_a_fast_null_from_both_forms_is_a_genuine_no_hit(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(3.6)
        gib.set_search_result(EMAIL_Q, None)
        gib.set_search_result(LOOKUP_EMAIL, None)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and item["found"] is False
            and item["notes"] == []
        )

    def test_a_bare_form_count_is_never_shown(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        # account_group named by the bare form only (count 5): its count is not exact, so no number in the note.
        gib.set_search_result(EMAIL_Q, None)
        gib.set_search_result(LOOKUP_EMAIL, _hits((ACCOUNTS, 5)))
        gib.fail("updated", 503, "<html>bad gateway</html>")

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert "reports 5" not in action_output.results.output_message


class TestExplicitCollections:
    def test_explicit_collections_are_pulled_even_after_a_late_null(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(49.9)
        gib.set_search_result(EMAIL_Q, None)
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])
        gib.set_updated_pages(BREACHED, [_breached_page()])

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Collections": f"{BREACHED}, {ACCOUNTS}"},
        )

        item = entity(action_output)
        assert list(dict.fromkeys(c for c, _ in gib.updated_requests)) == [ACCOUNTS, BREACHED]  # cheap first among them
        # With Collections set a late /search no longer makes the entity incomplete
        # -
        # the pulls are the listed collections, so no "did not finish" partial note.
        assert item["found"] is True and not any("did not finish" in n for n in item["notes"])

    def test_an_explicit_collection_that_could_not_be_read_leaves_the_entity_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(EMAIL_Q, None)
        gib.fail("updated", 503, "<html>bad gateway</html>")

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Collections": ACCOUNTS})

        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert platform.updated_entities == []


# -- The breacheddb pull ------------------------------------------------------------------------------------


class TestBreacheddb:
    @pytest.mark.parametrize(("max_records", "limit"), [("2", "2"), ("10", "10"), ("200", "50")])
    def test_the_page_size_is_max_records_capped_at_50(
        self, max_records, limit, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.set_updated_pages(BREACHED, [_breached_page()])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Max records": max_records})

        assert {params["limit"] for c, params in gib.updated_requests if c == BREACHED} == {limit}

    def test_two_empty_400s_then_a_page_is_found_on_the_third_attempt(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.fail_sequence("updated", [(400, ""), (400, ""), (200, _breached_page())])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert (
            item["found"] is True
            and item["collections"] == [{"collection": BREACHED, "records": 1}]
            and item["notes"] == []
        )

    def test_a_fourth_attempt_is_never_made(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.fail_sequence("updated", [(400, ""), (400, ""), (400, ""), (200, _breached_page())])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert _updated_calls(gib_session, BREACHED) == 3
        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]

    def test_other_collections_keep_one_retry_of_a_first_page_400(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.fail_sequence("updated", [(400, ""), (400, ""), (200, _accounts_page())])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert _updated_calls(gib_session, ACCOUNTS) == 2

    def test_a_dropped_connection_is_left_to_urllib3_and_not_retried_by_the_app(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.drop_connection("updated", times=3)
        gib.set_updated_pages(BREACHED, [_breached_page()])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert gib.calls("updated") == 1
        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]

    def test_less_than_65_s_left_starts_no_further_attempt_and_the_note_has_the_count(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        # Budget 0.6 x 200 = 120 s; the cold 400 costs 60 s: 60 s are left, under one attempt's 65 s.
        clock = _clock(monkeypatch)
        _ticking_faults(gib, clock, 60)
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.fail_sequence("updated", [(400, ""), (200, _breached_page())])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], input_context=deadline_in(200))

        results = action_output.results
        assert _updated_calls(gib_session, BREACHED) == 1
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert "Group-IB /search reports 1 record(s) for this value; none could be read" in results.output_message
        assert "65 s" in results.output_message

    def test_less_than_65_s_before_the_first_attempt_starts_none(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        # Budget 0.6 x 100 = 60 s < 65 s: breacheddb is not started; account_group (cheap) still is.
        _clock(monkeypatch)
        gib.set_search_result(EMAIL_Q, None)
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Collections": f"{ACCOUNTS}, {BREACHED}"},
            input_context=deadline_in(100),
        )

        item = entity(action_output)
        assert _updated_calls(gib_session, BREACHED) == 0 and item["found"] is True
        assert (
            "compromised/breacheddb: not started - less than one attempt's time (65 s) left in this entity's time "
            "budget" in item["notes"]
        )


# -- A counted collection that could not be read
# ---------------------------------------------------------------


class TestCountedButUnread:
    def test_every_attempt_failing_is_pending_with_the_count_no_score_no_flag(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 2)))
        gib.fail_sequence("updated", [(400, ""), (400, ""), (400, "")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert (
            "compromised/breacheddb: Group-IB /search reports 2 record(s) for this value; none could be read ("
            in results.output_message
        )
        assert "): not searched - re-run" in results.output_message
        # A started lookup that stays pending says so on the entity (no verdict, no property).
        assert (
            platform.updated_entities == []
            and [
                m
                for _, m, _ in platform.insights
                if "was not completed in this run, so it has no verdict: " in m and m.endswith("Run the action again.")
            ]
            == [m for _, m, _ in platform.insights]
            and len(platform.insights) == 1
        )

    def test_another_collection_found_writes_the_verdict_with_the_counted_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 2), (ACCOUNTS, 1)))
        gib.fail_sequence(
            "updated",
            [
                (200, _accounts_page()),
                (200, {"count": 0, "items": [], "seqUpdate": 1}),
                (400, ""),
                (400, ""),
                (400, ""),
            ],
        )

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["found"] is True and len(platform.updated_entities) == 1
        assert any(
            n.startswith(
                "compromised/breacheddb: Group-IB /search reports 2 record(s) for this value; none could be read ("
            )
            for n in item["notes"]
        )

    def test_no_count_for_a_collection_whose_search_count_is_not_exact(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(
            EMAIL_Q, _hits((ACCOUNTS, 1), ("compromised/discord", 7))
        )  # pulled in /search order within a tier
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])
        gib.fail(
            "updated", 503, "<html>bad gateway</html>", after=1
        )  # account_group's one (short, final) page, then discord 503

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert any(n.startswith("compromised/discord ") for n in item["notes"])
        assert not any("reports 7" in n for n in item["notes"])


# -- An incomplete run never overwrites an earlier verdict
# ----------------------------------------------------------


class TestEarlierVerdictKept:
    def test_a_late_search_with_a_hit_keeps_the_earlier_verdict(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(50)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])
        e = _with_earlier_verdict(LOOKUP_EMAIL)

        run(search_compromised_email, [e])

        result = action_output.results.json_output.json_result
        # Held over an earlier verdict: the insight says the earlier verdict stands, never "no verdict".
        ((_, held_message, _),) = platform.insights
        assert (
            platform.updated_entities == []
            and "the earlier verdict on the entity is kept: " in held_message
            and "no verdict" not in held_message
        )
        assert "kept: earlier verdict kept" not in held_message and "()" not in held_message  # said once
        assert e.additional_properties[PREFIX_EMAIL + "classification"] == "Malicious"
        assert result["summary"]["pending"] == [LOOKUP_EMAIL]
        (row,) = result["entities"]
        assert row["found"] is True and row["collections"] == [{"collection": ACCOUNTS, "records": 1}]
        assert "earlier verdict kept: this run was incomplete" in row["notes"]

    def test_an_unread_counted_collection_beside_a_find_keeps_the_earlier_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 2), (ACCOUNTS, 1)))
        gib.fail_sequence(
            "updated",
            [
                (200, _accounts_page()),
                (200, {"count": 0, "items": [], "seqUpdate": 1}),
                (400, ""),
                (400, ""),
                (400, ""),
            ],
        )
        e = _with_earlier_verdict(LOOKUP_EMAIL)

        run(search_compromised_email, [e])

        assert platform.updated_entities == [] and e.additional_properties[PREFIX_EMAIL + "score"] == "80"
        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]

    def test_a_complete_run_still_replaces_the_earlier_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])
        e = _with_earlier_verdict(LOOKUP_EMAIL)

        run(search_compromised_email, [e])

        assert len(platform.updated_entities) == 1 and "earlier verdict kept" not in json.dumps(
            entity(action_output)["notes"]
        )


# -- The per-entity deadline on the transport -------------------------------------------------------


class _DeadlineSpy:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, clock: FakeClock) -> None:
        from group_ib_ti.core.adapter import GroupIBTIPoller

        self.calls: list[tuple[float, float | None]] = []  # (clock when set, deadline)
        self.poller = None
        original = GroupIBTIPoller.set_deadline

        def spy(poller, deadline):
            self.poller = poller
            self.calls.append((clock.now, deadline))
            return original(poller, deadline)

        monkeypatch.setattr(GroupIBTIPoller, "set_deadline", spy)


class TestDeadline:
    def test_each_entity_sets_its_slice_end_and_the_run_deadline_is_restored(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = _clock(monkeypatch)
        spy = _DeadlineSpy(monkeypatch, clock)
        seen: list[float | None] = []
        gib.on_search = lambda: seen.append(spy.poller.deadline_holder.deadline if spy.poller else None)
        second = "user-2@example.invalid"
        gib.set_search_result(EMAIL_Q, None)
        gib.set_search_result(f"email:{second}", None)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(second, EntityType.USER)],
            input_context=deadline_in(100),
        )

        # Budget 0.6 x 100 = 60 s from t=1000: entity 1's slice ends at 1030, entity 2's at 1060 (nothing spent).
        assert [round(d) for d in seen] == [1030, 1030, 1060, 1060]  # two /search forms per entity
        assert round(spy.calls[-1][1]) == 1060  # the run's lookup deadline, restored after the entity loop

    def test_enrich_ioc_sets_no_deadline(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput
    ) -> None:
        spy = _DeadlineSpy(monkeypatch, _clock(monkeypatch))

        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))

        assert spy.calls == []

    def test_a_pulls_request_is_held_to_the_entitys_slice(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The retry object does not carry the deadline. The slice reaches the library as the request's time budget,
        # which stops every attempt, pause and body read (test_transport.py, TestBudgetStopsTheRetries;
        # test_transport_retry_budget.py).
        from ciaops.pollers.base import Poller

        _clock(monkeypatch)
        budgets: list[tuple[str, float | None]] = []
        original = Poller.send_request

        def record(self, endpoint, *args, **kwargs):
            budgets.append((endpoint, kwargs.get("total_timeout")))
            return original(self, endpoint, *args, **kwargs)

        monkeypatch.setattr(Poller, "send_request", record)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], input_context=deadline_in(100))

        pulls = [budget for endpoint, budget in budgets if endpoint.endswith("/updated")]
        assert pulls and all(
            budget is not None and 0 < budget <= 60 for budget in pulls
        )  # the only entity's slice: 0.6 x 100 s

    def test_a_deadline_stop_on_a_pull_is_that_collections_time_budget_and_the_run_completes(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1), (ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])
        stop = requests.exceptions.ConnectionError(
            f"Max retries exceeded (Caused by DeadlineReached('{DEADLINE_MARKER}'))"
        )
        gib.raise_on("updated", stop, after=2)  # account_group's page and terminal page, then breacheddb is stopped

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True
        assert any(
            "compromised/breacheddb" in n and "did not answer within the time budget" in n for n in item["notes"]
        )
        assert "network or DNS" not in results.output_message
        assert "time budget - " in results.output_message  # The run-history sentence has the time budget clause

    def test_a_deadline_stop_on_search_is_the_entitys_pending_reason(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        second = "user-2@example.invalid"
        gib.raise_on(
            "search",
            requests.exceptions.ConnectionError(
                f"Max retries exceeded (Caused by DeadlineReached('{DEADLINE_MARKER}'))"
            ),
        )
        gib.set_search_result(f"email:{second}", None)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(second, EntityType.USER)],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert "Group-IB /search did not answer within the time budget - re-run" in results.output_message


# -- Progress lines, never a value ----------------------------------------------------------------------------


class TestProgressLines:
    def test_the_progress_lines_are_logged(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
    ) -> None:
        _clock(monkeypatch)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])

        with caplog.at_level(logging.INFO):
            run(
                search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], input_context=deadline_in(100)
            )

        text = caplog.text
        for line in (
            "/search: started (entity 1 of 1)",
            "/search: 1 collection(s) named in ",
            f"{ACCOUNTS}: started (attempt 1)",
            f"{ACCOUNTS}: 1 page(s), 1 kept in ",
            "time budget: 60 s left for this entity",
        ):
            assert line in text, line

    def test_a_late_search_logs_that_it_did_not_finish(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
    ) -> None:
        clock = _clock(monkeypatch)
        gib.on_search = clock.ticker(49.9)
        gib.set_search_result(EMAIL_Q, None)

        with caplog.at_level(logging.INFO):
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert "/search: did not finish in 49.9 s" in caplog.text

    def test_no_log_line_carries_the_address_or_the_email_query_over_a_run_with_drops(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The drop's text carries the request URL as urllib3 words it (query included, raw and encoded): ciaops logs it
        # at
        # ERROR on its own logger. The root logger is captured, every level.
        encoded = LOOKUP_EMAIL.replace("@", "%40")
        drop = requests.exceptions.ConnectionError(
            "HTTPSConnectionPool(host='api.example.invalid', port=443): Max retries exceeded with url: "
            f"/api/v2/compromised/breacheddb/updated?q=email%3A{encoded}&limit=10 (Caused by ProtocolError('Connection "
            f"aborted.', "
            f"RemoteDisconnected('Remote end closed connection without response'))) q=email:{LOOKUP_EMAIL}"
        )
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1), (ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [_accounts_page()])
        gib.raise_on("updated", drop, after=2, times=5)

        with caplog.at_level(logging.DEBUG):
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert entity(action_output)["found"] is True  # the run went through the drop
        for record in caplog.records:
            line = record.getMessage()
            assert (
                LOOKUP_EMAIL not in line and encoded not in line and "email:" not in line and "email%3A" not in line
            ), line

    def test_the_library_loggers_redact_the_query(self, caplog: pytest.LogCaptureFixture) -> None:
        from group_ib_ti.core.transport import install_query_redaction

        install_query_redaction()
        with caplog.at_level(logging.DEBUG):
            logging.getLogger("urllib3.connectionpool").warning(
                "Retrying (%r) after connection broken by '%r': %s",
                "Retry(total=5)",
                "ProtocolError",
                f"/api/v2/search?q=email%3A{LOOKUP_EMAIL}&x=1",
            )
            logging.getLogger("ciaops.pollers.base").error(
                f"Request to https://api.example.invalid/api/v2/search?q={LOOKUP_IP} failed: drop"
            )
        assert LOOKUP_EMAIL not in caplog.text and LOOKUP_IP not in caplog.text and "email%3A" not in caplog.text
        assert caplog.text.count("q=<redacted>") == 2 and "&x=1" in caplog.text


# -- An address holding "certificate" is not a TLS failure --------------------------------------------------------


class TestClassify:
    def test_a_drop_whose_url_holds_certificate_is_a_closed_connection_not_tls(self) -> None:
        from ciaops.exception import ConnectionException

        from group_ib_ti.core.errors import classify

        text = (
            "Request to https://api.example.invalid/api/v2/compromised/breacheddb/updated failed: "
            "HTTPSConnectionPool(host='api.example.invalid', "
            "port=443): Max retries exceeded with url: "
            "/api/v2/compromised/breacheddb/updated?q=email%3Acertificate%40example.invalid&limit=10 "
            "(Caused by ProtocolError('Connection aborted.', RemoteDisconnected('Remote end closed connection without "
            "response')))"
        )
        failure = classify(ConnectionException(text))
        assert failure is not None and failure.transport == "connect"

    def test_an_ssl_error_type_is_still_tls_without_the_phrase(self) -> None:
        from ciaops.exception import ConnectionException

        from group_ib_ti.core.errors import classify

        try:
            try:
                raise requests.exceptions.SSLError("handshake went wrong")
            except requests.exceptions.SSLError as inner:
                raise ConnectionException(
                    "Request to https://api.example.invalid/api/v2/search failed: handshake went wrong"
                ) from inner
        except ConnectionException as exc:
            failure = classify(exc)
        assert failure is not None and failure.transport == "tls"

    def test_an_action_run_on_such_an_address_keeps_the_drop_a_collection_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        address = "certificate@example.invalid"
        drop = requests.exceptions.ConnectionError(
            "HTTPSConnectionPool(host='api.example.invalid', port=443): Max retries exceeded with url: "
            "/api/v2/compromised/breacheddb/updated?q=email%3Acertificate%40example.invalid (Caused by "
            "ProtocolError('Connection aborted.', "
            "RemoteDisconnected('Remote end closed connection without response')))"
        )
        gib.set_search_result(f"email:{address}", _hits(("compromised/breached", 1)))
        gib.raise_on("updated", drop)

        run(search_compromised_email, [create_entity(address, EntityType.USER)])

        message = action_output.results.output_message
        assert "TLS" not in message and "did not answer (connection failed)" in message


# -- Small fixes ---------------------------------------------------------------------------------------------------


class TestStartUpAndDefaults:
    def test_the_threshold_default_reaches_the_sdk_call(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, None)

        with caplog.at_level(logging.INFO):
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert "Parameter Suspicious threshold was not found or was empty, used default_value 60" in caplog.text
        assert "Parameter Max records was not found or was empty, used default_value 10" in caplog.text

    def test_no_mapping_config_dump_at_start_up(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        from group_ib_ti.core.mapping import mapping_config

        gib.set_search_result(EMAIL_Q, None)

        with caplog.at_level(logging.INFO):
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert f"{len(mapping_config)} mapping-config collection(s)" in caplog.text
        assert str(list(mapping_config)) not in caplog.text

    @pytest.mark.parametrize("action", ["email", "search"])
    def test_the_entity_json_is_titled_with_the_entity_type(
        self, action, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        from soar_sdk.ScriptResult import ScriptResult

        titled: list[tuple[str, str | None]] = []
        original = ScriptResult.add_entity_json

        def spy(self, entity_identifier, json_data, entity_type=None):
            titled.append((entity_identifier, entity_type))
            return original(self, entity_identifier, json_data, entity_type)

        monkeypatch.setattr(ScriptResult, "add_entity_json", spy)
        if action == "email":
            gib.set_search_result(EMAIL_Q, None)
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])
            expected = EntityType.USER.value
        else:
            gib.set_search_result(LOOKUP_IP, None)
            run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
            expected = EntityType.ADDRESS.value
        assert titled and all(entity_type == expected for _, entity_type in titled)


# -- version and docs --------------------------------------------------------------------------------------------------


class TestVersionAndDocs:
    def test_the_version_and_the_fixes_note(self) -> None:
        from group_ib_ti.core.config import Config

        assert Config.INTEGRATION_VERSION == "5.0"
        assert any(
            note_is(n, "fixes")
            for n in yaml.safe_load((INTEGRATION_PATH / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))
        )

    def test_the_release_note_is_not_regressive_and_names_the_entity_json_title_change(self) -> None:
        notes = yaml.safe_load((INTEGRATION_PATH / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))
        entry = next(n for n in notes if note_is(n, "fixes"))
        assert entry.get("regressive", False) is False and entry.get("removed", False) is False
        assert "_None" in entry["description"] and "entity type" in entry["description"]

    def test_the_email_action_yaml_gives_the_measured_timing_and_the_timeout_advice(self) -> None:
        text = (INTEGRATION_PATH / "actions" / "search_compromised_email.yaml").read_text(encoding="utf-8")
        assert "20-40 s" not in text and "48-60 s" in text and "900 s" in text and "50 s" in text

    def test_the_readme_drops_the_old_timing(self) -> None:
        text = (INTEGRATION_PATH / "README.md").read_text(encoding="utf-8")
        assert "20-40 s" not in text and "48-60 s" in text
