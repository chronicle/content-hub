"""Every value is synthetic (example.invalid, TEST-NET)."""

from __future__ import annotations

import json
import logging

import pytest
import requests
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from group_ib_ti.actions import search_compromised_email, search_ti
from group_ib_ti.core.enrichment import PREFIX_EMAIL

from ..common import INTEGRATION_PATH, EntityType, note_is
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import LOOKUP_EMAIL, LOOKUP_IP
from .enrich_helpers import FakeClock, entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

EMAIL_Q = f"email:{LOOKUP_EMAIL}"
BREACHED = "compromised/breacheddb"
ACCOUNTS = "compromised/account_group"
DEADLINE_MARKER = "Group-IB run time budget spent"


def _clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    clock = FakeClock()
    monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
    monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
    return clock


def _ticks(gib: MockGroupIBTI, clock: FakeClock, *seconds: float) -> None:
    """The /search calls take ``seconds`` in order (then 0)."""
    queue = list(seconds)
    gib.on_search = lambda: setattr(clock, "now", clock.now + (queue.pop(0) if queue else 0))


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [{"apiPath": path, "count": count} for path, count in pairs]


def _user(identifier: str = LOOKUP_EMAIL, *, found: str | None = None):
    e = create_entity(identifier, EntityType.USER)
    if found is not None:
        e.additional_properties.update({
            PREFIX_EMAIL + "found": found,
            PREFIX_EMAIL + "classification": "Malicious" if found == "True" else "Unknown",
        })
    return e


def _search_queries(gib_session: GroupIBTISession) -> list[str]:
    return [query_params(r.request)["q"] for r in gib_session.request_history if r.request.url.path.endswith("/search")]


# -- Only an earlier *found* verdict is held back; the late plain form never counts
# ----------------------------


class TestEarlierVerdictAndALatePlainForm:
    def test_an_earlier_not_found_never_blocks_a_find_after_a_late_plain_form(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 1, 50)  # email: form fast, plain form at the ~50 s cut
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.set_updated_pages(BREACHED, [load_fixture("compromised_breacheddb_lookup_email_page.json")])
        e = _user(found="False")

        run(search_compromised_email, [e])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert len(platform.updated_entities) == 1 and e.additional_properties[PREFIX_EMAIL + "found"] == "True"

    def test_an_earlier_found_is_not_held_by_a_late_plain_form_alone(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 1, 50)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user(found="True")])

        assert len(platform.updated_entities) == 1
        assert any("plain form) did not finish" in n for n in entity(action_output)["notes"])

    def test_an_earlier_not_found_never_blocks_a_find_after_a_late_email_form(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # Only an earlier *found* holds a run back - with a holding incompleteness (the
        # email: form late), an earlier not-found must still be replaced by this run's find.
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 50, 1)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])
        e = _user(found="False")

        run(search_compromised_email, [e])

        assert len(platform.updated_entities) == 1 and e.additional_properties[PREFIX_EMAIL + "found"] == "True"

    def test_an_earlier_found_is_held_when_the_email_form_was_late(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 50, 1)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user(found="True")])

        assert platform.updated_entities == []
        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]


# -- A collection read only in part for a transient reason is incomplete too
# -------------------------------


class TestPartialPullHoldsAnEarlierFind:
    def test_a_partial_pull_cut_by_a_5xx_holds_an_earlier_found(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        monkeypatch.setattr(
            "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3
        )  # the 3-record page is full: more may follow
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 2)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])
        gib.fail(
            "updated", 503, "<html>bad gateway</html>", after=1, times=1
        )  # page 2 answers 503 after the SDK's retries

        run(search_compromised_email, [_user(found="True")])

        result = action_output.results.json_output.json_result
        assert platform.updated_entities == [] and result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert any(n.startswith("partial:") for n in result["entities"][0]["notes"])

    def test_a_partial_pull_stopped_by_a_settled_403_still_writes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 2)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)

        run(search_compromised_email, [_user(found="True")])

        assert len(platform.updated_entities) == 1


# -- With Collections set, /search lateness is not the entity's incompleteness
# -----------------------------------


class TestListedCollectionsWithLateForms:
    def test_listed_breacheddb_with_both_forms_late_and_no_match_is_not_found(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 50, 50)
        gib.set_search_result(EMAIL_Q, None)
        gib.set_updated_pages(BREACHED, [load_fixture("updated_compromised_breacheddb_page.json")])  # other users only

        run(search_compromised_email, [_user()], {"Collections": BREACHED})

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is False and results.json_output.json_result["summary"]["pending"] == []
        assert not any("did not finish" in n for n in item["notes"]) and len(platform.updated_entities) == 1

    def test_a_listed_bare_only_collection_is_pulled_without_the_plain_form(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # With Collections set the plain form is never sent (its answer is never used), so a fully pulled entity is
        # never pending because of it.
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 1, 50)
        gib.set_search_result(EMAIL_Q, None)

        run(search_compromised_email, [_user()], {"Collections": "compromised/messenger"})

        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == [] and len(platform.updated_entities) == 1
        assert "(plain form)" not in results.output_message and _search_queries(gib_session) == [EMAIL_Q]


# -- Email: form -> its pulls -> plain form -> only the bare-only collections it newly named
# --------------------


def _route_order(gib_session: GroupIBTISession) -> list[str]:
    """``search(<q>)`` or the collection of each request, in order (paths after /api/v2/)."""
    out = []
    for r in gib_session.request_history:
        path = r.request.url.path.split("/api/v2/", 1)[1]
        out.append(f"search({query_params(r.request)['q']})" if path == "search" else path.removesuffix("/updated"))
    return list(dict.fromkeys(out))


class TestEmailFormPullsComeFirst:
    def test_the_email_form_pulls_come_before_the_plain_form(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_search_result(LOOKUP_EMAIL, _hits(("compromised/messenger", 2)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user()])

        assert _route_order(gib_session) == [
            f"search({EMAIL_Q})",
            ACCOUNTS,
            f"search({LOOKUP_EMAIL})",
            "compromised/messenger",
        ]

    def test_the_plain_form_pulls_only_bare_only_collections_it_newly_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, None)
        gib.set_search_result(
            LOOKUP_EMAIL, _hits((ACCOUNTS, 4), ("osi/git_repository", 1))
        )  # the plain form over-names

        run(search_compromised_email, [_user()])

        assert {c for c, _ in gib.updated_requests} == {"osi/git_repository"}

    def test_the_plain_form_is_not_sent_when_collections_lists_no_bare_only_collection(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, None)

        run(search_compromised_email, [_user()], {"Collections": f"{ACCOUNTS}, {BREACHED}"})

        assert _search_queries(gib_session) == [EMAIL_Q]

    def test_a_spent_slice_before_the_plain_form_notes_the_bare_only_collections_and_keeps_a_find(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        from .enrich_helpers import deadline_in

        clock = _clock(monkeypatch)
        gib.on_updated = clock.ticker(61)  # the account_group page spends the whole 60 s slice
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user()], input_context=deadline_in(100))

        assert _search_queries(gib_session) == [EMAIL_Q]
        item = entity(action_output)
        assert item["found"] is True and len(platform.updated_entities) == 1
        assert any(
            "plain form) was not asked" in n and "messenger, git repository and discord" in n for n in item["notes"]
        )

    def test_a_spent_slice_before_the_plain_form_with_nothing_found_is_pending(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        from .enrich_helpers import deadline_in

        clock = _clock(monkeypatch)
        _ticks(gib, clock, 40)  # a complete (< 45 s) email: answer that spends the 36 s slice (0.6 x 60)
        gib.set_search_result(EMAIL_Q, None)

        run(search_compromised_email, [_user()], input_context=deadline_in(60))

        results = action_output.results
        assert _search_queries(gib_session) == [EMAIL_Q]
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
            and "plain form) was not asked" in results.output_message
        )


# -- A short breacheddb page is the answer - no terminal-page request
# -----------------------------------------------


class TestShortBreacheddbPage:
    def test_a_short_breacheddb_page_is_one_request(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.set_updated_pages(BREACHED, [load_fixture("compromised_breacheddb_lookup_email_page.json")])

        run(search_compromised_email, [_user()], {"Max records": "50"})

        assert [c for c, _ in gib.updated_requests].count(BREACHED) == 1
        assert entity(action_output)["found"] is True


# -- A failed plain-form /search after a complete email: form keeps what that form found
# -------------------------


class TestPlainFormFailureKeepsTheEmailFormFind:
    def test_a_plain_form_400_keeps_the_email_form_find(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail_sequence(
            "search", [(200, _hits((ACCOUNTS, 1))), (400, {"code": 400, "message": "cannot parse SERVER-SAID-7a1"})]
        )
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user()])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and len(platform.updated_entities) == 1
        assert any(
            "(plain form)" in n and "HTTP 400" in n and "messenger, git repository and discord" in n
            for n in item["notes"]
        )
        assert "SERVER-SAID-7a1" not in results.output_message

    def test_a_plain_form_deadline_stop_with_nothing_found_is_pending_naming_the_plain_form(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, None)
        gib.raise_on(
            "search",
            requests.exceptions.ConnectionError(
                f"Max retries exceeded (Caused by DeadlineReached('{DEADLINE_MARKER}'))"
            ),
            after=1,
        )

        run(search_compromised_email, [_user()])

        results = action_output.results
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert "(plain form) did not answer within the time budget" in results.output_message

    def test_a_plain_form_401_still_fails_the_run_on_the_credentials(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A 401 is never per-entity.
        gib.fail_sequence("search", [(200, None), (401, {"code": 401, "message": "Unauthorized"})])

        run(search_compromised_email, [_user()])

        results = action_output.results
        assert results.execution_state.value != EXECUTION_STATE_COMPLETED and "credentials" in results.output_message
        assert platform.updated_entities == []


# -- Run history and definitions say what the action does
# --------------------------------------------------------------


class TestRunHistoryWording:
    def test_the_run_history_sentence_states_the_breacheddb_attempt_rule(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1), ("compromised/breached", 1)))
        gib.fail_sequence(
            "updated",
            [
                (200, load_fixture("updated_compromised_account_group_page.json")),
                (200, {"count": 0, "items": [], "seqUpdate": 1}),
                (400, ""),
                (400, ""),
                (400, ""),
            ],
        )

        run(search_compromised_email, [_user()])

        message = action_output.results.output_message
        assert (
            "1 collection pull" in message
            and "compromised/breacheddb up to three attempts" in message
            and "65 s" in message
        )

    def test_a_late_search_alone_gets_re_run_advice_that_fits(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 49.9)
        gib.set_search_result(EMAIL_Q, None)

        run(search_compromised_email, [_user()])

        message = action_output.results.output_message
        assert "smaller Max records" not in message and "warm repeat" in message

    def test_a_held_entitys_pending_reason_names_what_was_incomplete(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 50, 1)
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user(found="True")])

        message = action_output.results.output_message
        assert "earlier verdict kept: this run was incomplete (Group-IB /search did not finish" in message
        assert "warm repeat" in message

    def test_a_held_entity_names_the_unread_collection(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1), ("compromised/breached", 2)))
        gib.fail_sequence(
            "updated",
            [
                (200, load_fixture("updated_compromised_account_group_page.json")),
                (200, {"count": 0, "items": [], "seqUpdate": 1}),
                (400, ""),
                (400, ""),
                (400, ""),
            ],
        )

        run(search_compromised_email, [_user(found="True")])

        assert (
            "earlier verdict kept: this run was incomplete (not read: compromised/breacheddb)"
            in action_output.results.output_message
        )

    def test_search_ti_yaml_states_the_breacheddb_attempt_rule(self) -> None:
        from ..common import full_description

        text = full_description("Search TI")  # the yaml carries the short form (build limit)
        assert "compromised/breacheddb" in text and "65 s" in text and "three attempts" in text


# -- The library-log redaction covers the utils/graph ip= / domain= values too
# ---------------------------------------


class TestGraphQueryRedaction:
    def test_graph_query_values_are_redacted_on_the_library_loggers(self, caplog: pytest.LogCaptureFixture) -> None:
        from group_ib_ti.core.transport import install_query_redaction

        install_query_redaction()
        with caplog.at_level(logging.DEBUG):
            logging.getLogger("urllib3.connectionpool").warning(
                "Retrying after connection broken: %s", f"/api/v2/utils/graph/ip?ip={LOOKUP_IP}"
            )
            logging.getLogger("ciaops.pollers.base").error(
                "Request to https://api.example.invalid/api/v2/utils/graph/domain?domain=host-7.example.com&x=1 "
                "failed: drop"
            )
        assert LOOKUP_IP not in caplog.text and "host-7.example.com" not in caplog.text
        assert "ip=<redacted>" in caplog.text and "domain=<redacted>&x=1" in caplog.text


# -- README says how a held run ends
# ----------------------------------------------------------------------------------


def test_the_readme_says_a_held_run_ends_failed_with_the_records_in_the_json() -> None:
    text = (INTEGRATION_PATH / "README.md").read_text(encoding="utf-8")
    limits = text.split("**Known limits: /search and timing.**", 1)[1].split("\n\n", 1)[0]
    assert (
        "earlier verdict kept" in limits and "FAILED" in limits and "is_success" in limits and "result JSON" in limits
    )


# -- coverage: Search TI deadline stops
# --------------------------------------------------------------------------


class TestSearchTIDeadlineStops:
    OTHER = "198.51.100.77"

    def _stop(self) -> requests.exceptions.ConnectionError:
        return requests.exceptions.ConnectionError(
            f"Max retries exceeded (Caused by DeadlineReached('{DEADLINE_MARKER}'))"
        )

    def test_a_deadline_stop_on_search_is_a_note_and_the_run_completes(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The optional /search stopped by the deadline is a note and the insight's sentence, never a pending entity.
        # Still never a FAILED run.
        gib.raise_on("search", self._stop())
        gib.set_search_result(self.OTHER, None)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity(self.OTHER, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert results.json_output.json_result["summary"]["pending"] == []
        assert (
            "Group-IB /search did not answer within the time budget - re-run"
            in results.json_output.json_result["entities"][0]["notes"]
        )
        assert platform.insights[0][1].endswith(
            "Group-IB /search did not finish (~50 s limit): other collections may also mention it."
        )

    def test_a_deadline_stop_on_a_pull_is_that_collections_time_budget(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1)))
        gib.set_search_result(self.OTHER, None)
        gib.raise_on("updated", self._stop())

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity(self.OTHER, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]
        # The pending reason names the class (the collection's slug is stripped, as for every class).
        # The time budget is its own class - with no collection answered at all the entity is still
        # pending.
        assert (
            "the time budget was spent before any collection could be searched" in results.output_message
            and "network or DNS" not in results.output_message
        )


# -- With Collections set the plain form is never sent
# ---------------------------------------------------------------


class TestListedMessengerRun:
    def test_a_listed_messenger_pulled_with_no_match_is_not_found_after_one_search(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.set_search_result(EMAIL_Q, None)
        gib.set_updated_pages(
            "compromised/messenger",
            [
                {
                    "count": 1,
                    "items": [{"id": "m-9", "text": "contact user-9@example.invalid", "seqUpdate": 1}],
                    "seqUpdate": 1,
                }
            ],
        )

        run(search_compromised_email, [_user()], {"Collections": "compromised/messenger"})

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert entity(action_output)["found"] is False and len(platform.updated_entities) == 1
        assert _search_queries(gib_session) == [EMAIL_Q]

    def test_a_plain_form_400_cannot_touch_a_listed_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.fail_sequence("search", [(200, None), (400, {"code": 400, "message": "synthetic"})])

        run(search_compromised_email, [_user()], {"Collections": "osi/git_repository"})

        assert action_output.results.json_output.json_result["summary"]["pending"] == [] and _search_queries(
            gib_session
        ) == [EMAIL_Q]


# -- A late plain form holds an earlier find that came from a bare-only collection
# -------------------------------


class TestEarlierFindFromMessengerIsHeld:
    def _run(self, monkeypatch: pytest.MonkeyPatch, gib: MockGroupIBTI, earlier_collections: str):
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 1, 50)  # email: form complete, plain form late
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])
        e = _user(found="True")
        e.additional_properties[PREFIX_EMAIL + "collections"] = earlier_collections
        run(search_compromised_email, [e])
        return e

    def test_an_earlier_find_from_messenger_is_held(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        e = self._run(monkeypatch, gib, "compromised/messenger, compromised/account_group")

        assert (
            platform.updated_entities == [] and e.additional_properties[PREFIX_EMAIL + "classification"] == "Malicious"
        )
        assert action_output.results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]

    def test_an_earlier_find_with_messenger_second_is_held_and_says_why(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # A real run writes the email:-form collections first, so messenger is second in
        # the property (", "-joined) - the parse must strip; and the held reason names the late plain form.
        self._run(monkeypatch, gib, "compromised/account_group, compromised/messenger")

        assert platform.updated_entities == []
        assert "plain form" in action_output.results.output_message

    def test_an_earlier_find_from_breacheddb_only_is_overwritten(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        self._run(monkeypatch, gib, "compromised/breacheddb")

        assert len(platform.updated_entities) == 1
        assert any("plain form) did not finish" in n for n in entity(action_output)["notes"])


# -- After a late email: form the plain form's case-shaped collections are all pulled
# -----------------------------


class TestLateEmailFormAndThePlainForm:
    def test_a_late_email_form_lets_the_plain_form_name_breacheddb(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        clock = _clock(monkeypatch)
        _ticks(gib, clock, 50, 1)  # email: form null at the ~50 s cut, plain form fast
        gib.set_search_result(EMAIL_Q, None)
        gib.set_search_result(LOOKUP_EMAIL, _hits(("compromised/breached", 1), ("apt/threat", 1)))
        gib.set_updated_pages(BREACHED, [load_fixture("compromised_breacheddb_lookup_email_page.json")])

        run(search_compromised_email, [_user()])

        item = entity(action_output)
        assert {c for c, _ in gib.updated_requests} == {BREACHED}  # apt/threat is not case-shaped: never pulled
        assert item["found"] is True and item["collections"] == [{"collection": BREACHED, "records": 1}]

    def test_after_a_complete_email_form_the_plain_form_still_adds_only_bare_only_collections(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The plain form adds only bare-only collections when the email: form completed.
        gib.set_search_result(EMAIL_Q, None)
        gib.set_search_result(LOOKUP_EMAIL, _hits(("compromised/breached", 1)))

        run(search_compromised_email, [_user()])

        assert gib.updated_requests == []


# -- coverage: run-level faults on the plain form keep what was written
# -----------------------------------------


class TestPlainFormRunFaults:
    SECOND = "user-2@example.invalid"

    def _two(self, gib: MockGroupIBTI) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

    def _assert_failed_with_the_first_written(
        self, action_output: MockActionOutput, platform: PlatformWrites, phrase: str
    ) -> None:
        results = action_output.results
        assert results.execution_state.value != EXECUTION_STATE_COMPLETED and phrase in results.output_message, (
            results.output_message
        )
        assert [e.identifier.lower() for e in platform.updated_entities] == [LOOKUP_EMAIL]
        assert "Traceback" not in results.output_message

    def test_a_plain_form_429_fails_the_run_and_keeps_the_written_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._two(gib)
        gib.fail("search", 429, {"code": 429, "message": "slow down"}, after=3, times=1)  # entity 2's plain form

        run(search_compromised_email, [_user(), _user(self.SECOND)])

        self._assert_failed_with_the_first_written(action_output, platform, "HTTP 429")

    def test_a_plain_form_tls_failure_fails_the_run_and_keeps_the_written_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._two(gib)
        gib.raise_on("search", requests.exceptions.SSLError("certificate verify failed"), after=3)

        run(search_compromised_email, [_user(), _user(self.SECOND)])

        self._assert_failed_with_the_first_written(action_output, platform, "TLS")

    def test_a_plain_form_401_on_entity_two_fails_the_run_and_keeps_the_written_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._two(gib)
        gib.fail("search", 401, {"code": 401, "message": "Unauthorized"}, after=3, times=1)

        run(search_compromised_email, [_user(), _user(self.SECOND)])

        self._assert_failed_with_the_first_written(action_output, platform, "HTTP 401")

    def test_a_plain_form_403_on_entity_two_fails_the_run_and_keeps_the_written_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._two(gib)
        gib.fail("search", 403, {"code": 403, "message": "Forbidden"}, after=3, times=1)

        run(search_compromised_email, [_user(), _user(self.SECOND)])

        self._assert_failed_with_the_first_written(action_output, platform, "HTTP 403")

    def test_a_plain_form_503_on_entity_two_fails_the_run_and_keeps_the_written_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._two(gib)
        gib.fail("search", 503, "<html>unavailable</html>", after=3, times=1)

        run(search_compromised_email, [_user(), _user(self.SECOND)])

        self._assert_failed_with_the_first_written(action_output, platform, "HTTP 503")

    def test_a_plain_form_of_the_wrong_shape_fails_the_run_and_keeps_the_written_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        self._two(gib)
        gib.set_search_result(self.SECOND, {"unexpected": "shape"})

        run(search_compromised_email, [_user(), _user(self.SECOND)])

        self._assert_failed_with_the_first_written(action_output, platform, "search answered")


# -- The breacheddb short-page stop trusts the page's own count
# -------------------------------------------------------


class TestShortPageWithALargerCount:
    def _pages(self) -> list[dict]:
        first = load_fixture("compromised_breacheddb_lookup_email_page.json")  # 2 rows, one of them this address
        second = json.loads(json.dumps(first))
        second["items"] = [dict(second["items"][0], id=["4f0c0ffee0000000000000000000beef"])]
        second["count"], second["seqUpdate"] = 1, first["seqUpdate"] + 1
        first = dict(first, count=3)  # the server says 3 records: the short page is not the whole answer
        return [first, second]

    def test_a_short_page_whose_count_says_more_is_followed_and_its_records_kept(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 3)))
        gib.set_updated_pages(BREACHED, self._pages())

        run(search_compromised_email, [_user()], {"Max records": "50"})

        assert [c for c, _ in gib.updated_requests].count(BREACHED) >= 2
        assert entity(action_output)["collections"] == [{"collection": BREACHED, "records": 2}]

    def test_a_short_page_whose_count_equals_its_rows_is_one_request(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The fixture's count (2) equals its rows (2): the short-page stop holds.
        gib.set_search_result(EMAIL_Q, _hits(("compromised/breached", 1)))
        gib.set_updated_pages(BREACHED, [load_fixture("compromised_breacheddb_lookup_email_page.json")])

        run(search_compromised_email, [_user()], {"Max records": "50"})

        assert [c for c, _ in gib.updated_requests].count(BREACHED) == 1


# -- The second round of pulls checks the slice before its first pull
# --------------------------------------------------


class TestSliceSpentByThePlainForm:
    def test_a_slice_spent_by_the_plain_form_stops_the_bare_only_pull(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        from .enrich_helpers import deadline_in

        clock = _clock(monkeypatch)
        gib.on_updated = clock.ticker(20)  # the account_group pull (page + terminal page): 40 s of the 60 s slice
        _ticks(gib, clock, 1, 40)  # email: form fast; the plain form complete (< 45 s) but past the slice
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_search_result(LOOKUP_EMAIL, _hits(("compromised/messenger", 2)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user()], input_context=deadline_in(100))

        assert "compromised/messenger" not in {c for c, _ in gib.updated_requests}
        notes = entity(action_output)["notes"]
        assert any("time budget" in n and "compromised/messenger" in n for n in notes), notes


# -- A collection over the size cap is settled, not transient (never holds an earlier find)
# -------------------------


class TestSizeCappedCollectionBesideAFind:
    def test_a_size_capped_collection_beside_a_find_writes_over_an_earlier_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        from group_ib_ti.core.transport import ResponseTooLarge

        def too_large(collection: str, params: dict) -> None:
            if collection == "osi/public_leak":
                raise ResponseTooLarge("osi/public_leak", 10, 32 * 1024 * 1024, 33 * 1024 * 1024, "size")

        gib.updated_hook = too_large
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1), ("osi/public_leak", 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])

        run(search_compromised_email, [_user(found="True")])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert len(platform.updated_entities) == 1
        assert any("osi/public_leak" in n and "safety cap" in n for n in entity(action_output)["notes"])


# -- The timing arithmetic and the redaction scope in the docs
# -------------------------------------------------------


@pytest.mark.parametrize("path", ["README.md", "actions/search_compromised_email.yaml", "docs/release_notes_full.yaml"])
def test_two_cold_entities_per_900_s_run_and_235_s_worst_case(path: str) -> None:
    text = (INTEGRATION_PATH / path).read_text(encoding="utf-8")
    if path == "docs/release_notes_full.yaml":
        text = str(next(n for n in __import__("yaml").safe_load(text) if note_is(n, "fixes"))["description"])
    flat = " ".join(text.split()).replace("`", "")
    if path.endswith(
        "search_compromised_email.yaml"
    ):  # the short form (build limit): the count, without the arithmetic
        assert "about 2 such addresses fit one 900 s run" in flat and "at least 900 s" in flat
        return
    assert "about 2 cold e-mail entities per 900 s run" in flat and "3 when the email: form answers fast" not in flat
    assert "235 s" in flat


def test_the_release_note_names_every_redacted_parameter() -> None:
    import yaml

    note = next(
        n
        for n in yaml.safe_load((INTEGRATION_PATH / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))
        if note_is(n, "fixes")
    )
    assert all(f"{k}=" in note["description"] for k in ("q", "ip", "domain"))


# -- coverage
# -----------------------------------------------------------------------------------------------


class TestClosingCoverage:
    SECOND = "user-2@example.invalid"

    @pytest.mark.parametrize(
        ("exc", "phrase"),
        [
            (requests.exceptions.ReadTimeout("synthetic read timeout"), "timeout"),
            (requests.exceptions.ConnectionError("synthetic connection drop"), "connect"),
        ],
    )
    def test_a_plain_form_timeout_or_drop_on_entity_2_fails_the_run_and_keeps_entity_1(
        self, exc, phrase, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(EMAIL_Q, _hits((ACCOUNTS, 1)))
        gib.set_updated_pages(ACCOUNTS, [load_fixture("updated_compromised_account_group_page.json")])
        gib.raise_on("search", exc, after=3)  # entity 1: email:, plain; entity 2: email:, then the plain form fails

        run(search_compromised_email, [_user(), _user(self.SECOND)])

        results = action_output.results
        assert (
            results.execution_state.value != EXECUTION_STATE_COMPLETED and phrase in results.output_message.lower()
        ), results.output_message
        assert [e.identifier.lower() for e in platform.updated_entities] == [LOOKUP_EMAIL]

    def test_a_listed_breacheddb_after_an_email_form_400_stays_pending(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # A /search 400 leaves the entity pending even when Collections lists the collection to pull - nothing is
        # pulled.
        gib.fail("search", 400, {"code": 400, "message": "synthetic"})

        run(search_compromised_email, [_user()], {"Collections": BREACHED})

        results = action_output.results
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL] and platform.updated_entities == []
        )
        assert gib.updated_requests == [] and "/search rejected the query (HTTP 400)" in results.output_message
