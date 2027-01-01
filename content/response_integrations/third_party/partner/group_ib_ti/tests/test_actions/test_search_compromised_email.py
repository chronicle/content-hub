"""Search Compromised Email: /search then the case-shaped collections, whole-address filtering, masking, per-collection
403s, the time budget (written under GIB_TI_email_)."""

from __future__ import annotations

import json
import re

import pytest
import requests
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_compromised_email
from group_ib_ti.core.enrichment import PREFIX_EMAIL

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession
from ..fixtures.generate import LOOKUP_EMAIL
from .enrich_helpers import EXPIRED_DEADLINE, FakeClock, deadline_in, entity, run


class TestSearchCompromisedEmail:
    def _feeds(self, gib: MockGroupIBTI) -> None:
        # /search: two compromised hits (one under its legacy slug), one report feed, one hit of the
        # wrong shape. The pages hold other users' records too - what q=<email> really returns.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            load_fixture("search_200_email.json") + [{"apiPath": ["not", "a", "string"], "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])

    def test_only_records_carrying_the_address_are_kept_masked_and_scored_from_severity(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        self._feeds(gib)

        # Masking is opt-in - on here, so the placeholder assertion below keeps pinning it.
        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Max records": "2", "Mask sensitive data": "true"},
        )

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert item["found"] is True
        # The legacy /search slug is translated, the report feed is skipped (not case-shaped). The
        # account_group page holds users 1-3 and the breacheddb page a record of another user from
        # the same e-mail domain: only the records that contain the address count.
        assert item["collections"] == [
            {"collection": "compromised/account_group", "records": 1},
            {"collection": "compromised/breacheddb", "records": 1},
        ]
        dumped = json.dumps(item["records"])
        assert (
            LOOKUP_EMAIL in dumped and "user-2@" not in dumped and "user-3@" not in dumped and "user-102@" not in dumped
        )
        assert (item["score"], item["score_source"], item["classification"]) == (80, "derived", "Malicious")
        assert "severity" in item["score_note"]
        assert "Synthetic-Pass" not in dumped and "********" in dumped
        # Fewer than Max records were kept from each page, so the next (terminal) page is asked for.
        # A filtered pull pages at the feed's cap (bounded to 500), not at Max records: the server
        # answers q=<email> with every record of the domain, and 10 at a time would take hundreds of calls.
        pulled = [c for c, _ in gib.updated_requests]
        assert pulled == ["compromised/account_group"] * 2 + ["compromised/breacheddb"] * 2
        # Field-scoped where the feed has a field: login: on account_group,
        # email: on breacheddb. The whole-address filter stays as the second line of defence.
        assert {c: params["q"] for c, params in gib.updated_requests} == {
            "compromised/account_group": f"login:{LOOKUP_EMAIL}",
            "compromised/breacheddb": f"email:{LOOKUP_EMAIL}",
        }
        # Breacheddb pages at min(Max records, 50) (was 200) - with the email: field
        # query
        # every record matches, so one page is the answer; <= 50 stays clear of the unserializable-record 500.
        assert {c: params["limit"] for c, params in gib.updated_requests} == {
            "compromised/account_group": "500",
            "compromised/breacheddb": "2",
        }
        ((_, message, _),) = platform.insights
        assert "source: derived" in message and "compromised/account_group" in message
        assert "user-2@" not in message

    def test_an_address_contained_in_another_address_is_not_a_match(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Record 2 belongs to john.user-1@…, record 3 to user-1@example.invalid.test: both contain the
        # looked-up address as a substring and neither is this user.
        page = load_fixture("updated_compromised_account_group_page.json")
        text = (
            json
            .dumps(page)
            .replace("user-2@example.invalid", "john.user-1@example.invalid")
            .replace("user-3@example.invalid", "user-1@example.invalid.test")
        )
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 3}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/account_group", [json.loads(text)])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["collections"] == [{"collection": "compromised/account_group", "records": 1}]
        dumped = json.dumps(item["records"])
        assert "john.user-1@" not in dumped and "example.invalid.test" not in dumped and LOOKUP_EMAIL in dumped

    @staticmethod
    def _advancing(pages: list[dict]) -> list[dict]:
        """The pages of one feed carry advancing cursors, as the live API serves them. The fixture page is reused as it
        is, so without this every page would repeat one ``seqUpdate`` - which the library reads as a stalled feed and
        stops on (pinned on its own in ``test_library_walk_paging.py``)."""
        out = []
        for index, page in enumerate(pages):
            page = json.loads(json.dumps(page))
            page["seqUpdate"] += index * 1000
            for position, item in enumerate(page["items"]):
                item["seqUpdate"] += index * 1000
                item["id"] = "{:02d}{}".format(index * 10 + position, item["id"][2:])  # a later page is other records
            out.append(page)
        return out

    def _pages_of_other_users(self, n: int) -> list[dict]:
        page = load_fixture("updated_compromised_account_group_page.json")
        return self._advancing([
            json.loads(json.dumps(page).replace("user-1@example.invalid", "user-7@example.invalid")) for _ in range(n)
        ])

    def test_a_filtered_pull_walks_every_page_when_there_is_no_deadline(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 9}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/account_group", self._pages_of_other_users(3))

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["found"] is False and item["records"] == {} and item["notes"] == []
        assert len(gib.updated_requests) == 4  # three pages of other users plus the terminal page
        assert action_output.results.json_output.json_result["summary"]["pending"] == []
        assert len(platform.updated_entities) == 1

    def test_a_lookup_cut_before_any_record_was_seen_keeps_the_earlier_verdict_and_is_pending(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # Round-4 rule: a cut lookup that saw nothing is unknown, not "not found" - writing it would
        # replace yesterday's real verdict with Unknown. It stays pending (the per-entity slice
        # protects the later entities, so nothing starves).
        monkeypatch.setattr(
            "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3
        )  # the 3-record pages count as full pages
        entity = create_entity(LOOKUP_EMAIL, EntityType.USER)
        entity.additional_properties.update({
            PREFIX_EMAIL + "found": "True",
            PREFIX_EMAIL + "classification": "Malicious",
        })
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 9}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/breacheddb", self._pages_of_other_users(3))

        run(search_compromised_email, [entity], input_context=EXPIRED_DEADLINE)

        results = action_output.results
        # The run reached no verdict at all: FAILED, so a playbook does not take the "nothing found" branch.
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        result = results.json_output.json_result
        # account_group's empty page (cheap, first); the slice is checked before every further pull, so
        # breacheddb is never started.
        assert len(gib.updated_requests) == 1
        assert result["entities"] == [] and result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert (
            platform.updated_entities == []
            and entity.additional_properties[PREFIX_EMAIL + "classification"] == "Malicious"
        )
        assert "time budget" in results.output_message and "summary.pending" in results.output_message

    def test_a_lookup_cut_after_a_matching_record_was_seen_is_written_as_partial(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 9}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group",
            [load_fixture("updated_compromised_account_group_page.json")] + self._pages_of_other_users(3),
        )

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], input_context=EXPIRED_DEADLINE)

        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [
            {"collection": "compromised/account_group", "records": 1}
        ]
        assert (item["score"], item["classification"]) == (80, "Malicious")
        assert any("partial" in n and "compromised/account_group" in n for n in item["notes"])
        assert "partial" in platform.updated_entities[0].additional_properties[PREFIX_EMAIL + "notes"]

    def test_a_collection_the_account_is_not_granted_is_a_note_not_a_credentials_failure(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # /search succeeded (the key is fine) and names a case-shaped collection whose /updated route the
        # account is not granted: that pull answers 403. The other hit and the other entity still run.
        second = "user-2@example.invalid"
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_search_result(
            f"email:{second}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        # Fast-first order: account_group is pulled before breacheddb, so the breacheddb call is the
        # second /updated call of the first entity (Max records 1 stops each pull after its page).
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)
        page = load_fixture("updated_compromised_account_group_page.json")
        gib.set_updated_pages("compromised/account_group", [page, json.loads(json.dumps(page))])  # one page per entity

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(second, EntityType.USER)],
            {"Max records": "1"},
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert "rejected the credentials" not in results.output_message
        first, other = results.json_output.json_result["entities"]
        assert first["found"] is True and first["collections"] == [
            {"collection": "compromised/account_group", "records": 1}
        ]
        assert any("compromised/breacheddb" in n and "HTTP 403" in n and "not granted" in n for n in first["notes"])
        assert other["found"] is True and other["notes"] == []
        assert len(platform.updated_entities) == 2
        assert (
            "1 collection pull" in results.output_message and "HTTP 403" in results.output_message
        )  # the run says so, not only the note

    def test_a_feed_without_a_field_form_gets_the_bare_address(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "osi/git_repository", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("osi/git_repository", [load_fixture("updated_osi_git_repository_page.json")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert {c: params["q"] for c, params in gib.updated_requests} == {"osi/git_repository": LOOKUP_EMAIL}

    def test_collections_are_pulled_fast_first_breacheddb_last(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # /search names the slow feeds first; the pulls still go cheap-first: everything else, then
        # osi/public_leak, then compromised/breacheddb (a cold query there can take 20-40 s).
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [  # pulls follow the email: form's /search, not the plain one
                {"apiPath": "compromised/breached", "count": 1},
                {"apiPath": "osi/public_leak", "count": 1},
                {"apiPath": "compromised/account_group", "count": 1},
                {"apiPath": "osi/git_repository", "count": 1},
            ],
        )
        for slug in ("compromised/account_group", "osi/git_repository", "osi/public_leak"):
            gib.set_updated_pages(slug, [load_fixture(f"updated_{slug.replace('/', '_')}_page.json")])
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        order = list(dict.fromkeys(c for c, _ in gib.updated_requests))
        assert order == ["compromised/account_group", "osi/git_repository", "osi/public_leak", "compromised/breacheddb"]

    def test_the_collections_parameter_limits_the_pull_and_notes_what_search_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        self._feeds(gib)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Collections": "compromised/account_group"},
        )

        item = entity(action_output)
        assert item["collections"] == [{"collection": "compromised/account_group", "records": 1}]
        assert {c for c, _ in gib.updated_requests} == {"compromised/account_group"}
        assert any("compromised/breacheddb named by /search, not in Collections" in n for n in item["notes"])

    def test_the_collections_parameter_accepts_legacy_slugs_and_spaces(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        self._feeds(gib)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Collections": " compromised/breached , osi/git_repository"},
        )

        # A collection named in Collections is pulled even when /search does not
        # name it.
        assert {c for c, _ in gib.updated_requests} == {"compromised/breacheddb", "osi/git_repository"}
        assert entity(action_output)["collections"] == [{"collection": "compromised/breacheddb", "records": 1}]

    def test_an_unknown_collection_fails_naming_it_before_any_request(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        self._feeds(gib)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Collections": "compromised/account_group, apt/threat, nonsense"},
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "Collections" in results.output_message
            and "apt/threat" in results.output_message
            and "nonsense" in results.output_message
        )
        assert "Traceback" not in results.output_message and gib_session.request_history == []

    def test_a_cold_query_400_is_retried_once_and_then_answers(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # A cold breacheddb query can take 20-40 s and sometimes comes back as an empty-body 400 or a dropped
        # connection; the second call answers quickly (server-side cache).
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/breacheddb", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])
        gib.fail_sequence("updated", [(400, "")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert (
            item["found"] is True
            and item["collections"] == [{"collection": "compromised/breacheddb", "records": 1}]
            and item["notes"] == []
        )
        assert (
            len([r for r in gib_session.request_history if r.request.url.path.endswith("/updated")]) == 2
            # the 400 and the retry's page: no terminal-page request after a short breacheddb page
        )

    def test_two_cold_query_failures_are_a_note_and_pending_without_a_match(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/breacheddb", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        # Breacheddb gets up to three attempts on a first-page 400 (was two).
        gib.fail_sequence("updated", [(400, ""), (400, ""), (400, "")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED  # the only entity reached no verdict
        assert (
            "none could be read (answered HTTP 400 three times" in results.output_message
            and "): not searched - re-run" in results.output_message
            # The email: form counts this collection, so its note is the counted form
        )
        assert "did not answer in time" not in results.output_message  # the class is named, not guessed
        assert "rejected the credentials" not in results.output_message and "Traceback" not in results.output_message
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL] and platform.updated_entities == []
        )

    def test_a_400_past_the_entitys_budget_is_not_retried(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The retry costs a second request: with the budget already spent it is not made, and the note says so.
        # Breacheddb is not even started with less than 65 s left (its own test in
        # test_search_time_budget.py), so the not-retried rule is pinned on account_group, where it still holds as
        # before.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail_sequence("updated", [(400, ""), (400, "")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], input_context=EXPIRED_DEADLINE)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert len([r for r in gib_session.request_history if r.request.url.path.endswith("/updated")]) == 1
        assert "answered HTTP 400" in results.output_message and "not retried" in results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]

    def test_a_cold_query_failure_on_one_feed_does_not_stop_the_others(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # account_group (first) answers; breacheddb (last) fails twice: the entity is written from
        # account_group with a note, and the run says so.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        # Breacheddb gets up to three attempts on a first-page 400 (was two).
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

        with caplog.at_level("WARNING"):
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [
            {"collection": "compromised/account_group", "records": 1}
        ]
        assert any(
            n.startswith("compromised/breacheddb: Group-IB /search reports 1 record(s)")
            and "answered HTTP 400 three times" in n
            for n in item["notes"]
            # The email: form counts this collection, so its note is the counted form
        )
        assert "answered HTTP 400 three times" in caplog.text and "1 collection pull" in results.output_message

    def test_a_400_on_a_later_page_keeps_the_matches_already_read_as_partial(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Page 1 (full) holds the address, page 2 answers 400 - twice, so the retry does not help. The
        # match is kept (like a later-page 403), the note is "partial", and the value is not blamed:
        # the server parsed it on page 1. The next collection is still pulled.
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        page = load_fixture("updated_compromised_account_group_page.json")
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/account_group", "count": 1}, {"apiPath": "compromised/breacheddb", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail_sequence(
            "updated", [(200, page), (400, ""), (200, page), (400, "")]
        )  # account_group (first): page, 400, retry page, 400
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True
        assert item["collections"] == [
            {"collection": "compromised/account_group", "records": 1},
            {"collection": "compromised/breacheddb", "records": 1},
        ]
        note = next(n for n in item["notes"] if "compromised/account_group" in n)
        assert note.startswith("partial:") and "HTTP 400" in note and "page(s)" in note
        assert "the value is the cause" not in note and "not searched" not in note

    def test_a_later_page_400_keeps_the_pages_already_read_and_is_not_retried(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        # A full page with the match, then 400 on the next page. The pages read are never thrown away:
        # the pull is kept as "partial" at once - no retry (a retry restarts from page 1 and could lose
        # them to a first-page 400) - and the value is not blamed: the server parsed it on page 1.
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        page = load_fixture("updated_compromised_account_group_page.json")
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail_sequence("updated", [(200, page), (400, "")])  # page, then 400 on the next page

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [
            {"collection": "compromised/account_group", "records": 1}
        ]
        (note,) = [n for n in item["notes"] if "compromised/account_group" in n]
        assert note.startswith("partial:") and "HTTP 400" in note
        assert (
            "the value is the cause" not in note
            and "twice" not in note
            and "the value is the cause" not in results.output_message
        )
        assert (
            len([r for r in gib_session.request_history if r.request.url.path.endswith("/updated")]) == 2
        )  # page + the 400: no retry

    def test_a_400_after_a_full_page_with_the_budget_spent_keeps_the_page(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        # Budget left after a full page (more may follow), spent during the 400 request: no retry, but
        # the page attempt 1 read is kept - "partial", not "not retried". (With the budget already spent
        # before the run, drain stops after page 1 and never asks for the next page - no 400 at all.)
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        gib.on_updated = clock.ticker(50)  # page 1 at t=50 (< 60 budget), the 400 request ends at t=100
        page = load_fixture("updated_compromised_account_group_page.json")
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail_sequence("updated", [(200, page), (400, "")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], input_context=deadline_in(100))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [
            {"collection": "compromised/account_group", "records": 1}
        ]
        (note,) = [n for n in item["notes"] if "compromised/account_group" in n]
        assert note.startswith("partial:") and "HTTP 400" in note and "not retried" not in note
        assert len([r for r in gib_session.request_history if r.request.url.path.endswith("/updated")]) == 2  # no retry

    def test_a_400_on_the_terminal_request_after_a_short_page_is_a_clean_not_found(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # The short page (3 records < the 500 cap) means the feed was read to its end; the 400 on the
        # terminal request - with the budget spent during it - changes nothing, like the 403 path:
        # not found, no note, nothing pending.
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(50)
        others = self._pages_of_other_users(1)[0]
        other = "user-9@example.invalid"
        gib.set_search_result(
            f"email:{other}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail_sequence("updated", [(200, others), (400, "")])

        run(search_compromised_email, [create_entity(other, EntityType.USER)], input_context=deadline_in(100))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert (
            item["found"] is False
            and item["notes"] == []
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert len(platform.updated_entities) == 1 and "collection pull" not in results.output_message

    def test_a_400_on_a_later_page_before_any_match_is_not_fully_searched_and_pending(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        others = self._pages_of_other_users(1)[0]
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail_sequence("updated", [(200, others), (400, ""), (200, others), (400, "")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED  # the only entity reached no verdict
        assert "not fully searched" in results.output_message and "HTTP 400" in results.output_message
        assert "the value is the cause" not in results.output_message and "not searched -" not in results.output_message
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL] and platform.updated_entities == []
        )

    def test_the_run_history_line_does_not_claim_a_retry_for_a_later_page_400(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Found in account_group; breacheddb (pulled last) reads one full page without a match, then 400:
        # the entity is written with a "not fully searched" note and the run history must not say the
        # 400 was retried - a later-page 400 never is.
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        match = load_fixture("updated_compromised_account_group_page.json")
        others = self._pages_of_other_users(1)[0]
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail_sequence(
            "updated", [(200, match), (200, {"count": 0, "items": [], "seqUpdate": 1}), (200, others), (400, "")]
        )

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and any(
            "not fully searched" in n and "compromised/breacheddb" in n for n in item["notes"]
        )
        message = results.output_message
        assert "collection pull" in message and "retried once when the budget allowed" not in message
        assert "a first-page 400 is retried once" in message and "later-page one keeps the pages read" in message

    def test_the_pending_reason_names_each_failure_class_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # account_group (first): 403 before any page; breacheddb (last): 400 twice. No match anywhere.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        # Breacheddb gets up to three attempts on a first-page 400 (was two).
        gib.fail_sequence("updated", [(403, {"code": 1, "message": "Forbidden"}), (400, ""), (400, ""), (400, "")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        message = results.output_message
        assert message.count("HTTP 403") == 1 and message.count("HTTP 400 three times") == 1
        reason = message.split("could not be searched before the lookup completed: ", 1)[1]
        assert "; " in reason and reason.count("answered HTTP") == 2

    def test_a_dropped_connection_on_one_collection_is_a_note_and_the_entity_is_pending_when_nothing_matched(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # In production urllib3 has already retried a dropped connection 6 times before the app sees it,
        # so it is never retried here - but /search answered, so it is this collection's condition, not
        # the run's: a note, and the entity stays pending with nothing matched.
        second = "user-2@example.invalid"
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_search_result(
            f"email:{second}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.drop_connection(
            "updated", after=1
        )  # entity 1 (Max records 1): one page, the bound stops it; entity 2's pull drops

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(second, EntityType.USER)],
            {"Max records": "1"},
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert (
            "none could be read (did not answer (connection failed)): not searched - re-run" in results.output_message
            # No retry claim; the email: form counts this collection, so its note is the counted form
        )
        assert "Could not connect" not in results.output_message and "Traceback" not in results.output_message
        assert [e.identifier.lower() for e in platform.updated_entities] == [LOOKUP_EMAIL]
        assert (
            results.json_output.json_result["summary"]["pending"] == [second] and gib.calls("updated") == 2
        )  # no retry

    def test_a_404_on_one_collection_after_search_answered_is_a_note_not_an_api_url_failure(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # /search answered on the same API URL, so the URL is proven: this collection's route is not there.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.fail(
            "updated", 404, {"code": 404, "message": "Not Found"}, after=2
        )  # account_group's page and terminal page, then breacheddb 404

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert (
            item["found"] is True
            and any(
                "compromised/breacheddb: Group-IB /search reports 1 record(s) for this value; none could be read "
                "(answered HTTP 404 (the collection is not available at this API)): not searched - re-run" == n
                for n in item["notes"]
            )
            # The email: form counts this collection, so its note is the counted form
        )
        assert "API URL" not in results.output_message and "1 collection pull" in results.output_message

    def test_a_search_answer_with_no_usable_hit_is_a_wrong_shape(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A hit list without one string apiPath is an API change, never found=false.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"path": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "search answered list[1]" in results.output_message and "apiPath" in results.output_message
        assert "compromised/account_group" not in results.output_message and platform.updated_entities == []

    def test_a_search_400_leaves_the_entity_pending_with_a_fixed_message(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        second = "user-2@example.invalid"
        gib.set_search_result(
            f"email:{second}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.fail("search", 400, {"code": 400, "message": "cannot parse SERVER-SAID-7a1"}, times=1)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(second, EntityType.USER)],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert (
            "/search rejected the query (HTTP 400)" in results.output_message
            and "SERVER-SAID-7a1" not in results.output_message
        )
        assert [e.identifier.lower() for e in platform.updated_entities] == [second]

    @pytest.mark.parametrize(
        ("exc", "phrase"),
        [
            (requests.exceptions.ReadTimeout("synthetic read timeout"), "timeout"),
            (requests.exceptions.SSLError("certificate verify failed"), "TLS handshake"),
        ],
    )
    def test_a_timeout_or_tls_failure_on_a_feed_is_never_retried_or_tolerated(
        self,
        exc,
        phrase,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/breacheddb", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.raise_on("updated", exc)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message
        assert "Traceback" not in results.output_message and platform.updated_entities == []
        assert gib.calls("updated") == 1  # one call, no retry (a raised route leaves no request history)

    def test_a_second_run_scoped_by_collections_replaces_the_whole_verdict(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Documented and deliberate: every run - scoped or not - replaces the action's whole
        # GIB_TI_email_* verdict. So two scoped runs must be sequential and the second one owns the result.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", load_fixture("search_200_email.json")
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.set_updated_pages(
            "compromised/breacheddb", [load_fixture("updated_compromised_breacheddb_page.json")]
        )  # other users only
        e = create_entity(LOOKUP_EMAIL, EntityType.USER)

        run(search_compromised_email, [e], {"Collections": "compromised/account_group"})
        assert (
            e.additional_properties[PREFIX_EMAIL + "found"] == "True"
            and e.additional_properties[PREFIX_EMAIL + "is_suspicious"] == "True"
        )

        run(search_compromised_email, [e], {"Collections": "compromised/breacheddb"})

        assert (
            e.additional_properties[PREFIX_EMAIL + "found"] == "False"
            and e.additional_properties[PREFIX_EMAIL + "is_suspicious"] == "False"
        )
        assert (
            PREFIX_EMAIL + "score" in e.additional_properties and e.additional_properties[PREFIX_EMAIL + "score"] == ""
        )

    def test_a_server_error_on_one_collection_is_a_note_and_pending_not_a_run_failure(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A 5xx after the SDK's retries on one of the collections /search named is that collection's
        # condition; timeouts, TLS failures, 401 and 429 still fail the run.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/breacheddb", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail("updated", 503, "<html>bad gateway</html>")

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED  # the only entity reached no verdict
        assert (
            "none could be read (did not answer (HTTP 503 after the SDK's retries)): not searched - re-run"
            in results.output_message
            # The email: form counts this collection, so its note is the counted form
        )
        assert "unavailable (HTTP 503)" not in results.output_message and platform.updated_entities == []
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]

    def test_an_entity_whose_only_collections_are_not_granted_keeps_its_earlier_verdict_and_is_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Nothing was searched: "not found" would be false, and writing it would erase last week's
        # verdict. The entity stays pending and, being the only one, the run ends FAILED naming the 403.
        entity = create_entity(LOOKUP_EMAIL, EntityType.USER)
        entity.additional_properties[PREFIX_EMAIL + "classification"] = "Malicious"
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})

        run(search_compromised_email, [entity])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "HTTP 403" in results.output_message
            and "not granted" in results.output_message
            and "rejected the credentials" not in results.output_message
        )
        result = results.json_output.json_result
        assert result["entities"] == [] and result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert (
            platform.updated_entities == []
            and entity.additional_properties[PREFIX_EMAIL + "classification"] == "Malicious"
        )

    def test_a_403_on_a_later_page_keeps_the_matches_already_read_as_partial(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
    ) -> None:
        monkeypatch.setattr(
            "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3
        )  # page 1 is a full page: more may follow
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 2}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.fail(
            "updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1
        )  # page 1 answers, page 2 is a 403

        with caplog.at_level("WARNING"):
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [
            {"collection": "compromised/account_group", "records": 1}
        ]
        assert (item["score"], item["classification"]) == (80, "Malicious")
        assert any("partial" in n and "HTTP 403" in n and "compromised/account_group" in n for n in item["notes"])
        assert "HTTP 403" in caplog.text

    def test_a_403_on_the_end_of_feed_request_is_not_partial_and_does_not_stop_the_other_collections(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # breacheddb: a short (complete) page with a green match, then the end-of-feed request gets a
        # transient 403. account_group (red) must still be pulled; the verdict is Malicious, not Low,
        # and nothing is "partial" - the feed was complete before the refused request.
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert [c["collection"] for c in item["collections"]] == [
            "compromised/account_group",
            "compromised/breacheddb",
        ]  # pull order: cheap first
        assert (item["score"], item["classification"]) == (80, "Malicious") and item["notes"] == []

    def test_a_403_part_way_through_a_collection_before_any_match_is_pending_not_not_found(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # Page 1: a full page of other users of the domain (nothing kept); page 2: 403. Nothing was
        # seen for this address, so the answer is unknown - never "not found" over an earlier verdict.
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        entity = create_entity(LOOKUP_EMAIL, EntityType.USER)
        entity.additional_properties[PREFIX_EMAIL + "classification"] = "Malicious"
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/account_group", self._pages_of_other_users(1))
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)

        run(search_compromised_email, [entity])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "HTTP 403" in results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert (
            platform.updated_entities == []
            and entity.additional_properties[PREFIX_EMAIL + "classification"] == "Malicious"
        )

    def test_a_403_part_way_through_one_collection_with_a_match_in_another_is_written_as_partial(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/account_group", "count": 1}, {"apiPath": "compromised/breacheddb", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/account_group", self._pages_of_other_users(1))
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)  # account_group page 2 only

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [{"collection": "compromised/breacheddb", "records": 1}]
        assert any(
            "compromised/account_group" in n and "HTTP 403" in n and "not fully searched" in n for n in item["notes"]
        )
        assert not any("verdict from the records seen" in n for n in item["notes"])  # none were seen there
        message = action_output.results.output_message
        assert (
            "1 collection pull" in message and "HTTP 403" in message
        )  # the run says so, for the "not fully searched" case too

    def test_a_403_on_the_end_of_feed_request_after_a_short_page_with_no_match_is_a_clean_not_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The short page (3 records < the 500 cap) means the feed was read to its end; the refused
        # terminal request changes nothing: not found, no note, nothing pending, COMPLETED.
        other = "user-9@example.invalid"
        gib.set_search_result(
            f"email:{other}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/account_group", self._pages_of_other_users(1))
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)

        run(search_compromised_email, [create_entity(other, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert (
            item["found"] is False
            and item["notes"] == []
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert len(platform.updated_entities) == 1 and "collection pull" not in results.output_message

    def test_the_refused_pull_counter_covers_written_entities_only(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Entity A: its only collection refused before any page -> pending (its note is in the pending
        # reason). Entity B: one collection refused, the other holds a match -> written with a note.
        # The counter in the message counts B's refused pull only.
        a, b = "user-9@example.invalid", LOOKUP_EMAIL
        gib.set_search_result(
            f"email:{a}", [{"apiPath": "compromised/breacheddb", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_search_result(
            f"email:{b}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        page = load_fixture("updated_compromised_account_group_page.json")
        gib.fail_sequence(
            "updated",
            [(403, {"code": 1, "message": "Forbidden"}), (200, page), (403, {"code": 1, "message": "Forbidden"})],
        )  # A: breacheddb 403; B: account_group answers (Max records 1 stops it), then breacheddb 403

        run(
            search_compromised_email,
            [create_entity(a, EntityType.USER), create_entity(b, EntityType.USER)],
            {"Max records": "1"},
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        result = results.json_output.json_result
        assert [e["entity"] for e in result["entities"]] == [b] and result["summary"]["pending"] == [a]
        assert "1 collection pull" in results.output_message and "1 entity:" in results.output_message

    def test_an_incomplete_entity_beside_a_clean_one_is_pending_and_the_run_says_why(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        clean = "user-9@example.invalid"
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_search_result(
            f"email:{clean}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/account_group", self._pages_of_other_users(1))
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, after=1, times=1)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(clean, EntityType.USER)],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        result = results.json_output.json_result
        assert [e["entity"] for e in result["entities"]] == [clean] and result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert (
            "1 entity:" in results.output_message
            and "HTTP 403" in results.output_message
            and "not fully searched" in results.output_message
        )
        assert "transient" in results.output_message  # the cause is not asserted as a missing grant

    def test_one_denied_collection_and_no_match_elsewhere_is_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # breacheddb answers 403 on its first page; account_group is searched cleanly and holds nothing
        # for this address. The answer is unknown (not "not found"): pending, and the run names the 403.
        other = "user-9@example.invalid"
        gib.set_search_result(
            f"email:{other}",
            [{"apiPath": "compromised/breacheddb", "count": 1}, {"apiPath": "compromised/account_group", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"}, times=1)

        run(search_compromised_email, [create_entity(other, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "HTTP 403" in results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [other] and platform.updated_entities == []

    def test_the_pending_summary_reads_as_counts_of_entities(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        addresses = [f"user-{n}@example.invalid" for n in (1, 2, 3)]
        for address in addresses:
            gib.set_search_result(
                f"email:{address}",
                [
                    {"apiPath": "compromised/breacheddb", "count": 1},
                    {"apiPath": "compromised/account_group", "count": 1},
                ],
            )  # pulls follow the email: form's /search, not the plain one
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})

        run(search_compromised_email, [create_entity(a, EntityType.USER) for a in addresses])

        message = action_output.results.output_message
        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        # Each counted collection keeps its own note (its count belongs to it)
        # -
        # one per collection (2 here), still once across the three entities.
        assert "3 entities:" in message and message.count("HTTP 403") == 2
        assert re.search(r"\d+ \d+ collection", message) is None

    def test_a_collection_named_under_two_slugs_is_pulled_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            [{"apiPath": "compromised/breached", "count": 1}, {"apiPath": "compromised/breacheddb", "count": 1}],
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["collections"] == [{"collection": "compromised/breacheddb", "records": 1}]
        assert (
            [c for c, _ in gib.updated_requests].count("compromised/breacheddb") == 1
            # one pull, one page: no terminal-page request after a short breacheddb page
        )

    def test_a_record_whose_id_is_a_list_is_deduplicated_too(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 2)
        page = load_fixture("compromised_breacheddb_lookup_email_page.json")  # breacheddb ids are lists
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/breached", "count": 2}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/breacheddb", [page, json.loads(json.dumps(page))])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["collections"] == [{"collection": "compromised/breacheddb", "records": 1}]

    def test_the_same_record_on_two_pages_is_counted_once(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # darkweb/forums pages advance by the minimum item cursor, so pages overlap. Dedupe by id
        # across pages.
        monkeypatch.setattr("group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3)
        page = load_fixture("updated_compromised_account_group_page.json")
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 2}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("compromised/account_group", [page, json.loads(json.dumps(page))])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        item = entity(action_output)
        assert item["collections"] == [{"collection": "compromised/account_group", "records": 1}]
        assert len(item["records"]["compromised/account_group"]) == 1

    def test_a_big_domain_on_the_first_entity_does_not_starve_the_second(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # Two addresses; the first one's domain pages for ever. Each entity gets its own slice of
        # the budget, so the second is still looked up and gets a real verdict.
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        monkeypatch.setattr(
            "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 3
        )  # the 3-record pages count as full pages
        gib.on_updated = clock.ticker(10)  # every feed request costs 10 s
        second = "user-2@example.invalid"
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 9}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_search_result(
            f"email:{second}", [{"apiPath": "compromised/account_group", "count": 1}]
        )  # pulls follow the email: form's /search, not the plain one
        page = load_fixture("updated_compromised_account_group_page.json")
        others = json.loads(json.dumps(page).replace("user-1@example.invalid", "user-7@example.invalid"))
        pages = self._advancing([others, others, others, page])  # advancing cursors
        gib.set_updated_pages("compromised/account_group", pages)

        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER), create_entity(second, EntityType.USER)],
            input_context=deadline_in(100),
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        result = results.json_output.json_result
        # Budget 60 s, two entities -> 30 s each: the first stops after three 10-second pages with nothing
        # seen (pending, not "not found"); the second then gets its own slice, finds its record on the
        # fourth page and sees the terminal page.
        (other,) = result["entities"]
        assert (
            other["entity"] == second
            and other["found"] is True
            and other["collections"] == [{"collection": "compromised/account_group", "records": 1}]
        )
        assert result["summary"]["pending"] == [LOOKUP_EMAIL]
        assert [e.identifier.lower() for e in platform.updated_entities] == [
            second
        ]  # the platform uppercases identifiers

    def test_a_feed_that_ends_as_the_deadline_passes_is_complete_not_partial(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
        gib.on_updated = clock.ticker(1_000)  # the single page takes longer than the whole budget
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", [{"apiPath": "compromised/account_group", "count": 3}]
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", self._pages_of_other_users(1)
        )  # 3 records < page size: the feed is exhausted

        # With the slice spent the plain form is not asked (bare-only collections
        # unknown -> pending); listing the collection keeps this test on what it pins - a feed exhausted at the
        # deadline.
        run(
            search_compromised_email,
            [create_entity(LOOKUP_EMAIL, EntityType.USER)],
            {"Collections": "compromised/account_group"},
            input_context=deadline_in(100),
        )

        item = entity(action_output)
        assert item["found"] is False and item["notes"] == []  # a complete answer, not a partial one

    def test_an_address_the_pages_do_not_carry_is_not_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # /search says "hit", the feed answers q=<email> with records of other users only (domain match).
        other = "user-999@example.invalid"
        gib.set_search_result(
            f"email:{other}", load_fixture("search_200_email.json")
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("updated_compromised_breacheddb_page.json")])

        run(search_compromised_email, [create_entity(other, EntityType.USER)])

        item = entity(action_output)
        assert item["found"] is False and item["collections"] == [] and item["records"] == {} and item["score"] is None
        # Not found is an outcome and gets an insight; the flag stays off.
        assert len(platform.insights) == 1 and platform.updated_entities[0].is_suspicious is False

    def test_mask_off_returns_plaintext_and_says_so_without_a_warning(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Off is the default, so the run states the setting at INFO instead of warning.
        self._feeds(gib)

        with caplog.at_level("INFO"):
            run(
                search_compromised_email,
                [create_entity(LOOKUP_EMAIL, EntityType.USER)],
                {"Mask sensitive data": "false"},
            )

        assert "Synthetic-Pass" in json.dumps(entity(action_output)["records"])
        assert (
            "Mask sensitive data: off" in caplog.text
            and "Mask sensitive data is OFF" not in caplog.text
            and "Synthetic-Pass" not in caplog.text
        )

    def test_no_hit_search_null_is_not_found(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}",
            None,
            # the API's literal null; pulls follow the email: form's /search, not the plain one
        )

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert item["found"] is False and item["score"] is None and gib.updated_requests == []

    def test_a_user_that_is_not_an_email_is_skipped(self, action_output: MockActionOutput) -> None:
        run(search_compromised_email, [create_entity("jdoe", EntityType.USER)])

        assert action_output.results.json_output.json_result["summary"]["skipped"] == ["jdoe"]
