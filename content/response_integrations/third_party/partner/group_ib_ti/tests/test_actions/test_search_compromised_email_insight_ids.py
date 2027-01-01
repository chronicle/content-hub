"""``Search Compromised Email``: a found address's insight names the record ids, so the analyst can open a record.

Ids are shown for the collections ``Get TI Record by ID`` fetches; ``compromised/breacheddb`` (its ids are lists and it
is not fetched by id) keeps its count only. An id that is not a plain token is counted, never shown.
"""

from __future__ import annotations

from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import search_compromised_email

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..fixtures.generate import LOOKUP_EMAIL
from .enrich_helpers import entity, run

HINT = "Open a record with Get TI Record by ID (Collection + Record ID)."


def _feeds(gib: MockGroupIBTI, account_page=None) -> None:
    gib.set_search_result(f"email:{LOOKUP_EMAIL}", load_fixture("search_200_email.json"))
    gib.set_updated_pages(
        "compromised/account_group", [account_page or load_fixture("updated_compromised_account_group_page.json")]
    )
    gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])


def _message(platform: PlatformWrites) -> str:
    ((_, message, _),) = platform.insights
    return message


class TestRecordIds:
    def test_a_found_address_names_the_record_id_and_how_to_open_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _feeds(gib)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        (kept,) = entity(action_output)["records"]["compromised/account_group"]
        message = _message(platform)
        assert f"compromised/account_group (1 record: {kept['id']}" in message and HINT in message

    def test_breacheddb_keeps_its_count_only(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _feeds(gib)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        (kept,) = entity(action_output)["records"]["compromised/breacheddb"]
        message = _message(platform)
        assert "compromised/breacheddb (1 record)" in message and kept["id"][0] not in message

    def test_an_id_that_is_not_a_plain_token_is_never_shown(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = load_fixture("updated_compromised_account_group_page.json")
        for record in page["items"]:
            record["id"] = "<b>x</b> " + str(record["id"])
        _feeds(gib, page)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        message = _message(platform)
        assert "compromised/account_group (1 record)" in message and "<b>" not in message

    def test_the_ids_survive_mask_sensitive_data(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _feeds(gib)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Mask sensitive data": "true"})

        (kept,) = entity(action_output)["records"]["compromised/account_group"]
        assert f"(1 record: {kept['id']}" in _message(platform)

    def _item(self, n: int, refs: list):
        from group_ib_ti.core.enrichment import ACTION_EMAIL, Enrichment

        item = Enrichment(LOOKUP_EMAIL, LOOKUP_EMAIL, "email", 60, action=ACTION_EMAIL)
        item.collections = {"darkweb/forums": n}
        item.record_refs = {"darkweb/forums": refs}
        item.link_hosts = frozenset({"tap.group-ib.com"})
        return item

    def test_more_than_five_ids_are_counted_not_listed(self) -> None:
        item = self._item(7, [(f"id-{n}", None) for n in range(5)])

        (seen, hint) = item._context_sentences()

        assert seen == "Seen in darkweb/forums (7 records: id-0, id-1, id-2, id-3, id-4 and 2 more)." and hint == HINT

    def test_the_ids_are_those_seen_at_pull_time_whatever_the_result_keeps(self) -> None:
        # The result-size guard drops the largest records from the JSON; the insight still names them.
        item = self._item(2, [("id-0", None), ("id-1", None)])
        item.records = {}

        assert item._context_sentences()[0] == "Seen in darkweb/forums (2 records: id-0, id-1)."

    def test_an_id_not_shown_is_still_counted_as_more(self) -> None:
        item = self._item(3, [("id-0", None)])  # two ids were not plain tokens

        assert item._context_sentences()[0] == "Seen in darkweb/forums (3 records: id-0 and 2 more)."

    def test_a_record_s_own_portal_link_follows_its_id_and_replaces_the_single_portal_sentence(self) -> None:
        item = self._item(2, [("id-0", "https://tap.group-ib.com/cd/x?id=id-0"), ("id-1", "https://evil.example/x")])
        item.portal_link = "https://tap.group-ib.com/cd/x?id=id-0"

        sentences = item._context_sentences()

        assert sentences[0] == "Seen in darkweb/forums (2 records: id-0 (https://tap.group-ib.com/cd/x?id=id-0), id-1)."
        assert not any(s.startswith("Portal:") for s in sentences) and "evil" not in " ".join(sentences)

    def test_the_pull_fills_the_ids_and_links(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        _feeds(gib)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        (kept,) = entity(action_output)["records"]["compromised/account_group"]
        assert f"compromised/account_group (1 record: {kept['id']} ({kept['portalLink']}))" in _message(platform)

    def test_a_found_insight_over_many_collections_stays_inside_the_cap(self) -> None:
        from group_ib_ti.core.enrichment import ACTION_EMAIL, INSIGHT_CAP, Enrichment

        item = Enrichment(LOOKUP_EMAIL, LOOKUP_EMAIL, "email", 60, action=ACTION_EMAIL)
        item.queried = item.found = True
        item.link_hosts = frozenset({"tap.group-ib.com"})
        slugs = [f"compromised/collection_{n}" for n in range(9)]
        item.collections = {slug: 5 for slug in slugs}
        item.record_refs = {
            slug: [("a" * 40 + str(n), "https://tap.group-ib.com/cd/x?id=" + "a" * 40 + str(n)) for n in range(5)]
            for slug in slugs
        }

        assert len(" ".join(item._context_sentences())) > INSIGHT_CAP and len(item.insight()) == INSIGHT_CAP

    def test_without_a_run_s_hosts_no_link_is_shown(self) -> None:
        # Fail closed: the hosts a link may point to are given by the run (the portal and the API URL's own).
        from group_ib_ti.core.enrichment import ACTION_EMAIL, Enrichment

        item = Enrichment(LOOKUP_EMAIL, LOOKUP_EMAIL, "email", 60, action=ACTION_EMAIL)
        item.collections = {"darkweb/forums": 1}
        item.record_refs = {"darkweb/forums": [("id-0", "https://tap.group-ib.com/cd/x?id=id-0")]}

        assert item._context_sentences()[0] == "Seen in darkweb/forums (1 record: id-0)."

    def test_a_page_repeating_a_record_lists_its_id_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = load_fixture("updated_compromised_account_group_page.json")
        page["items"] = page["items"] + [dict(r) for r in page["items"]]
        _feeds(gib, page)

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Max records": "10"})

        kept = entity(action_output)["records"]["compromised/account_group"]
        assert _message(platform).count(str(kept[0]["id"]) + " (") == 1
