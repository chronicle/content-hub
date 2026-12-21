"""Search CVE: osi/vulnerability with the exact q=id: fallback, CVSS-derived score, PoC masking, plus the time budget,
partial write-back and result-size rules (written under GIB_TI_cve_)."""

from __future__ import annotations

import json

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_cve
from group_ib_ti.core.enrichment import PREFIX_CVE

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import LOOKUP_CVE
from .enrich_helpers import EXPIRED_DEADLINE, entity, lookups, run


class TestEnrichCVE:
    def test_cvss_derived_score_exploit_body_masked_advisory_linked(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_page.json")])

        # Masking is opt-in - on here; the default-off delivery is pinned in test_masking_switch_actions.py.
        run(search_cve, [create_entity(LOOKUP_CVE.lower(), EntityType.CVE)], {"Mask sensitive data": "true"})

        item = entity(action_output)
        assert item["value"] == LOOKUP_CVE and item["found"] is True
        assert (item["score"], item["score_source"], item["classification"], item["is_suspicious"]) == (
            81,
            "derived",
            "Malicious",
            True,
        )
        assert item["context"]["epss"] == 0.42 and item["context"]["has_exploit"] is True
        assert item["portal_link"] == f"https://advisories.example/{LOOKUP_CVE}"
        (record,) = item["records"]["osi/vulnerability"]
        assert record["exploitList"][0]["sourceData"].startswith("[masked sourceData")
        assert "proof of concept" not in json.dumps(item)
        lookup = next(
            r for r in gib_session.request_history if r.request.url.path.endswith("/osi/vulnerability/updated")
        )
        assert query_params(lookup.request)["q"] == f'"{LOOKUP_CVE}"'
        assert platform.updated_entities[0].additional_properties[PREFIX_CVE + "epss"] == "0.42"

    def test_a_403_on_the_vulnerability_route_names_the_missing_grant_as_a_cause(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # osi/vulnerability is licensed separately: with a good key and no grant the route answers 403.
        # Nothing earlier in the run proved the key, so the message must name both causes.
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "HTTP 403" in results.output_message
            and "not granted" in results.output_message
            and "Ping" in results.output_message
        )
        assert "Traceback" not in results.output_message

    def test_malformed_identifier_is_skipped(self, action_output: MockActionOutput) -> None:
        run(search_cve, [create_entity("CVE-abc", EntityType.CVE)])

        assert action_output.results.json_output.json_result["summary"]["skipped"] == ["CVE-abc"]

    def test_the_verdict_comes_from_the_cve_record_not_from_a_bulletin_listing_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The page lists a vendor advisory first (CVSS 9.8, its own title, the CVE in cveList) and the
        # CVE's own record second (CVSS 8.1): score, title and link come from the record whose id matches.
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_mixed_page.json")])

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])

        item = entity(action_output)
        assert item["collections"] == [{"collection": "osi/vulnerability", "records": 2}]
        assert (item["score"], item["score_note"]) == (81, "CVSS 8.1 x 10")
        assert (
            item["context"]["title"] == "Synthetic vulnerability 1 in Example Server"
            and item["context"]["has_exploit"] is True
        )
        assert item["portal_link"] == f"https://advisories.example/{LOOKUP_CVE}" and item["notes"] == []

    def test_a_page_of_bulletins_only_is_scored_with_a_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        page = load_fixture("osi_vulnerability_lookup_mixed_page.json")
        page["items"] = page["items"][:1]  # the advisory alone
        gib.set_updated_pages("osi/vulnerability", [page])

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])

        item = entity(action_output)
        assert (
            item["found"] is True
            and item["score"] == 98
            and item["context"]["title"].startswith("Synthetic vendor advisory")
        )
        assert item["notes"] == ["no record with id = the CVE: score and title taken from the records listing it"]

    def test_the_cves_own_record_is_fetched_exactly_when_the_page_does_not_hold_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # A widely-cited CVE: Max records 1 and the first page is a bulletin listing it (CVSS 9.8).
        # The own record (8.1) must still decide the score, via one exact q=id:"CVE-…" lookup.
        mixed = load_fixture("osi_vulnerability_lookup_mixed_page.json")
        bulletin, own = mixed["items"]
        page = lambda record: dict(mixed, items=[record], count=1)  # noqa: E731
        gib.set_updated_pages("osi/vulnerability", [page(bulletin), page(own)])

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)], {"Max records": "1"})

        item = entity(action_output)
        assert (item["score"], item["score_note"]) == (81, "CVSS 8.1 x 10")
        assert item["context"]["title"] == "Synthetic vulnerability 1 in Example Server" and item["notes"] == []
        assert [r["id"] for r in item["records"]["osi/vulnerability"]] == [
            LOOKUP_CVE
        ]  # the own record first, within Max records
        assert lookups(gib_session, "osi/vulnerability") == [f'"{LOOKUP_CVE}"', f'id:"{LOOKUP_CVE}"']

    def test_with_the_switch_on_the_own_record_from_the_exact_lookup_is_masked_too(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The own record that arrives only through the exact q=id: lookup goes first in
        # `records`; with the switch on its exploit PoC body must be masked like the bare lookup's records.
        mixed = load_fixture("osi_vulnerability_lookup_mixed_page.json")
        bulletin, own = mixed["items"]
        own = dict(
            own, exploitList=[{"href": "https://exploits.example/poc-1", "sourceData": "PLANT-POC-BODY print('x')"}]
        )
        page = lambda record: dict(mixed, items=[record], count=1)  # noqa: E731
        gib.set_updated_pages("osi/vulnerability", [page(bulletin), page(own)])

        run(
            search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)], {"Max records": "1", "Mask sensitive data": "true"}
        )

        item = entity(action_output)
        (record,) = item["records"]["osi/vulnerability"]
        assert record["id"] == LOOKUP_CVE and lookups(gib_session, "osi/vulnerability") == [
            f'"{LOOKUP_CVE}"',
            f'id:"{LOOKUP_CVE}"',
        ]
        assert record["exploitList"][0]["sourceData"].startswith("[masked sourceData")
        assert "PLANT-POC-BODY" not in json.dumps(action_output.results.json_output.json_result)

    def test_an_empty_bare_lookup_still_tries_the_exact_id_form(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # If the bare q="CVE-…" form returns nothing (the unverified form), the documented
        # q=id:"…" form must still be tried - otherwise every CVE would read "not found" on a green run.
        mixed = load_fixture("osi_vulnerability_lookup_mixed_page.json")
        own = mixed["items"][1]
        gib.set_updated_pages("osi/vulnerability", [dict(mixed, items=[], count=0), dict(mixed, items=[own], count=1)])

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])

        item = entity(action_output)
        assert item["found"] is True and (item["score"], item["score_note"]) == (81, "CVSS 8.1 x 10")
        assert lookups(gib_session, "osi/vulnerability") == [f'"{LOOKUP_CVE}"', f'id:"{LOOKUP_CVE}"']

    def test_records_that_do_not_name_the_cve_anywhere_give_no_score(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # q="CVE-…" matched the text of an unrelated advisory (CVSS 9.8): that must not become this
        # CVE's score, let alone flag the entity.
        page = load_fixture("osi_vulnerability_lookup_mixed_page.json")
        advisory = page["items"][0]
        advisory["cveList"] = ["CVE-2026-0002"]
        page["items"] = [advisory]
        gib.set_updated_pages("osi/vulnerability", [page])

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])

        item = entity(action_output)
        assert item["found"] is True and item["collections"] == [{"collection": "osi/vulnerability", "records": 1}]
        assert (item["score"], item["classification"], item["is_suspicious"]) == (None, "Unknown", False)
        assert "title" not in item["context"] and item["portal_link"] is None
        assert item["notes"] == ["no record names the CVE in id, cveList or epss.cve: no score derived"]
        assert len(platform.insights) == 1  # A looked-up entity gets an insight whatever the outcome


class TestTimeBudgetAndPartialWriteBack:
    """An action must end inside the platform deadline, and never throw away verdicts it already has."""

    def test_no_further_entity_starts_once_the_budget_is_spent(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_page.json")])

        run(
            search_cve,
            [create_entity(LOOKUP_CVE, EntityType.CVE), create_entity("CVE-2026-0002", EntityType.CVE)],
            input_context=EXPIRED_DEADLINE,
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        result = results.json_output.json_result
        assert [e["entity"] for e in result["entities"]] == [LOOKUP_CVE] and result["summary"]["pending"] == [
            "CVE-2026-0002"
        ]
        assert result["summary"]["enriched"] == 1 and result["summary"]["total"] == 2
        assert "1 entities have no verdict" in results.output_message and "time budget" in results.output_message
        assert [e.identifier for e in platform.updated_entities] == [LOOKUP_CVE]

    def test_without_a_platform_deadline_every_entity_is_processed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_page.json")])

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE), create_entity("CVE-2026-0002", EntityType.CVE)])

        result = action_output.results.json_output.json_result
        assert len(result["entities"]) == 2 and result["summary"]["pending"] == []

    def test_a_failure_mid_run_writes_the_verdicts_already_obtained_then_fails(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_page.json")])
        gib.fail("updated", 503, "<html>bad gateway</html>", after=2)  # CVE 1: page + terminal page; CVE 2 fails

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE), create_entity("CVE-2026-0002", EntityType.CVE)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "unavailable (HTTP 503)" in results.output_message
            and "Verdicts for 1 of 2 CVE entities were written" in results.output_message
        )
        assert "Traceback" not in results.output_message
        result = results.json_output.json_result
        assert [e["entity"] for e in result["entities"]] == [LOOKUP_CVE] and result["summary"]["pending"] == [
            "CVE-2026-0002"
        ]
        assert [e.identifier for e in platform.updated_entities] == [LOOKUP_CVE] and len(platform.insights) == 1


class TestResultSize:
    """The platform fails a run whose JSON output exceeds `max_json_result_size` (15 MB by default)
    and returns no JSON at all - after the entities were already updated."""

    def _big_page(self, records: int, cpe_entries: int) -> dict:
        page = load_fixture("osi_vulnerability_lookup_page.json")
        record = page["items"][0]
        record["cpeTable"] = [dict(record["cpeTable"][0], version=str(i)) for i in range(cpe_entries)]
        # Distinct ids (the CVE's own record first, then bulletins listing it): one record is one id.
        page["items"] = [
            dict(record, seqUpdate=record["seqUpdate"] + i, id=record["id"] if i == 0 else f"EXAMPLE-SA-{i:04d}")
            for i in range(records)
        ]
        page["count"] = records
        return page

    def test_very_long_lists_in_a_record_are_bounded(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        # osi/vulnerability cpeTable[] can hold thousands of entries per record.
        gib.set_updated_pages("osi/vulnerability", [self._big_page(1, 5_000)])

        run(search_cve, [create_entity(LOOKUP_CVE, EntityType.CVE)])

        (record,) = entity(action_output)["records"]["osi/vulnerability"]
        assert len(record["cpeTable"]) == 101 and record["cpeTable"][-1] == "[4900 more items omitted]"
        assert record["cpeTable"][0]["version"] == "0"

    def test_records_are_dropped_before_the_output_would_exceed_the_platform_cap(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        from soar_sdk.ScriptResult import ScriptResult

        captured: list[dict] = []
        original = ScriptResult.add_entity_json
        monkeypatch.setattr(
            ScriptResult,
            "add_entity_json",
            lambda self, identifier, payload, entity_type=None: (
                captured.append(payload),
                original(self, identifier, payload, entity_type),
            ),
        )
        gib.set_updated_pages("osi/vulnerability", [self._big_page(500, 40)])

        run(
            search_cve,
            [create_entity(LOOKUP_CVE, EntityType.CVE)],
            {"Max records": "500"},
            input_context={"max_json_result_size": 1},
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert (
            item["found"] is True
            and item["score"] == 81
            and item["collections"] == [{"collection": "osi/vulnerability", "records": 500}]
        )
        # The largest records go first until the result fits; the rest are kept.
        kept = item["records"].get("osi/vulnerability") or []
        assert 0 < len(kept) < 500 and any("largest first" in n for n in item["notes"])
        assert len(json.dumps(json.dumps(results.json_output.json_result))) <= 1_048_576
        # The note reaches the entity and the per-entity JSON too, not only JsonResult.
        assert "largest first" in platform.updated_entities[0].additional_properties[PREFIX_CVE + "notes"]
        assert any("largest first" in n for n in captured[0]["notes"])

    def test_the_size_is_measured_the_way_the_sdk_measures_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The SDK stores every JSON as a string and measures json.dumps of that: quotes and backslashes
        # are escaped twice. A quote-heavy result of ~0.7 MB single-encoded (under the 0.8 MiB share)
        # is ~1.2 MB to the SDK (over the 1 MiB cap) - measured the naive way, the guard would not fire.
        page = self._big_page(100, 1)
        for record in page["items"]:
            record["description"] = '"' * 2400
        gib.set_updated_pages("osi/vulnerability", [page])

        run(
            search_cve,
            [create_entity(LOOKUP_CVE, EntityType.CVE)],
            {"Max records": "500"},
            input_context={"max_json_result_size": 1},
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert results.json_output is not None
        # Measured as the SDK measures it (double-encoded): within the 1 MiB cap, some records dropped largest first.
        assert len(json.dumps(json.dumps(results.json_output.json_result))) <= 1_048_576
        assert len(entity(action_output)["records"].get("osi/vulnerability") or []) < 100
