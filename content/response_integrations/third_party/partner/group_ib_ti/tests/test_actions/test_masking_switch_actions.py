"""The enrichment and report actions: unmasked by default, today's masking
with the switch on, the forced mask on compromised/* gone, results capped by size not by masking, logs/insights/entity
properties/messages never carrying a record value."""

from __future__ import annotations

import json

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import enrich_ioc, get_report, search_compromised_email, search_cve, search_ti
from group_ib_ti.core.case_feeds import STRING_CAP
from group_ib_ti.core.masking import SECRET_PLACEHOLDER

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..fixtures.generate import LOOKUP_CVE, LOOKUP_DOMAIN, LOOKUP_EMAIL, LOOKUP_IP, REPORT_IDS
from .enrich_helpers import entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run
from .test_search_ti import _hits, _page, _rec

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

PLANT = "PLANTED-SECRET-b9c1"


def _surfaces(action_output: MockActionOutput, platform: PlatformWrites, caplog: pytest.LogCaptureFixture) -> str:
    """Everything except the result JSON: log, output message, insights, entity properties."""
    props = [vars(e) for e in platform.updated_entities]
    return "\n".join([
        caplog.text,
        action_output.results.output_message,
        json.dumps(platform.insights),
        json.dumps(platform.case_insights),
        json.dumps(props, default=str),
    ])


class TestDropPlan:
    # The largest-first guard stopped as soon as the records fitted, then appended one note per
    # entity - a total that ended within the notes' bytes of the budget failed the final check and the fallback emptied
    # every result. The plan reserves one note per entity it drops from.
    def test_the_notes_it_will_add_are_reserved_inside_the_budget(self) -> None:
        from group_ib_ti.core.enrichment import _plan_drops

        ranked = [(500, "a"), (300, "a"), (10, "a"), (10, "b")]
        # Dropping the 500 leaves 400 <= 410, but its note (20) would push it to 420: the 300 goes too.
        assert _plan_drops(ranked, total=900, budget=410, note_cost=20) == [0, 1]

    def test_each_entity_it_drops_from_reserves_its_own_note(self) -> None:
        from group_ib_ti.core.enrichment import _plan_drops

        ranked = [(500, "a"), (300, "b"), (10, "a")]
        # 900 - 500 = 400 + one note (20) = 420 > 410 -> drop the 300 of entity b: 100 + two notes (40) = 140.
        assert _plan_drops(ranked, total=900, budget=410, note_cost=20) == [0, 1]
        assert _plan_drops(ranked, total=300, budget=410, note_cost=20) == []  # already fits: nothing dropped


class TestSearchTI:
    def _arm(self, gib: MockGroupIBTI) -> None:
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("compromised/account_group", 2), ("darkweb/forums", 1)))
        gib.set_updated_pages(
            "compromised/account_group",
            [_page([_rec(1, login=f"user@{LOOKUP_DOMAIN}", password=PLANT, service={"domain": LOOKUP_DOMAIN})])],
        )
        gib.set_updated_pages("darkweb/forums", [_page([_rec(2, topic=LOOKUP_DOMAIN, message=PLANT)])])

    def test_by_default_compromised_and_forum_records_arrive_as_delivered(
        self,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        self._arm(gib)
        with caplog.at_level("DEBUG"):
            run(
                search_ti,
                [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
                {"Collections": "compromised/account_group, darkweb/forums"},
            )
        item = entity(action_output)
        assert item["records"]["compromised/account_group"][0]["password"] == PLANT  # the forced mask is gone
        assert item["records"]["darkweb/forums"][0]["message"] == PLANT
        assert not any("masked regardless" in n for n in item["notes"])
        assert PLANT not in _surfaces(action_output, platform, caplog)

    def test_with_the_switch_on_both_are_masked(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        self._arm(gib)
        run(
            search_ti,
            [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
            {"Collections": "compromised/account_group, darkweb/forums", "Mask sensitive data": "true"},
        )
        item = entity(action_output)
        assert (
            PLANT not in json.dumps(item)
            and item["records"]["compromised/account_group"][0]["password"] == SECRET_PLACEHOLDER
        )

    def test_a_record_string_over_the_cap_is_cut_with_a_marker(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("darkweb/forums", 1)))
        gib.set_updated_pages(
            "darkweb/forums", [_page([_rec(2, topic=LOOKUP_DOMAIN, message="m" * (STRING_CAP + 100))])]
        )
        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)], {"Collections": "darkweb/forums"})
        message = entity(action_output)["records"]["darkweb/forums"][0]["message"]
        assert message.startswith("m" * 1000) and message.endswith("[omitted 100 chars]")

    def test_a_report_body_over_the_string_cap_arrives_whole(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Report bodies are never string-capped - a malware/malware description can be far longer than the cap.
        body = "d" * 150_000
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("hi/threat", 1)))
        gib.set_updated_pages("hi/threat", [_page([_rec(3, topic=LOOKUP_DOMAIN, description=body)])])
        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)], {"Collections": "hi/threat"})
        assert entity(action_output)["records"]["hi/threat"][0]["description"] == body

    def test_an_oversized_result_drops_the_largest_records_first_and_keeps_the_rest(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Unmasked bodies push results over the budget; dropping every record of every entity
        # would lose exactly the data the default is for.
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("darkweb/forums", 5)))
        body = {f"field{k}": "b" * 60_000 for k in range(5)}  # ~300 KB per record, each string under the cap
        big = [_rec(n, topic=LOOKUP_DOMAIN, **body) for n in (1, 2, 3)]
        small = [_rec(n, topic=LOOKUP_DOMAIN, message="s") for n in (4, 5)]
        gib.set_updated_pages("darkweb/forums", [_page(big + small)])
        run(
            search_ti,
            [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
            {"Collections": "darkweb/forums"},
            input_context={"max_json_result_size": 1},
        )
        item = entity(action_output)
        kept = item["records"].get("darkweb/forums") or []
        assert {r["id"] for r in kept} >= {"rec-0004", "rec-0005"}  # the small records survive
        assert len(kept) < 5 and any("largest first" in n for n in item["notes"])

    def test_many_similar_records_over_budget_keep_the_ones_that_fit(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The guard subtracted each dropped record twice although the entity JSON carries no
        # records, stopped after about half the excess and then the all-or-nothing fallback emptied every result.
        # Ten records of ~120 KB against a ~0.8 MB budget: several must go, the rest must stay, one consistent note.
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("darkweb/forums", 10)))
        records = [_rec(n, topic=LOOKUP_DOMAIN, part1="p" * 60_000, part2="q" * 60_000) for n in range(1, 11)]
        gib.set_updated_pages("darkweb/forums", [_page(records)])
        run(
            search_ti,
            [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
            {"Collections": "darkweb/forums", "Max records": "10"},
            input_context={"max_json_result_size": 1},
        )
        item = entity(action_output)
        kept = item["records"].get("darkweb/forums") or []
        assert 3 <= len(kept) < 10  # at least three dropped (the excess needs it), the rest kept
        assert any("largest first" in n for n in item["notes"])
        assert not any(
            n.startswith("records omitted") for n in item["notes"]
        )  # the all-or-nothing fallback did not fire

    def test_records_ending_within_the_drop_notes_of_the_budget_are_still_kept(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The action must pass the notes' reserve to the plan. Sizes chosen
        # so that dropping the big record alone leaves the result within the drop note's bytes of the 1 MB x 0.8 budget:
        # without the reserve the note tips it over and the fallback empties every result (0 kept); with it, one more
        # record goes and six stay. The window is ~180 bytes wide (filler 117,160-117,340); 117,250 sits in its middle.
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("darkweb/forums", 8)))
        big = _rec(1, topic=LOOKUP_DOMAIN, **{f"b{k}": "b" * 60_000 for k in range(5)})
        small = [_rec(n, topic=LOOKUP_DOMAIN, x="s" * 60_000, y="s" * 60_000) for n in range(2, 8)]
        tail = _rec(8, topic=LOOKUP_DOMAIN, x="t" * 60_000, y="t" * 57_250)
        gib.set_updated_pages("darkweb/forums", [_page([big, *small, tail])])
        run(
            search_ti,
            [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)],
            {"Collections": "darkweb/forums", "Max records": "10"},
            input_context={"max_json_result_size": 1},
        )
        item = entity(action_output)
        kept = item["records"].get("darkweb/forums") or []
        assert len(kept) == 6 and "rec-0001" not in {r["id"] for r in kept}
        assert any("largest first" in n for n in item["notes"])
        assert not any(n.startswith("records omitted") for n in item["notes"])


class TestSearchCompromisedEmail:
    def test_by_default_passwords_arrive_and_never_reach_the_entity_or_the_log(
        self,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", load_fixture("search_200_email.json")
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )
        gib.set_updated_pages("compromised/breacheddb", [load_fixture("compromised_breacheddb_lookup_email_page.json")])
        with caplog.at_level("DEBUG"):
            run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], {"Max records": "2"})
        dumped = json.dumps(entity(action_output)["records"])
        assert "Synthetic-Pass" in dumped
        assert "Synthetic-Pass" not in _surfaces(action_output, platform, caplog)


class TestSearchCVE:
    def test_by_default_the_exploit_body_arrives_and_with_the_switch_on_it_is_masked(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_page.json")])
        run(search_cve, [create_entity(LOOKUP_CVE.lower(), EntityType.CVE)])
        (record,) = entity(action_output)["records"]["osi/vulnerability"]
        assert "proof of concept" in record["exploitList"][0]["sourceData"]

    def test_with_the_switch_on_the_exploit_body_is_masked(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_updated_pages("osi/vulnerability", [load_fixture("osi_vulnerability_lookup_page.json")])
        run(search_cve, [create_entity(LOOKUP_CVE.lower(), EntityType.CVE)], {"Mask sensitive data": "true"})
        (record,) = entity(action_output)["records"]["osi/vulnerability"]
        assert record["exploitList"][0]["sourceData"].startswith("[masked sourceData")


class TestEnrichIoC:
    def test_enrich_ioc_applies_no_masking(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        page = load_fixture("ioc_primary_lookup_ip_hit.json")
        page["items"][0]["password"] = PLANT  # a secret-shaped key on an indicator record: delivered as is
        gib.set_updated_pages("ioc/primary", [page])
        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert entity(action_output)["records"]["ioc/primary"][0]["password"] == PLANT


class TestGetReport:
    def _arm(self, gib: MockGroupIBTI) -> None:
        record = load_fixture("report_hi_threat.json")
        gib.set_record("hi/threat", REPORT_IDS["hi/threat"], {**record, "password": PLANT})

    def test_by_default_the_report_record_arrives_as_delivered(
        self,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        self._arm(gib)
        with caplog.at_level("DEBUG"):
            run(get_report, [], {"Report collection": "hi/threat", "Report ID": REPORT_IDS["hi/threat"]})
        assert action_output.results.json_output.json_result["report"]["password"] == PLANT
        assert PLANT not in _surfaces(action_output, platform, caplog)

    @pytest.mark.parametrize(("setting", "word"), [(None, "off"), ("true", "on")])
    def test_the_switch_setting_is_logged(
        self, setting, word, action_output: MockActionOutput, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        # One INFO line per run states the switch.
        self._arm(gib)
        params = {
            "Report collection": "hi/threat",
            "Report ID": REPORT_IDS["hi/threat"],
            **({"Mask sensitive data": setting} if setting else {}),
        }
        with caplog.at_level("INFO"):
            run(get_report, [], params)
        assert f"Mask sensitive data: {word}" in caplog.text

    def test_with_the_switch_on_it_is_masked(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        self._arm(gib)
        run(
            get_report,
            [],
            {"Report collection": "hi/threat", "Report ID": REPORT_IDS["hi/threat"], "Mask sensitive data": "true"},
        )
        assert action_output.results.json_output.json_result["report"]["password"] == SECRET_PLACEHOLDER
