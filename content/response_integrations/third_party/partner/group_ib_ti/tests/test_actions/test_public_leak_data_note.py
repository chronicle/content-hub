"""The ``data_note`` on
``osi/public_leak`` records in the Search TI, Search Compromised Email and Resolve IMC Matches results - the same rule
and text as the connector's ``public_leak_note`` (boolean true only; ``size`` under 65,536 or unusable -> "longer")."""

from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import resolve_imc_matches, search_compromised_email, search_ti

from ..common import EntityType
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_DOMAIN, LOOKUP_EMAIL
from .enrich_helpers import entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

NOTE = "data holds the first 64 KiB of a {} text, cut by Group-IB; the full text is available by record id"


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [
        {"apiPath": path, "count": count, "label": path, "link": f"https://tap.group-ib.com/{path}"}
        for path, count in pairs
    ]


def _leak(value: str, **extra) -> dict:
    return {
        "id": "leak-0001",
        "seqUpdate": 1_700_000_000_000_001,
        "data": f"synthetic paste mentioning {value}\n",
        "linkList": [{"source": "paste.example", "title": "t"}],
        **extra,
    }


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"]}


def _leak_records(action_output: MockActionOutput) -> list[dict]:
    return entity(action_output)["records"]["osi/public_leak"]


class TestSearchTI:
    @pytest.mark.parametrize(
        ("size", "shown"), [(12_400_000, "12.4 MB"), (70_000, "70 KB"), (50_000, "longer"), (None, "longer")]
    )
    def test_a_cut_leak_record_carries_the_note(
        self, size, shown, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("osi/public_leak", 1)))
        gib.set_updated_pages("osi/public_leak", [_page([_leak(LOOKUP_DOMAIN, dataTruncated=True, size=size)])])

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)])

        (record,) = _leak_records(action_output)
        assert record["data_note"] == NOTE.format(shown)
        assert record["data"].startswith("synthetic paste")  # `data` itself untouched

    @pytest.mark.parametrize(
        "extra", [{}, {"dataTruncated": False, "size": 500}, {"dataTruncated": "true", "size": 12_400_000}]
    )
    def test_no_note_without_a_cut(self, extra, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("osi/public_leak", 1)))
        gib.set_updated_pages("osi/public_leak", [_page([_leak(LOOKUP_DOMAIN, **extra)])])

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)])

        (record,) = _leak_records(action_output)
        assert "data_note" not in record

    def test_the_note_is_there_with_the_switch_on_too(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_DOMAIN, _hits(("osi/public_leak", 1)))
        gib.set_updated_pages("osi/public_leak", [_page([_leak(LOOKUP_DOMAIN, dataTruncated=True, size=12_400_000)])])

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)], {"Mask sensitive data": "true"})

        (record,) = _leak_records(action_output)
        assert record["data_note"] == NOTE.format("12.4 MB")


class TestSearchCompromisedEmail:
    def test_a_cut_leak_record_carries_the_note(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.set_search_result(
            f"email:{LOOKUP_EMAIL}", _hits(("osi/public_leak", 1))
        )  # pulls follow the email: form's /search, not the plain one
        gib.set_updated_pages("osi/public_leak", [_page([_leak(LOOKUP_EMAIL, dataTruncated=True, size=12_400_000)])])

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        (record,) = _leak_records(action_output)
        assert record["data_note"] == NOTE.format("12.4 MB")


class TestResolveIMCMatches:
    def test_a_resolved_cut_leak_carries_the_note(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        from ..fixtures.generate import (
            IMC_COLLECTIONS,
            IMC_INCIDENT_IDS,
            imc_incident,
            imc_matches_page,
            md5,
            public_leak,
        )

        incident_id = IMC_INCIDENT_IDS[1]
        pointer = md5("leak-1")
        incident = imc_incident(1)
        incident["matchCounts"] = {
            "total": 1,
            "byCollection": {key: (1 if key == "publicLeak" else 0) for key in IMC_COLLECTIONS},
        }
        gib.set_incident(incident)
        gib.set_imc_matches(incident_id, "public-leaks", [imc_matches_page("publicLeak", [pointer])])
        gib.set_record(
            "osi/public_leak", pointer, {**public_leak(1), "id": pointer, "dataTruncated": True, "size": 12_400_000}
        )

        run(resolve_imc_matches, [], {"Incident ID": incident_id, "Collections": "publicLeak"})

        rows = {r["collection_item_id"]: r for r in action_output.results.json_output.json_result["resolved"]}
        assert rows[pointer]["record"]["data_note"] == NOTE.format("12.4 MB")
