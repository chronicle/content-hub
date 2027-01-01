"""The planted-value sweep generated over every masked path of every case collection
(``test_masking.CASES``) on the actions that return case records - Search TI, Search Compromised Email and Resolve IMC
Matches. Switch off: every planted value reaches the result and none reaches the log, the output message, an insight or
an entity property. Switch on: none survives anywhere."""

from __future__ import annotations

import json

import pytest
from ciaops.collections_meta.imc import IMCCollections
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import resolve_imc_matches, search_compromised_email, search_ti
from group_ib_ti.core.case_feeds import CASE_COLLECTIONS
from group_ib_ti.core.imc import ALL_COLLECTIONS, RESOLUTION_ROUTES

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..fixtures.generate import IMC_INCIDENT_IDS, LOOKUP_DOMAIN, LOOKUP_EMAIL, imc_incident
from ..test_core.test_masking import CASES, _plant
from .enrich_helpers import run_with_global_search as run  # The /search path is behind the option
from .test_search_ti import _hits, _page

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

COLLECTIONS_WITH_SECRETS = sorted(c for c, (sensitive, _) in CASES.items() if sensitive)
SEGMENTS = IMCCollections.MATCH_PATH_SEGMENTS  # IMC key -> matches/<segment>
# IMC keys whose by-id route is a case collection with masked paths (breachedDb resolves on compromised/breached, which
# has its own rule set and its own tests).
IMC_KEYS = sorted(k for k, route in RESOLUTION_ROUTES.items() if route in COLLECTIONS_WITH_SECRETS)
ITEM_ID = "0123456789abcdef0123456789abcdef01234567"


def _planted(collection: str, marker: str, record_id: str = "rec-0001") -> tuple[dict, list[str]]:
    sensitive, _safe = CASES[collection]
    record: dict = {"seqUpdate": 1_700_000_000_000_001, "lookup": marker}
    _plant(record, CASE_COLLECTIONS[collection].id_path, record_id)
    values = []
    for i, path in enumerate(sensitive):
        value = f"PLANT-{i:02d}-{collection.split('/')[1]}"
        _plant(record, path, value)
        values.append(value)
    return record, values


def _surfaces(action_output: MockActionOutput, platform: PlatformWrites, caplog: pytest.LogCaptureFixture) -> str:
    props = [vars(e) for e in platform.updated_entities]
    return "\n".join([
        caplog.text,
        action_output.results.output_message,
        json.dumps(platform.insights),
        json.dumps(platform.case_insights),
        json.dumps(props, default=str),
    ])


def _result(action_output: MockActionOutput) -> str:
    return json.dumps(action_output.results.json_output.json_result)


@pytest.mark.parametrize("mask", [None, "true"])
@pytest.mark.parametrize("collection", COLLECTIONS_WITH_SECRETS)
def test_search_ti_sweep(
    collection: str,
    mask: str | None,
    caplog,
    action_output: MockActionOutput,
    gib: MockGroupIBTI,
    platform: PlatformWrites,
) -> None:
    record, values = _planted(collection, LOOKUP_DOMAIN)
    gib.set_search_result(LOOKUP_DOMAIN, _hits((collection, 1)))
    gib.set_updated_pages(collection, [_page([record])])
    params = {"Collections": collection, **({"Mask sensitive data": mask} if mask else {})}
    with caplog.at_level("DEBUG"):
        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)], params)
    result, surfaces = _result(action_output), _surfaces(action_output, platform, caplog)
    assert "rec-0001" in result, "the record was not pulled"
    for value in values:
        assert value not in surfaces, f"{collection}: {value} reached a log/message/insight/property"
        assert (value in result) is (mask is None), f"{collection}: {value} switch={mask}"


@pytest.mark.parametrize("mask", [None, "true"])
@pytest.mark.parametrize(
    "collection", sorted(set(COLLECTIONS_WITH_SECRETS) & {c for c in CASE_COLLECTIONS if c.startswith("compromised/")})
)
def test_search_compromised_email_sweep(
    collection: str,
    mask: str | None,
    caplog,
    action_output: MockActionOutput,
    gib: MockGroupIBTI,
    platform: PlatformWrites,
) -> None:
    record, values = _planted(collection, LOOKUP_EMAIL)
    gib.set_search_result(LOOKUP_EMAIL, _hits((collection, 1)))
    gib.set_updated_pages(collection, [_page([record])])
    params = {"Collections": collection, **({"Mask sensitive data": mask} if mask else {})}
    with caplog.at_level("DEBUG"):
        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)], params)
    result, surfaces = _result(action_output), _surfaces(action_output, platform, caplog)
    for value in values:
        assert value not in surfaces, f"{collection}: {value} reached a log/message/insight/property"
        assert (value in result) is (mask is None), f"{collection}: {value} switch={mask}"


@pytest.mark.parametrize("mask", [None, "true"])
@pytest.mark.parametrize("key", IMC_KEYS)
def test_resolve_imc_matches_sweep(
    key: str, mask: str | None, caplog, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    route = RESOLUTION_ROUTES[key]
    incident_id = IMC_INCIDENT_IDS[1]
    incident = imc_incident(1)
    incident["matchCounts"] = {"total": 1, "byCollection": {k: (1 if k == key else 0) for k in ALL_COLLECTIONS}}
    gib.set_incident(incident)
    match = {
        "matchInfo": {
            "idInIncident": "c2VxLTE",
            "collectionItemId": ITEM_ID,
            "status": "RULE_MATCH_STATUS_NEW",
            "matchedAt": "2026-01-10T06:00:00Z",
        }
    }
    gib.set_imc_matches(incident_id, SEGMENTS[key], [{"matches": [match]}])
    record, values = _planted(route, "unused", ITEM_ID)
    gib.set_record(route, ITEM_ID, record)
    params = {"Incident ID": incident_id, "Collections": key, **({"Mask sensitive data": mask} if mask else {})}
    with caplog.at_level("DEBUG"):
        run(resolve_imc_matches, [], params)
    result, surfaces = _result(action_output), _surfaces(action_output, platform, caplog)
    assert ITEM_ID in result, "the pointer was not resolved"
    for value in values:
        assert value not in surfaces, f"{key}: {value} reached a log/message/insight/property"
        assert (value in result) is (mask is None), f"{key}: {value} switch={mask}"
