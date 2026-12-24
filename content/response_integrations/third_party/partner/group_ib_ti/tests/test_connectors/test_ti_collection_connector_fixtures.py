"""Replay one synthetic `/updated` page per case-shaped collection through the connector.

Fixtures: `tests/fixtures/ti/updated_<collection>_page.json` and `sequence_list_<collection>.json`,
synthetic pages built by tests/fixtures/generate.py from each feed's documented record shape.
"""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_collection_connector
from group_ib_ti.core.case_feeds import CASE_COLLECTIONS, PRIORITY_BY_NAME, record_id

from ..core.product import MockGroupIBTI, load_fixture

PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "Apply hunting rules": "true",
    "Start date": "2026-10-12",
    "Default case severity": "Medium",
    "Max records per run": "200",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}

# Flattened event keys (exact, or `<prefix>_<key>` with list indexes) that must only ever hold a
# placeholder. A value the record does not hold is an empty field, which counts as absent.
CARRIER_KEYS = (
    "password",
    "cvv",
    "pin",
    "dump",
    "track",
    "raw",
    "rawData",
    "rawDataHighlighted",
    "message",
    "clear_message",
    "ocr_analyser",
    "text",
    "translation",
    "translatedMessage",
    "content",
    "content_translated",
    "data",
    "foundValues",
)


def _is_carrier(key: str) -> bool:
    if key.endswith("_indexed_os_raw"):  # device fingerprint field, kept on purpose
        return False
    if key.startswith("dataFound_"):  # a git leak's counts per kind of secret: numbers, kept on purpose
        return False
    last = key.rsplit("_", 1)[-1]
    return key in CARRIER_KEYS or last in CARRIER_KEYS or key.endswith(("_clear_message", "_content_translated"))


def _slug(collection: str) -> str:
    return collection.replace("/", "_")


def _is_masked(value) -> bool:
    return value in ("", None, "********") or (isinstance(value, str) and value.startswith("[masked "))


@pytest.mark.parametrize("collection", sorted(CASE_COLLECTIONS))
def test_a_page_becomes_one_alert_per_record(
    collection: str,
    connector_output: MockConnectorOutput,
    gib: MockGroupIBTI,
) -> None:
    page_file = f"updated_{_slug(collection)}_page.json"
    cursor_file = f"sequence_list_{_slug(collection)}.json"
    page = load_fixture(page_file)
    cursor = load_fixture(cursor_file)["list"][collection]
    gib.set_feed(collection, [page], cursor)
    external_context = MockExternalContext()

    # The decorator is applied per collection so the Collection parameter can vary.
    # Masking is opt-in; on here, so the carrier check below keeps pinning the rules. The
    # default-off delivery is pinned in test_masking_switch_connector.py.
    set_metadata(
        parameters={**PARAMS, "Collection": collection, "Mask sensitive data": "true"},
        external_context=external_context,
    )(ti_collection_connector.main)()

    profile = CASE_COLLECTIONS[collection]
    expected_ids = []
    for item in page["items"]:
        rid = record_id(profile, item)
        if rid not in expected_ids:
            expected_ids.append(rid)
    alerts = connector_output.results.json_output.alerts
    assert [a.ticket_id for a in alerts] == expected_ids
    assert [a.source_grouping_identifier for a in alerts] == expected_ids
    assert [v for k, v in external_context._rows.items() if k.endswith("timestamp")] == [
        json.dumps(int(page["seqUpdate"]))
    ]  # noqa: SLF001

    for alert in alerts:
        assert alert.priority in PRIORITY_BY_NAME.values()
        assert alert.start_time > 0 and alert.start_time == alert.end_time
        assert alert.rule_generator.startswith(f"Group-IB TI {collection}: ")
        assert alert.name.startswith(profile.label + ": ")
        (event,) = alert.events
        assert event["event_type"] == collection and event["record_id"] == alert.ticket_id
        for key, value in event.items():
            # A public leak's dump and matches are never masked.
            if collection == "osi/public_leak" and (key == "data" or key.startswith("matches_")):
                continue
            if _is_carrier(key):
                assert _is_masked(value), f"{collection}: {key} carries {value!r}"
