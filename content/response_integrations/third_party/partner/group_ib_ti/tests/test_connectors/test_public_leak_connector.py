"""TI Collection Connector on ``osi/public_leak``.

The transport cap itself is tested at adapter level (tests/test_core/test_transport.py); here the mock API raises what
the transport raises, and the connector must keep going: smaller pages, a placeholder for a record it could not read,
the cursor saved on a deadline stop - never a run killed before the save.
"""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_collection_connector
from group_ib_ti.core.adapter import GroupIBTIPoller
from group_ib_ti.core.case_feeds import CASE_COLLECTIONS
from group_ib_ti.core.transport import ResponseTooLarge

from ..common import failed_run
from ..core.product import MockGroupIBTI, load_fixture

LEAK = "osi/public_leak"
CURSOR = 1600000000000000  # synthetic: far from any live cursor
MIB = 1024 * 1024
PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "Collection": LEAK,
    "Apply hunting rules": "true",
    "Start date": "2026-10-12",
    "Default case severity": "Medium",
    "Max records per run": "200",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}


def _leak(n: int, seq: int) -> dict:
    return {
        "id": f"{n:040x}",
        "hash": f"{n + 7:040x}",
        "language": "text",
        "type": "paste",
        "data": f"synthetic body {n}",
        "matches": {},
        "created": "2026-10-20",
        "updated": "2026-10-21",
        "bind": [],
        "linkList": [{"link": f"https://paste.example/{n}", "source": "paste.example", "title": f"Synthetic {n}"}],
        "evaluation": None,
        "seqUpdate": seq,
        "size": 100,
        "displayOptions": None,
        "dataTruncated": False,
    }


def _records(count: int) -> list[dict]:
    return [_leak(n, CURSOR + n) for n in range(1, count + 1)]


def _saved(context: MockExternalContext):
    for key, value in context._rows.items():  # noqa: SLF001
        if key.endswith("timestamp"):
            return json.loads(value)
    return None


def _run(context: MockExternalContext | None = None, params: dict | None = None):
    return set_metadata(parameters=params or PARAMS, external_context=context or MockExternalContext())(
        ti_collection_connector.main
    )()


def _alerts(output: MockConnectorOutput) -> list:
    return output.results.json_output.alerts


def _over(gib: MockGroupIBTI, records_ok: int):
    def hook(collection: str, params: dict) -> None:
        if len(gib._cursor_page(collection, params)["items"]) > records_ok:  # noqa: SLF001
            raise ResponseTooLarge(LEAK, int(params["limit"]), 32 * MIB, 33 * MIB, "size")

    return hook


class TestCap:
    def test_a_run_reads_pages_of_ten(self, connector_output: MockConnectorOutput, gib: MockGroupIBTI) -> None:
        gib.set_cursor_feed(LEAK, _records(3), CURSOR)
        _run()
        assert gib.updated_requests[0][1]["limit"] == "10"

    def test_an_oversized_page_steps_down_and_the_run_delivers_every_record(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        records = _records(10)
        gib.set_cursor_feed(LEAK, records, CURSOR)
        gib.updated_hook = _over(gib, 3)

        with caplog.at_level("WARNING"):
            _run(context)

        assert [a.ticket_id for a in _alerts(connector_output)] == [r["id"] for r in records]
        assert _saved(context) == records[-1]["seqUpdate"]
        assert "32 MiB safety cap" in caplog.text and "retrying at page size 3" in caplog.text

    def test_one_record_over_the_cap_becomes_a_placeholder_alert_and_the_feed_moves_past_it(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        records = _records(5)
        big = records[2]
        gib.set_cursor_feed(LEAK, records, CURSOR)

        def hook(collection: str, params: dict) -> None:
            page = gib._cursor_page(collection, params)  # noqa: SLF001
            if any(r["id"] == big["id"] for r in page["items"]):
                raise ResponseTooLarge(
                    LEAK, int(params["limit"]), 32 * MIB, 33 * MIB, "size", top_seq=page["seqUpdate"]
                )

        gib.updated_hook = hook
        with caplog.at_level("INFO"):
            _run(context)

        alerts = _alerts(connector_output)
        stub = [a for a in alerts if ":oversize:" in a.display_id]
        assert len(stub) == 1 and stub[0].display_id == f"{LEAK}:oversize:{big['seqUpdate']}"
        assert stub[0].events[0]["record_id"] is None and "32 MiB" in stub[0].events[0]["note"]
        assert [a.ticket_id for a in alerts if a not in stub] == [r["id"] for r in records if r is not big]
        assert _saved(context) == records[-1]["seqUpdate"]
        assert big["id"] not in caplog.text and "synthetic body" not in caplog.text

    def test_a_deadline_stop_keeps_what_was_read_and_saves_its_cursor(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        records = _records(25)
        gib.set_cursor_feed(LEAK, records, CURSOR)
        calls = {"n": 0}

        def hook(collection: str, params: dict) -> None:
            calls["n"] += 1
            if calls["n"] == 2:
                raise ResponseTooLarge(LEAK, 10, 32 * MIB, 4 * MIB, "deadline")

        gib.updated_hook = hook
        _run(context, {**PARAMS, "Max records per run": "10"})

        assert [a.ticket_id for a in _alerts(connector_output)] == [r["id"] for r in records[:10]]
        assert _saved(context) == records[9]["seqUpdate"]

    def test_an_oversized_record_without_a_readable_position_fails_the_run_visibly_and_keeps_the_cursor(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        gib.set_cursor_feed(LEAK, _records(3), CURSOR)

        def hook(collection: str, params: dict) -> None:
            raise ResponseTooLarge(LEAK, int(params["limit"]), 32 * MIB, 0, "size")

        gib.updated_hook = hook
        # Two rows: the record that could not be placed, then the failure the run ends on.
        with failed_run(connector_output, ResponseTooLarge, errors=2):
            _run(context)
        assert _saved(context) is None

    def test_the_connector_hands_its_deadline_to_the_poller(
        self, monkeypatch: pytest.MonkeyPatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        seen: list = []
        original = GroupIBTIPoller.set_deadline
        monkeypatch.setattr(
            GroupIBTIPoller, "set_deadline", lambda self, deadline: seen.append(deadline) or original(self, deadline)
        )
        gib.set_cursor_feed(LEAK, _records(1), CURSOR)
        _run()
        assert len(seen) == 1 and isinstance(seen[0], float)


class TestSchema:
    def test_the_live_key_set_with_data_truncated_is_no_schema_drift(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The record's 15 keys, `dataTruncated` included (the server cuts `data` at 64 KB).
        assert "dataTruncated" in CASE_COLLECTIONS[LEAK].expected_keys
        page = load_fixture("updated_osi_public_leak_page.json")
        assert all("dataTruncated" in item for item in page["items"])
        # The start cursor sits below the fixture page's own positions: a page that does not advance past the cursor
        # sent is a wrong answer, and CURSOR is above this fixture's values.
        start = min(int(item["seqUpdate"]) for item in page["items"]) - 1
        gib.set_feed(LEAK, [page], start)
        with caplog.at_level("WARNING"):
            _run()
        assert "Schema drift" not in caplog.text
