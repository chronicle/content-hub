"""The feed-selection guard and the stored feed position of both TI connectors .

Both connectors keep one ``seqUpdate`` per instance. Earlier, nothing recorded which feed it belonged to: changing
``Collection`` (or ``Apply hunting rules``) on an existing instance resumed the other feed's position. Now a feed
fingerprint is stored beside the cursor; on the collection connector a change is a first run (``Start date``, at most 30
days back), on the IoC connector an ``IoC type`` change resumes the stored position without backfill.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_collection_connector, ti_ioc_connector
from group_ib_ti.core.connector_common import CTX_BOUNDARY_IDS, CTX_FEED_FINGERPRINT
from group_ib_ti.core.errors import IntegrationError

from ..common import failed_run
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession, query_params

ACC = "compromised/account_group"
ACCESS = "compromised/access"
IOC = "ioc/primary"
CURSOR = 1760000000000000
COLLECTION_PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "Collection": ACC,
    "Apply hunting rules": "true",
    "Start date": (datetime.now() - timedelta(days=5)).strftime("%Y-%m-%d"),
    "Default case severity": "Medium",
    "Max records per run": "200",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}
IOC_PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "IoC type": "network",
    "Minimum risk score": "",
    "Include unscored IoCs": "true",
    "Start date": "2026-10-18",
    "Max records per run": "500",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}


def _rec(rid: str, seq: int, **extra) -> dict:
    return {
        "id": rid,
        "seqUpdate": seq,
        "login": f"{rid}@masked.invalid",
        "service": {"domain": "mail.example.com"},
        **extra,
    }


def _net(rid: str, seq: int) -> dict:
    return {
        "id": rid,
        "type": "network",
        "seqUpdate": seq,
        "ip": [{"ip": "198.51.100.7", "riskScore": 90}],
        "domain": [],
        "url": [],
    }


def _ctx(context: MockExternalContext, key: str):
    for row_key, value in context._rows.items():  # noqa: SLF001 - test-only peek at the mock store
        if row_key.endswith(key):
            return value
    return None


def _drop(context: MockExternalContext, key: str) -> None:
    for row_key in [k for k in context._rows if k.endswith(key)]:  # noqa: SLF001
        del context._rows[row_key]  # noqa: SLF001


def _run(main, params: dict, context: MockExternalContext):
    return set_metadata(parameters=params, external_context=context)(main)()


def _sequence_list_calls(session: GroupIBTISession) -> list[dict]:
    return [query_params(r.request) for r in session.request_history if r.request.url.path.endswith("/sequence_list")]


class TestCollectionConnector:
    def test_a_first_run_stores_the_cursor_the_boundary_ids_and_the_fingerprint(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1), _rec("a2", CURSOR + 2)], CURSOR)

        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)

        assert json.loads(_ctx(context, "timestamp")) == CURSOR + 2
        assert json.loads(_ctx(context, CTX_BOUNDARY_IDS)) == ["a2"]
        assert _ctx(context, CTX_FEED_FINGERPRINT) is not None

    def test_a_position_without_fingerprint_is_adopted_and_never_reingested(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)
        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)
        _drop(context, CTX_FEED_FINGERPRINT)
        _drop(context, CTX_BOUNDARY_IDS)  # what an older instance has: the timestamp alone
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1), _rec("a2", CURSOR + 2)])
        gib.updated_requests.clear()
        gib_session.request_history.clear()

        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)

        assert _sequence_list_calls(gib_session) == []
        assert gib.updated_requests[0][1]["seqUpdate"] == str(CURSOR + 1)  # exclusive: no stored ids
        assert _ctx(context, CTX_FEED_FINGERPRINT) is not None

    def test_adopting_on_a_quiet_feed_still_writes_the_fingerprint(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # An adopt run that saved no cursor must still record the selection, or a later Collection change on the
        # quiet feed would be adopted again and resume the other feed's position.
        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)
        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)
        _drop(context, CTX_FEED_FINGERPRINT)
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)])  # nothing new after the stored cursor

        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)
        assert _ctx(context, CTX_FEED_FINGERPRINT) is not None

        gib.set_cursor_feed(ACCESS, [_rec("x1", CURSOR + 7)], CURSOR + 5)
        gib_session.request_history.clear()
        _run(ti_collection_connector.main, {**COLLECTION_PARAMS, "Collection": ACCESS}, context)
        assert [c.get("collection") for c in _sequence_list_calls(gib_session)] == [ACCESS]

    def test_changing_the_collection_is_a_first_run_from_start_date(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)
        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)
        gib.set_cursor_feed(ACCESS, [_rec("x1", CURSOR + 7)], CURSOR + 5)
        gib.updated_requests.clear()
        gib_session.request_history.clear()

        with caplog.at_level("INFO"):
            _run(ti_collection_connector.main, {**COLLECTION_PARAMS, "Collection": ACCESS}, context)

        calls = _sequence_list_calls(gib_session)
        assert calls == [{"date": COLLECTION_PARAMS["Start date"], "collection": ACCESS}]
        assert gib.updated_requests[0] == (ACCESS, gib.updated_requests[0][1]) and gib.updated_requests[0][1][
            "seqUpdate"
        ] == str(CURSOR + 5)
        assert "feed selection changed" in caplog.text and COLLECTION_PARAMS["Start date"] in caplog.text
        assert json.loads(_ctx(context, "timestamp")) == CURSOR + 7
        assert "analyst@example.com" not in caplog.text and "test-api-key" not in caplog.text

    def test_a_start_date_older_than_30_days_is_replaced_by_one_day_back_after_a_change(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        context = MockExternalContext()
        params = {**COLLECTION_PARAMS, "Start date": "2026-01-01"}
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)
        _run(ti_collection_connector.main, params, context)
        gib.set_cursor_feed(ACCESS, [], CURSOR + 5)
        gib_session.request_history.clear()

        with caplog.at_level("INFO"):
            _run(ti_collection_connector.main, {**params, "Collection": ACCESS}, context)

        used = _sequence_list_calls(gib_session)[0]["date"]
        assert used != "2026-01-01" and datetime.strptime(used, "%Y-%m-%d") >= datetime.now() - timedelta(days=2)
        assert used in caplog.text

    def test_switching_hunting_rules_is_a_feed_change_too(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)
        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)
        gib_session.request_history.clear()

        _run(ti_collection_connector.main, {**COLLECTION_PARAMS, "Apply hunting rules": "false"}, context)

        assert len(_sequence_list_calls(gib_session)) == 1

    def test_the_same_selection_resumes_from_the_boundary_without_a_duplicate(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        tie = CURSOR + 3
        records = [
            _rec("a1", CURSOR + 1),
            _rec("a2", CURSOR + 2),
            _rec("t1", tie),
            _rec("t2", tie),
            _rec("t3", tie),
            _rec("a9", CURSOR + 9),
        ]
        gib.set_cursor_feed(ACC, records, CURSOR)
        _run(ti_collection_connector.main, {**COLLECTION_PARAMS, "Max records per run": "3"}, context)
        first = [a.ticket_id for a in connector_output.results.json_output.alerts]
        assert first == ["a1", "a2", "t1"]
        assert json.loads(_ctx(context, CTX_BOUNDARY_IDS)) == ["t1"]

        _run(ti_collection_connector.main, {**COLLECTION_PARAMS, "Max records per run": "200"}, context)

        assert any(
            p["seqUpdate"] == str(tie - 1) for _, p in gib.updated_requests
        )  # backed up one: the mates come back
        assert json.loads(_ctx(context, "timestamp")) == CURSOR + 9

    @pytest.mark.parametrize("failing", [CTX_BOUNDARY_IDS, CTX_FEED_FINGERPRINT])
    def test_a_failing_write_after_the_cursor_still_delivers_the_alerts_and_the_next_run_neither_skips_nor_fails(
        self,
        failing: str,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
    ) -> None:
        # The cursor is saved first; a failing write of the ids or the fingerprint after
        # it used to abort before return_package - the run's records were never delivered and the next run resumed
        # after them. Now the failure is logged with a fixed text and the alerts are still returned.
        from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)
        real_set = SiemplifyConnectorExecution.set_connector_context_property

        def flaky(self, identifier, key, value):
            if key == failing:
                raise RuntimeError("synthetic write failure")
            return real_set(self, identifier, key, value)

        monkeypatch.setattr(SiemplifyConnectorExecution, "set_connector_context_property", flaky)
        with caplog.at_level("INFO"):
            _run(ti_collection_connector.main, COLLECTION_PARAMS, context)

        assert [a.ticket_id for a in connector_output.results.json_output.alerts] == ["a1"]
        assert json.loads(_ctx(context, "timestamp")) == CURSOR + 1  # the cursor went first
        assert "could not be written" in caplog.text and "synthetic write failure" not in caplog.text
        # The operator-facing text names the consequence of the key that failed.
        if failing == CTX_BOUNDARY_IDS:
            assert "skip the rest of a group of records sharing the saved position" in caplog.text
        else:
            assert "repeat its start" in caplog.text

        monkeypatch.setattr(SiemplifyConnectorExecution, "set_connector_context_property", real_set)
        connector_output.flush()  # the second run's output only
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1), _rec("a2", CURSOR + 2)], CURSOR)
        _run(ti_collection_connector.main, COLLECTION_PARAMS, context)

        assert [a.ticket_id for a in connector_output.results.json_output.alerts] == [
            "a2"
        ]  # nothing skipped, no failure
        assert json.loads(_ctx(context, "timestamp")) == CURSOR + 2

    def test_the_ioc_connector_also_delivers_its_alerts_when_a_write_after_the_cursor_fails(
        self, monkeypatch: pytest.MonkeyPatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

        context = MockExternalContext()
        gib.set_cursor_feed(IOC, [_net("n1", CURSOR + 1)], CURSOR)
        real_set = SiemplifyConnectorExecution.set_connector_context_property

        def flaky(self, identifier, key, value):
            if key == CTX_FEED_FINGERPRINT:
                raise RuntimeError("synthetic write failure")
            return real_set(self, identifier, key, value)

        monkeypatch.setattr(SiemplifyConnectorExecution, "set_connector_context_property", flaky)
        _run(ti_ioc_connector.main, IOC_PARAMS, context)

        assert len(connector_output.results.json_output.alerts) == 1
        assert json.loads(_ctx(context, "timestamp")) == CURSOR + 1

    def test_a_failing_cursor_save_writes_no_fingerprint(
        self, monkeypatch: pytest.MonkeyPatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)

        def broken(self, *args, **kwargs):
            raise RuntimeError("synthetic save failure")

        monkeypatch.setattr(SiemplifyConnectorExecution, "save_timestamp", broken)
        with failed_run(connector_output):
            _run(ti_collection_connector.main, COLLECTION_PARAMS, context)

        assert _ctx(context, CTX_FEED_FINGERPRINT) is None and _ctx(context, CTX_BOUNDARY_IDS) is None

    @pytest.mark.parametrize("failing", ["timestamp", CTX_FEED_FINGERPRINT])
    def test_a_context_store_read_failure_stops_before_any_request(
        self,
        failing: str,
        monkeypatch: pytest.MonkeyPatch,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

        context = MockExternalContext()
        gib.set_cursor_feed(ACC, [_rec("a1", CURSOR + 1)], CURSOR)
        real_get = SiemplifyConnectorExecution.get_context_property

        def broken(self, context_type, identifier, key):
            if key == failing:
                raise RuntimeError("db said: synthetic-store-detail")
            return real_get(self, context_type, identifier, key)

        monkeypatch.setattr(SiemplifyConnectorExecution, "get_context_property", broken)
        gib_session.request_history.clear()
        with failed_run(connector_output, IntegrationError) as caught:
            _run(ti_collection_connector.main, COLLECTION_PARAMS, context)

        assert "context store" in str(caught) and "synthetic-store-detail" not in str(caught)
        assert gib.updated_requests == [] and _sequence_list_calls(gib_session) == []


class TestTransportFailureMidWalk:
    # No connector test injected a dropped connection or a TLS failure mid-walk.
    @pytest.mark.parametrize(
        ("exc_name", "text", "named"),
        [
            (
                "ConnectionError",
                "('Connection aborted.', RemoteDisconnected('Remote end closed connection without response'))",
                "closed",
            ),
            ("SSLError", "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: synthetic chain", "tls"),
        ],
    )
    def test_a_transport_failure_on_the_second_page_keeps_the_first_and_saves_its_cursor(
        self,
        exc_name: str,
        text: str,
        named: str,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
    ) -> None:
        import requests

        context = MockExternalContext()
        records = [_rec(f"t{n:03d}", CURSOR + n) for n in range(1, 151)]  # 150 records: pages of 100
        gib.set_cursor_feed(ACC, records, CURSOR)
        gib.raise_on("updated", getattr(requests.exceptions, exc_name)(text), after=1)
        with caplog.at_level("INFO"):
            _run(ti_collection_connector.main, COLLECTION_PARAMS, context)

        alerts = connector_output.results.json_output.alerts
        assert len(alerts) == 100 and alerts[0].ticket_id == "t001" and alerts[-1].ticket_id == "t100"
        assert json.loads(_ctx(context, "timestamp")) == CURSOR + 100  # the first page's cursor, nothing beyond it
        # The integration's own ERROR line (ciaops's logger repeats the exception text itself, outside this code).
        errors = " ".join(
            r.getMessage() for r in caplog.records if r.levelname == "ERROR" and not r.name.startswith("ciaops")
        ).lower()
        assert named in errors and "synthetic chain" not in errors and "network or dns" not in errors


class TestIocConnector:
    def test_changing_the_ioc_type_resumes_the_stored_position_without_backfill(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        context = MockExternalContext()
        gib.set_cursor_feed(IOC, [_net("n1", CURSOR + 1)], CURSOR)
        _run(ti_ioc_connector.main, IOC_PARAMS, context)
        before = _ctx(context, CTX_FEED_FINGERPRINT)
        gib_session.request_history.clear()
        gib.updated_requests.clear()

        with caplog.at_level("INFO"):
            _run(ti_ioc_connector.main, {**IOC_PARAMS, "IoC type": "all"}, context)

        assert _sequence_list_calls(gib_session) == []
        assert int(gib.updated_requests[0][1]["seqUpdate"]) in (
            CURSOR,
            CURSOR + 1,
        )  # the stored position (tie-safe: - 1)
        assert "IoC type changed" in caplog.text and "no backfill" in caplog.text
        assert _ctx(context, CTX_FEED_FINGERPRINT) != before

    def test_an_upgraded_instance_adopts_its_cursor(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        context = MockExternalContext()
        gib.set_cursor_feed(IOC, [_net("n1", CURSOR + 1)], CURSOR)
        _run(ti_ioc_connector.main, IOC_PARAMS, context)
        _drop(context, CTX_FEED_FINGERPRINT)
        _drop(context, CTX_BOUNDARY_IDS)
        gib_session.request_history.clear()
        gib.updated_requests.clear()

        _run(ti_ioc_connector.main, IOC_PARAMS, context)

        assert _sequence_list_calls(gib_session) == []
        assert gib.updated_requests[0][1]["seqUpdate"] == str(CURSOR + 1)
        assert _ctx(context, CTX_FEED_FINGERPRINT) is not None

    def test_a_tie_group_that_outlasts_a_run_gets_distinct_alert_ids_across_runs(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # Max records 20, a group of 45 sharing one position. Run 1 ends inside the group;
        # run 2 resumes there and its first portion ends at the same position - the ordinal resets every run,
        # so both alerts were `ioc/primary:network:<T>`. Grouping stays per type and day.
        context = MockExternalContext()
        tie = CURSOR + 5
        records = [_net(f"t{n:03d}", tie) for n in range(45)] + [_net("after", CURSOR + 9)]
        gib.set_cursor_feed(IOC, records, CURSOR)
        params = {**IOC_PARAMS, "Max records per run": "20"}

        _run(ti_ioc_connector.main, params, context)
        first = list(connector_output.results.json_output.alerts)
        connector_output.flush()
        _run(ti_ioc_connector.main, params, context)
        second = list(connector_output.results.json_output.alerts)

        ids = [a.display_id for a in first + second]
        assert first and second and len(ids) == len(set(ids))
        assert len({a.ticket_id for a in first + second}) == len(ids)
        assert len({a.source_grouping_identifier for a in first + second}) == 1


class TestDeadline:
    def test_the_ioc_connector_hands_its_deadline_to_the_poller(
        self, monkeypatch: pytest.MonkeyPatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # No retry starts past the run's budget.
        from group_ib_ti.core.adapter import GroupIBTIPoller

        seen: list = []
        original = GroupIBTIPoller.set_deadline
        monkeypatch.setattr(
            GroupIBTIPoller, "set_deadline", lambda self, deadline: seen.append(deadline) or original(self, deadline)
        )
        gib.set_cursor_feed(IOC, [_net("n1", CURSOR + 1)], CURSOR)
        _run(ti_ioc_connector.main, IOC_PARAMS, MockExternalContext())
        assert len(seen) == 1 and isinstance(seen[0], float)


class TestDatedCursorShape:
    """the ``sequence_list`` value went straight into ``int()`` - a non-numeric answer
    failed
    the first run with a raw ValueError quoting it. Same ASCII-decimal rule as the feed cursor."""

    @staticmethod
    def _poller(gib, value):
        # The first-run cursor comes from the library's `start_cursor`, so the
        # value is served by the mock's `sequence_list` to a real poller instead of a stubbed `get_seq_update_dict`.
        from group_ib_ti.core.adapter import GroupIBTIPoller

        gib.sequence_list_scoped[ACC] = {"list": {ACC: value}}
        return GroupIBTIPoller(
            username="analyst@example.com", api_key="synthetic-key", api_url="https://tap.group-ib.com/api/v2/"
        )

    class _Siemplify:
        class LOGGER:  # noqa: N801 - mirrors the SDK attribute
            @staticmethod
            def info(*_args, **_kwargs) -> None:
                return None

    @pytest.mark.parametrize("value", ["²", "abc", "17x", "١٢٣"])
    def test_a_non_numeric_dated_cursor_is_a_wrong_shape_named_by_type(self, value: str, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import dated_cursor
        from group_ib_ti.core.errors import UnexpectedResponseError

        with pytest.raises(UnexpectedResponseError) as raised:
            dated_cursor(self._Siemplify(), self._poller(gib, value), ACC, "2026-01-01")
        assert value not in str(raised.value) and "str" in str(raised.value)

    @pytest.mark.parametrize("value", ["1600000000000123", 1600000000000123])
    def test_a_numeric_dated_cursor_still_passes(self, value, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import dated_cursor

        assert dated_cursor(self._Siemplify(), self._poller(gib, value), ACC, "2026-01-01") == 1600000000000123
