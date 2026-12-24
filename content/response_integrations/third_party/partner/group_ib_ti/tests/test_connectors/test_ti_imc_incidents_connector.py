"""TI IMC Incidents Connector: one case per IMC incident, upserted on id.

The cursor is the opaque `syncToken`, stored verbatim in a connector context property; the first run (and every
re-sync) is bounded by `First Run Window Days`; the filters go through ciaops `IMCIncidentFilter`; every page is
masked as it arrives; the priority table is explicit.
"""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_imc_incidents_connector
from group_ib_ti.core import feed, imc
from group_ib_ti.core.config import Config
from group_ib_ti.core.errors import CredentialsError, IntegrationError, UnexpectedResponseError
from group_ib_ti.core.imc import (
    CTX_CAUGHT_UP,
    CTX_FINGERPRINT,
    CTX_LAST_UPDATED,
    CTX_RUNS_SINCE_RESYNC,
    CTX_SYNC_TOKEN,
    DROPPED_TOKEN,
)

from ..common import failed_run
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession
from ..fixtures.generate import (
    IMC_ASSIGNEE_EMAIL,
    IMC_INCIDENT_IDS,
    IMC_PAGE_TOKEN,
    IMC_RULE_AUTHOR_EMAIL,
    IMC_RULE_QUERY_EMAIL,
    IMC_SUMMARY_EMAIL,
    imc_incident,
    imc_page,
    token_of,
    uuid_of,
)

PARAMS = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "Statuses": "",
    "Minimum scoring": "",
    "Collections": "",
    "Max incidents per run": "100",
    "First Run Window Days": "1",
    "Full re-sync every N runs": "0",
    "Default case severity": "Medium",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}
PAGE = load_fixture("imc_incidents_page.json")
PLANTED = (IMC_RULE_AUTHOR_EMAIL, IMC_RULE_QUERY_EMAIL, IMC_SUMMARY_EMAIL, IMC_ASSIGNEE_EMAIL, "Nothing here is real")


def _many(count: int, token: str, first: int = 1000) -> dict:
    """A page of ``count`` synthetic incidents (distinct ids and stamps) ending in ``token``."""
    base = imc_incident(1)
    incidents = []
    for n in range(first, first + count):
        incidents.append({
            **base,
            "id": uuid_of(f"bulk-{n}"),
            "number": n,
            "updatedAt": f"2026-01-15T{(n // 3600) % 24:02d}:{(n // 60) % 60:02d}:{n % 60:02d}Z",
        })
    return imc_page(incidents, token)


def _ctx(external_context: MockExternalContext, key: str):
    """The value of the connector context property ``key``, or None when it was never written."""
    for row_key, value in external_context._rows.items():  # noqa: SLF001 - test-only peek at the mock store
        if row_key.endswith(key):
            return value
    return None


def _last_run(output: MockConnectorOutput) -> MockConnectorOutput:
    """Keep only the last run's output document: a test that runs the connector twice writes two JSON documents to
    the same buffer, and the mock reads the buffer as one."""
    raw, decoder, index, last = output._out.getvalue(), json.JSONDecoder(), 0, None  # noqa: SLF001 - test-only
    while index < len(raw):
        while index < len(raw) and raw[index].isspace():
            index += 1
        if index >= len(raw):
            break
        last, index = decoder.raw_decode(raw, index)
    if last is not None:
        output._out.seek(0)  # noqa: SLF001
        output._out.truncate()  # noqa: SLF001
        output._out.write(json.dumps(last))  # noqa: SLF001
    return output


def _alerts(output: MockConnectorOutput) -> list:
    return _last_run(output).results.json_output.alerts


def _run(params: dict | None = None, external_context: MockExternalContext | None = None):
    return set_metadata(parameters=params or PARAMS, external_context=external_context or MockExternalContext())(
        ti_imc_incidents_connector.main
    )


class TestCursor:
    def test_the_first_run_sends_the_window_and_no_token_and_stores_the_token_verbatim(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([PAGE])

        _run(external_context=external_context)()

        first = gib.imc_requests[0]
        assert "syncToken" not in first and "filter.updatedAtFrom" in first
        assert first["filter.updatedAtFrom"].endswith("Z") and "filter.updatedAtTo" not in first
        assert len(gib.imc_requests) == 2  # the page and the terminal empty page
        assert gib.imc_requests[1]["syncToken"] == IMC_PAGE_TOKEN
        assert (
            _ctx(external_context, CTX_SYNC_TOKEN) == json.dumps(IMC_PAGE_TOKEN)
            or _ctx(external_context, CTX_SYNC_TOKEN) == IMC_PAGE_TOKEN
        )
        assert _ctx(external_context, CTX_LAST_UPDATED) in (
            json.dumps("2026-01-13T13:00:30Z"),
            "2026-01-13T13:00:30Z",
        )  # the newest updatedAt consumed
        assert _ctx(external_context, CTX_FINGERPRINT) is not None
        assert len(_alerts(connector_output)) == 3

    def test_a_resumed_run_sends_the_token_only(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()
        gib.set_imc_pages([load_fixture("imc_incidents_empty_delta.json")])
        gib.imc_requests.clear()

        _run(external_context=external_context)()

        (only,) = gib.imc_requests
        assert only["syncToken"] == IMC_PAGE_TOKEN and "filter.updatedAtFrom" not in only
        assert _alerts(connector_output) == []
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == IMC_PAGE_TOKEN  # unchanged on an empty delta

    def test_nothing_matching_on_the_first_run_stores_no_token(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([load_fixture("imc_incidents_nothing_matches.json")])

        _run(external_context=external_context)()

        assert _ctx(external_context, CTX_SYNC_TOKEN) is None  # never "" - the next run is a first run again
        assert _ctx(external_context, CTX_LAST_UPDATED) is None
        assert _alerts(connector_output) == []

    def test_max_incidents_stops_on_a_page_boundary_and_saves_that_pages_token(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([_many(100, token_of("bulk-1")), _many(1, token_of("bulk-2"), first=5000)])

        _run(external_context=external_context)()

        assert len(gib.imc_requests) == 1  # the second page is left for the next run
        assert len(_alerts(connector_output)) == 100
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("bulk-1")
        assert _ctx(external_context, CTX_CAUGHT_UP) in (json.dumps("0"), "0", json.dumps(False), False)

    def test_the_budget_stops_the_walk_after_the_current_page(
        self,
        monkeypatch: pytest.MonkeyPatch,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        from ..test_actions.enrich_helpers import FakeClock

        clock = FakeClock()
        monkeypatch.setattr(feed, "_clock", clock)
        monkeypatch.setattr(imc, "_clock", clock)
        gib.on_imc = clock.ticker(400)  # each page costs more than 60 % of a 630 s timeout
        gib.set_imc_pages([_many(50, token_of("b1")), _many(50, token_of("b2"), first=7000)])

        _run(external_context=external_context)()

        assert len(gib.imc_requests) == 1 and len(_alerts(connector_output)) == 50
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("b1")


class TestBadToken:
    def _resumed(self, external_context: MockExternalContext, gib: MockGroupIBTI) -> None:
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()
        gib.imc_requests.clear()
        gib._route_calls["imc_updated"] = 0  # noqa: SLF001 - `fail(after=, times=)` counts from here, the run under test

    def test_a_rejected_token_drops_the_checkpoint_and_resyncs_in_the_same_run(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        self._resumed(external_context, gib)
        gib.fail("imc_updated", 400, load_fixture("imc_error_bad_sync_token_400.json"), times=1)
        resync_page = imc_page([imc_incident(3)], token_of("after-resync"))
        gib.set_imc_pages([resync_page])

        with caplog.at_level("WARNING"):
            _run(external_context=external_context)()

        assert gib.imc_requests[0]["syncToken"] == IMC_PAGE_TOKEN  # the rejected one
        assert (
            "syncToken" not in gib.imc_requests[1] and "filter.updatedAtFrom" in gib.imc_requests[1]
        )  # the in-run re-sync
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("after-resync")
        assert len(_alerts(connector_output)) == 1
        assert "InvalidCursorException" in caplog.text and "checkpoint was dropped" in caplog.text
        assert IMC_PAGE_TOKEN not in caplog.text and "decode sync token" not in caplog.text  # no token, no server text
        assert "Traceback" not in caplog.text

    def test_the_resync_starts_from_the_stored_position_when_it_is_older_than_the_window(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        self._resumed(external_context, gib)
        for key in list(external_context._rows):  # noqa: SLF001
            if key.endswith(CTX_LAST_UPDATED):
                external_context._rows[key] = json.dumps("2026-01-01T12:00:00Z")  # noqa: SLF001 - three weeks before the fixture dates, years before "now"
        gib.fail("imc_updated", 400, load_fixture("imc_error_bad_sync_token_400.json"), times=1)
        gib.set_imc_pages([imc_page([imc_incident(3)], token_of("after-resync"))])

        _run(external_context=external_context)()

        assert (
            gib.imc_requests[1]["filter.updatedAtFrom"] == "2026-01-01T11:55:00Z"
        )  # stored position minus the 5-minute margin

    def test_a_second_rejection_fails_the_run_and_leaves_the_checkpoint_dropped(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        self._resumed(external_context, gib)
        gib.fail("imc_updated", 400, load_fixture("imc_error_bad_sync_token_400.json"))

        with failed_run(connector_output, IntegrationError) as info:
            _run(external_context=external_context)()

        assert "HTTP 400" in str(info) and "checkpoint" in str(info) and "Traceback" not in str(info)
        assert IMC_PAGE_TOKEN not in str(info)
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == DROPPED_TOKEN
        gib.set_imc_pages([imc_page([imc_incident(3)], token_of("fresh"))])
        gib.imc_requests.clear()
        gib._faults.clear()  # noqa: SLF001
        _run(external_context=external_context)()
        assert "syncToken" not in gib.imc_requests[0]  # a dropped checkpoint reads as none: the next run is a first run
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("fresh")

    def test_a_rejection_on_a_later_page_keeps_the_pages_and_their_token_and_does_not_resync(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        gib.set_imc_pages([_many(100, token_of("p1")), _many(100, token_of("p2"), first=3000)])
        gib.fail("imc_updated", 400, load_fixture("imc_error_bad_sync_token_400.json"), after=2)

        with caplog.at_level("ERROR"):
            _run({**PARAMS, "Max incidents per run": "300"}, external_context)()

        assert len(_alerts(connector_output)) == 200
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("p2")
        assert (
            len(gib.imc_requests) == 3
        )  # no in-run re-sync: our own token cannot be malformed, this is a server fault
        assert (
            "InvalidCursorException" in caplog.text
            and "Traceback" not in caplog.text
            and token_of("p2") not in caplog.text
        )


class TestFailures:
    def test_a_404_on_the_feed_fails_naming_imc_and_the_api_url(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.fail("imc_updated", 404, load_fixture("imc_error_not_found_404.json"))

        with failed_run(connector_output, IntegrationError) as info:
            _run(external_context=external_context)()

        assert "HTTP 404 for imc/incidents/updated" in str(info) and "IMC" in str(info) and "/api/v2/" in str(info)
        assert "not found" not in str(info)  # the server's text is not repeated
        assert _ctx(external_context, CTX_SYNC_TOKEN) is None

    @pytest.mark.parametrize("status", [401, 403])
    def test_credentials_failures_raise_visibly(
        self,
        status: int,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        gib.fail("imc_updated", status, {"code": 1, "message": "Forbidden"})

        with failed_run(connector_output, CredentialsError) as info:
            _run(external_context=external_context)()

        assert "rejected the credentials" in str(info)
        if status == 403:
            assert "IMC is not enabled" in str(info)  # the message names both causes

    def test_a_5xx_mid_walk_keeps_the_pages_and_their_token(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        gib.set_imc_pages([_many(100, token_of("p1")), _many(100, token_of("p2"), first=3000)])
        gib.fail("imc_updated", 503, "<html>bad gateway</html>", after=1)

        with caplog.at_level("ERROR"):
            _run({**PARAMS, "Max incidents per run": "300"}, external_context)()

        assert len(_alerts(connector_output)) == 100
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("p1")
        assert "ApiUnavailableError" in caplog.text and "Traceback" not in caplog.text
        assert (
            token_of("p1") not in caplog.text and "tap.group-ib.com" not in caplog.text
        )  # no URL (it carries the token), no token

    @pytest.mark.parametrize("kind", ["connection", "retries"])
    def test_a_failure_with_nothing_consumed_never_logs_the_sync_token(
        self,
        kind: str,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        # The run-level error was raised `from` the drain interruption, so the
        # platform's `logger.exception` printed the chain - and ciaops's text carries the request URL with `syncToken=`.
        import urllib.parse

        import requests

        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()  # stores IMC_PAGE_TOKEN
        # The live text: urllib3's MaxRetryError names the request path *with its query string* (ciaops's own
        # "Request to <url> failed" carries the path only).
        url = "/api/v2/imc/incidents/updated?syncToken=" + urllib.parse.quote(IMC_PAGE_TOKEN, safe="")
        if kind == "connection":
            exc = requests.exceptions.ConnectionError(
                f"HTTPSConnectionPool(host='tap.group-ib.com', port=443): Max retries exceeded with url: {url} (Caused "
                f"by NewConnectionError: Failed to establish a new connection)"
            )
        else:
            exc = requests.exceptions.RetryError(
                f"HTTPSConnectionPool(host='tap.group-ib.com', port=443): Max retries exceeded with url: {url} (Caused "
                f"by ResponseError('too many 503 error responses'))"
            )
        gib.raise_on("imc_updated", exc, times=10)

        with caplog.at_level("DEBUG"), failed_run(connector_output, IntegrationError) as info:
            _run(external_context=external_context)()

        # Everything the run leaves behind: the captured log, the rows its package carries and the debug output.
        printed = caplog.text + "\n".join(info.log_rows) + info.debug_output
        for spelling in (
            IMC_PAGE_TOKEN,
            urllib.parse.quote(IMC_PAGE_TOKEN, safe=""),
            urllib.parse.quote_plus(IMC_PAGE_TOKEN),
        ):
            assert spelling not in printed
        assert IMC_PAGE_TOKEN[:12] not in caplog.text  # ciaops's DEBUG line quotes a 12-character prefix of the token
        assert (
            json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == IMC_PAGE_TOKEN
        )  # nothing consumed: the checkpoint stays

    # A context-store read error was swallowed into "no checkpoint" -> a first run
    # that
    # could jump forward of the stored position; and the token was written first of five properties, so a later write
    # failing left the token advanced with no alert returned.

    def test_a_context_store_read_error_fails_the_run_before_any_request(
        self,
        monkeypatch: pytest.MonkeyPatch,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()
        gib.imc_requests.clear()

        real_get = SiemplifyConnectorExecution.get_connector_context_property

        def broken(self, identifier, key):
            # Only the connector's own keys fail: the SDK's constructor reads the store too (its overflow manager).
            if key.startswith("imc_"):
                raise RuntimeError("context store said: synthetic-store-detail")
            return real_get(self, identifier, key)

        monkeypatch.setattr(SiemplifyConnectorExecution, "get_connector_context_property", broken)
        with failed_run(connector_output, IntegrationError) as caught:
            _run(external_context=external_context)()

        assert "context store" in str(caught) and "synthetic-store-detail" not in str(caught)
        assert gib.imc_requests == []
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == IMC_PAGE_TOKEN

    def test_a_failing_context_write_never_leaves_the_token_advanced(
        self,
        monkeypatch: pytest.MonkeyPatch,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()
        gib.set_imc_pages([imc_page([imc_incident(2)], token_of("advanced"))])
        real_set = SiemplifyConnectorExecution.set_connector_context_property

        def flaky(self, identifier, key, value):
            if key != CTX_SYNC_TOKEN:
                raise RuntimeError("synthetic write failure")
            return real_set(self, identifier, key, value)

        monkeypatch.setattr(SiemplifyConnectorExecution, "set_connector_context_property", flaky)
        with failed_run(connector_output):
            _run(external_context=external_context)()

        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == IMC_PAGE_TOKEN  # not token_of("advanced")

    # A non-empty page whose nextSyncToken equals the token sent made ciaops end the
    # walk
    # normally; the same token was saved and the same page re-delivered on every run - ingestion stopped on green runs.

    def test_a_non_empty_page_echoing_the_sent_token_fails_the_run_and_keeps_failing(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()

        for _ in range(2):  # the next run fails the same way: never a silent stall
            gib.set_imc_pages([imc_page([imc_incident(2)], IMC_PAGE_TOKEN)])
            gib.imc_requests.clear()
            with failed_run(connector_output, UnexpectedResponseError) as caught:
                _run(external_context=external_context)()
            assert gib.imc_requests[0]["syncToken"] == IMC_PAGE_TOKEN
            assert "nextSyncToken" in str(caught) and IMC_PAGE_TOKEN not in str(caught)
            assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == IMC_PAGE_TOKEN

    def test_a_resumed_run_with_new_incidents_advances_the_token(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()
        gib.set_imc_pages([imc_page([imc_incident(2)], token_of("advanced"))])

        _run(external_context=external_context)()

        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("advanced")
        assert len(_alerts(connector_output)) == 1

    def test_a_5xx_with_nothing_consumed_raises(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.fail("imc_updated", 503, "<html>bad gateway</html>")
        with failed_run(connector_output, IntegrationError, match="HTTP 503"):
            _run(external_context=external_context)()

    def test_a_renamed_incidents_key_fails_the_run_and_leaves_the_token_unchanged(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()
        gib.fail("imc_updated", 200, {"items": [], "nextSyncToken": token_of("renamed")})

        with failed_run(connector_output, UnexpectedResponseError, match="'incidents' list"):
            _run(external_context=external_context)()

        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == IMC_PAGE_TOKEN

    def test_a_non_empty_page_without_a_token_fails_the_run(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        gib.fail("imc_updated", 200, {"incidents": [imc_incident(1)], "nextSyncToken": ""})
        with failed_run(connector_output, UnexpectedResponseError, match="non-empty page"):
            _run(external_context=external_context)()
        assert _ctx(external_context, CTX_SYNC_TOKEN) is None

    def test_a_grant_list_without_imc_and_an_empty_first_page_warns(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        gib.granted_collections = [g for g in gib.granted_collections if g.get("collection") != "imc/incidents"]
        gib.set_imc_pages([load_fixture("imc_incidents_nothing_matches.json")])

        with caplog.at_level("WARNING"):
            _run(external_context=external_context)()

        assert "IMC does not appear" in caplog.text and "0 incidents may mean IMC is not enabled" in caplog.text


class TestParameters:
    @pytest.mark.parametrize("value", ["0", "1", "99"])
    def test_max_incidents_below_the_server_page_is_refused_before_any_request(
        self, value: str, connector_output, gib_session: GroupIBTISession
    ) -> None:
        with failed_run(connector_output, ValueError, match="Max incidents per run"):
            _run({**PARAMS, "Max incidents per run": value})()
        assert gib_session.request_history == []

    @pytest.mark.parametrize("value", ["TO_DO", "to_do", "INCIDENT_STATUS_BOGUS", "1"])
    def test_a_wrong_status_name_is_a_bad_parameter_before_any_request(
        self, value: str, connector_output, gib_session: GroupIBTISession
    ) -> None:
        with failed_run(connector_output, ValueError, match="Statuses"):
            _run({**PARAMS, "Statuses": value})()
        assert gib_session.request_history == []

    def test_filters_travel_through_the_filter_object(self, connector_output, gib: MockGroupIBTI) -> None:
        gib.set_imc_pages([load_fixture("imc_incidents_nothing_matches.json")])
        _run({
            **PARAMS,
            "Statuses": "INCIDENT_STATUS_TO_DO, INCIDENT_STATUS_ON_HOLD",
            "Minimum scoring": "70",
            "Collections": "threat,compromisedAccount",
        })()
        sent = gib.imc_requests[0]
        assert sent["filter.scoringFrom"] == "70"
        assert "INCIDENT_STATUS_TO_DO" in sent["filter.statuses"] and "COLLECTION_THREAT" in sent["filter.collections"]
        assert not any(k == "statuses" or k == "collections" for k in sent)  # always the `filter.` prefix

    @pytest.mark.parametrize(
        ("name", "value", "fragment"),
        [
            ("Minimum scoring", "101", "Minimum scoring"),
            ("First Run Window Days", "0", "First Run Window Days"),
            ("Full re-sync every N runs", "-1", "Full re-sync"),
            ("Collections", "telegram", "Collections"),
            ("Default case severity", "Urgent", "Default case severity"),
        ],
    )
    def test_other_bad_parameters_are_refused_before_any_request(
        self, name: str, value: str, fragment: str, connector_output, gib_session: GroupIBTISession
    ) -> None:
        with failed_run(connector_output, ValueError, match=fragment):
            _run({**PARAMS, name: value})()
        assert gib_session.request_history == []

    def test_verify_ssl_reaches_the_http_session(
        self, connector_output, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.set_imc_pages([load_fixture("imc_incidents_nothing_matches.json")])
        _run({**PARAMS, "Verify SSL": "false"})()
        assert gib_session.verify is False
        assert "Group-IB_TI_Chronicle" in gib_session.headers["User-Agent"]

    def test_script_name_is_the_imc_connector(self, connector_output, gib: MockGroupIBTI) -> None:
        import SiemplifyConnectors

        gib.set_imc_pages([load_fixture("imc_incidents_nothing_matches.json")])
        seen: list[str] = []
        original = SiemplifyConnectors.SiemplifyConnectorExecution.return_package

        def spy(self, *args, **kwargs):
            seen.append(self.script_name)
            return original(self, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(SiemplifyConnectors.SiemplifyConnectorExecution, "return_package", spy)
            _run()()
        assert seen == [Config.GC_IMC_CONNECTOR_SCRIPT_NAME]


class TestAlerts:
    def test_alert_shape_grouping_priority_and_event_fields(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([PAGE])

        _run({
            **PARAMS,
            "Mask sensitive data": "true",
        })()  # Masking is opt-in - on here to pin the placeholders

        alerts = _alerts(connector_output)
        assert [a.priority for a in alerts] == [100, 60, 100]  # rule priorities 1, 5, 2 -> Critical, Medium, Critical
        first = alerts[0]
        incident = PAGE["incidents"][0]
        assert first.ticket_id == first.source_grouping_identifier == incident["id"]
        assert first.display_id == f"imc:{incident['id']}:{incident['updatedAt']}"
        assert first.name == "IMC incident #1: Synthetic rule 1"
        assert first.rule_generator == f"{Config.GC_RULE_GENERATOR_PREFIX} imc/incidents: Synthetic rule 1"
        assert first.source_system_url == f"https://tap.group-ib.com/imc/incidents?id={incident['id']}"
        assert first.start_time == 1768089600000 and first.end_time == 1768132800000  # windowStart / windowEnd
        assert first.device_vendor == Config.GC_ALERT_VENDOR and first.device_product == Config.GC_ALERT_PRODUCT
        (event,) = first.events
        assert (
            event["event_type"] == "imc/incidents"
            and event["record_id"] == incident["id"]
            and event["collection"] == "imc/incidents"
        )
        assert event["id"] == incident["id"] and event["number"] == 1 and event["status"] == "INCIDENT_STATUS_TO_DO"
        assert (
            event["matchCounts_total"] == 3
            and event["matchCounts_byCollection_compromisedAccount"] == 2
            and event["matchCounts_byCollection_gitLeak"] == 0
        )
        assert (
            event["incidentRule_id"] == incident["incidentRuleRevision"]["incidentRule"]["id"]
            and event["incidentRule_name"] == "Synthetic rule 1"
        )
        assert (
            event["incidentRule_priority"] == 1
            and event["incidentRule_scoring"] == 100
            and event["incidentRule_tags"] == "synthetic, rule-1"
        )
        assert event["incidentRuleRevision_versionNumber"] == 2 and event["incidentRuleRevision_isCurrent"] is True
        assert (
            event["collectionRules_breachedDb_query"].startswith("[masked query, ")
            and event["collectionRules_vulnerability_query"] is None
        )
        assert (
            event["aiSummary_level"] == "LEVEL_HIGH"
            and event["aiSummary_title"].startswith("[masked title, ")
            and event["has_ai_summary"] is True
        )
        assert (
            "aiSummary_description" not in event
            and not any("author" in k for k in event)
            and not any("email" in k.lower() for k in event)
        )
        assert event["assignee_id"] is None and event["portal_link"] == first.source_system_url
        assert event["priority_note"] is None and event["window_note"] is None
        assert event["StartTime"] == first.start_time and event["EndTime"] == first.end_time
        second = alerts[1].events[0]
        assert (
            second["has_ai_summary"] is False
            and second["aiSummary_level"] is None
            and second["assignee_id"] == "100062"
        )

    def test_no_planted_personal_value_rule_name_or_token_reaches_the_package_or_the_log(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_imc_pages([PAGE])

        # The package half needs the switch on; the log half holds with it off as well
        # (pinned in tests/test_actions/test_masking_switch_imc.py).
        with caplog.at_level("DEBUG"):
            _run({**PARAMS, "Mask sensitive data": "true"})()

        dumped = json.dumps([vars(a) for a in _alerts(connector_output)], default=str)
        for planted in PLANTED:
            assert planted not in dumped, planted
            assert planted not in caplog.text, planted
        assert "Synthetic rule" not in caplog.text  # rule names are customer free text: ids only in logs
        assert IMC_PAGE_TOKEN not in caplog.text and "KS" + "\x00" not in caplog.text
        assert (
            "42 characters" in caplog.text or "token length 42" in caplog.text
        )  # the length is logged, never the token

    def test_two_copies_of_one_incident_in_one_run_yield_one_alert_from_the_newer(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        older = imc_incident(1)
        newer = {**imc_incident(1), "updatedAt": "2026-01-11T14:00:00Z", "status": "INCIDENT_STATUS_RESOLVED"}
        gib.set_imc_pages([imc_page([older], token_of("a")), imc_page([newer], token_of("b"))])

        _run({**PARAMS, "Max incidents per run": "300"})()

        (alert,) = _alerts(connector_output)
        assert alert.events[0]["status"] == "INCIDENT_STATUS_RESOLVED" and alert.display_id.endswith(
            "2026-01-11T14:00:00Z"
        )

    def test_an_incident_without_match_counts_still_becomes_an_alert(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The counts rule belongs to the match actions only - one odd incident must
        # not
        # turn the connector red (the event's counts fall back to 0).
        incident = imc_incident(1)
        incident.pop("matchCounts")
        gib.set_imc_pages([imc_page([incident], token_of("p"))])

        _run()()

        (alert,) = _alerts(connector_output)
        assert alert.events[0]["id"] == incident["id"]

    @pytest.mark.parametrize(
        ("priority", "expected"), [(None, 60), (0, 60), (11, 60), (True, 60), (3, 80), (8, 40), (10, -1)]
    )
    def test_priority_edges_take_the_default_with_a_note(
        self, priority, expected: int, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        incident = imc_incident(1)
        incident["incidentRuleRevision"]["incidentRule"]["priority"] = priority
        gib.set_imc_pages([imc_page([incident], token_of("p"))])

        _run()()

        (alert,) = _alerts(connector_output)
        assert alert.priority == expected
        note = alert.events[0]["priority_note"]
        assert (note == "out of range or not an integer") if expected == 60 and priority not in (5, 6) else note is None

    def test_a_missing_window_falls_back_to_created_and_updated_with_a_note(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        incident = {**imc_incident(1), "windowStart": None, "windowEnd": "garbage"}
        gib.set_imc_pages([imc_page([incident], token_of("w"))])

        _run()()

        (alert,) = _alerts(connector_output)
        assert alert.start_time == 1768136400000 and alert.end_time == 1768136410000
        assert alert.events[0]["window_note"] == "window missing or unparseable: createdAt/updatedAt used"

    def test_an_incident_without_an_id_is_skipped_not_fatal(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The shape guard refuses a page whose incident lacks a string id; this is the alert builder's own guard for a
        # masked copy that lost it (defensive, so one record never loses the run).
        gib.set_imc_pages([imc_page([imc_incident(1), imc_incident(3)], token_of("x"))])
        original = (
            ti_imc_incidents_connector.build_alerts
            if hasattr(ti_imc_incidents_connector, "build_alerts")
            else imc.build_alerts
        )

        def spy(siemplify, incidents, default_priority):
            incidents[0]["id"] = None
            return original(siemplify, incidents, default_priority)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(imc, "build_alerts", spy)
            _run()()
        assert [a.ticket_id for a in _alerts(connector_output)] == [IMC_INCIDENT_IDS[3]]


class TestResyncAndFingerprint:
    def test_the_periodic_resync_runs_only_after_a_caught_up_run(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        params = {**PARAMS, "Full re-sync every N runs": "2"}
        gib.set_imc_pages([PAGE])
        _run(params, external_context)()  # run 1: first sync, caught up
        assert json.loads(_ctx(external_context, CTX_RUNS_SINCE_RESYNC)) in (1, "1")
        gib.set_imc_pages([load_fixture("imc_incidents_empty_delta.json")])
        gib.imc_requests.clear()
        _run(params, external_context)()  # run 2: resumed, caught up - the counter reaches N
        assert gib.imc_requests[0]["syncToken"] == IMC_PAGE_TOKEN
        gib.set_imc_pages([imc_page([imc_incident(3)], token_of("resync"))])
        gib.imc_requests.clear()

        _run(params, external_context)()  # run 3: the periodic re-sync

        assert "syncToken" not in gib.imc_requests[0] and "filter.updatedAtFrom" in gib.imc_requests[0]
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("resync")
        assert json.loads(_ctx(external_context, CTX_RUNS_SINCE_RESYNC)) in (1, "1")

    def test_the_periodic_resync_does_not_fire_while_catching_up(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        params = {**PARAMS, "Full re-sync every N runs": "1"}
        gib.set_imc_pages([_many(100, token_of("c1")), _many(100, token_of("c2"), first=3000)])
        _run(params, external_context)()  # hit Max incidents per run: not caught up
        gib.imc_requests.clear()

        _run(params, external_context)()

        assert gib.imc_requests[0]["syncToken"] == token_of("c1") and "filter.updatedAtFrom" not in gib.imc_requests[0]

    def test_changed_filters_reset_the_checkpoint_to_a_first_run(
        self,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()
        fingerprint = _ctx(external_context, CTX_FINGERPRINT)
        gib.set_imc_pages([imc_page([imc_incident(3)], token_of("filtered"))])
        gib.imc_requests.clear()

        with caplog.at_level("INFO"):
            _run({**PARAMS, "Statuses": "INCIDENT_STATUS_TO_DO"}, external_context)()

        assert "syncToken" not in gib.imc_requests[0] and "filter.updatedAtFrom" in gib.imc_requests[0]
        assert "connector filters changed" in caplog.text
        assert _ctx(external_context, CTX_FINGERPRINT) != fingerprint
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("filtered")

    # The fingerprint was written first, so a filter-change run whose later write
    # failed
    # left the new fingerprint beside the old token - the next run resumed the old token under the new filter and
    # skipped
    # the window the filter change was meant to re-read.

    def _flaky_write(self, monkeypatch: pytest.MonkeyPatch, failing_key: str) -> None:
        from soar_sdk.SiemplifyConnectors import SiemplifyConnectorExecution

        real_set = SiemplifyConnectorExecution.set_connector_context_property

        def flaky(self, identifier, key, value):
            if key == failing_key:
                raise RuntimeError("synthetic write failure")
            return real_set(self, identifier, key, value)

        monkeypatch.setattr(SiemplifyConnectorExecution, "set_connector_context_property", flaky)

    @pytest.mark.parametrize("failing_key", [CTX_RUNS_SINCE_RESYNC, CTX_FINGERPRINT])
    def test_a_filter_change_run_whose_write_fails_is_a_first_run_again_next_time(
        self,
        failing_key: str,
        monkeypatch: pytest.MonkeyPatch,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        filtered = {**PARAMS, "Statuses": "INCIDENT_STATUS_TO_DO"}
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()  # filter A
        gib.set_imc_pages([imc_page([imc_incident(3)], token_of("filtered"))])
        with monkeypatch.context() as patch:
            self._flaky_write(patch, failing_key)
            if failing_key == CTX_FINGERPRINT:
                # The write that follows the token does not abort the run - the
                # alerts are delivered and the stale fingerprint makes the next run a first run again.
                _run(filtered, external_context)()
                assert [a.ticket_id for a in _alerts(connector_output)]
            else:
                with failed_run(connector_output):
                    _run(filtered, external_context)()  # filter B: a first run whose checkpoint write fails part-way
        gib.set_imc_pages([imc_page([imc_incident(3)], token_of("filtered-again"))])
        gib.imc_requests.clear()

        _run(filtered, external_context)()

        assert (
            "syncToken" not in gib.imc_requests[0] and "filter.updatedAtFrom" in gib.imc_requests[0]
        )  # re-read, never skipped
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("filtered-again")

    def test_a_resume_run_whose_fingerprint_write_fails_still_delivers_its_alerts(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        external_context: MockExternalContext,
        gib: MockGroupIBTI,
    ) -> None:
        # On a run with unchanged filters the token is saved, then the fingerprint
        # write failed and aborted the run before return_package - the next run resumed the new token and those
        # incidents never became alerts. Now the failure is logged with a fixed text and the alerts are returned.
        gib.set_imc_pages([PAGE])
        _run(external_context=external_context)()  # run 1: the checkpoint exists
        gib.set_imc_pages([imc_page([imc_incident(2)], token_of("second"))])
        with monkeypatch.context() as patch:
            self._flaky_write(patch, CTX_FINGERPRINT)
            with caplog.at_level("INFO"):
                _run(external_context=external_context)()  # run 2: resumes, its fingerprint write fails

        assert [a.ticket_id for a in _alerts(connector_output)] == [imc_incident(2)["id"]]
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("second")
        assert "could not be written" in caplog.text and "synthetic write failure" not in caplog.text
        assert "repeat its first-run re-sync" in caplog.text  # the IMC key's own consequence

        gib.set_imc_pages([imc_page([imc_incident(3)], token_of("third"))])
        gib.imc_requests.clear()
        _run(external_context=external_context)()  # run 3: resumes the new token, nothing skipped, no failure

        assert gib.imc_requests[0]["syncToken"] == token_of("second")
        assert [a.ticket_id for a in _alerts(connector_output)] == [imc_incident(3)["id"]]

    def test_same_filters_keep_the_token(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        params = {**PARAMS, "Statuses": "INCIDENT_STATUS_TO_DO"}
        gib.set_imc_pages([PAGE])
        _run(params, external_context)()
        gib.imc_requests.clear()
        _run(params, external_context)()
        assert gib.imc_requests[0]["syncToken"] == IMC_PAGE_TOKEN


def test_the_definition_matches_the_code() -> None:
    import yaml

    from ..common import INTEGRATION_PATH

    doc = yaml.safe_load(
        (INTEGRATION_PATH / "connectors" / "ti_imc_incidents_connector.yaml").read_text(encoding="utf-8")
    )
    assert doc["name"] == Config.GC_IMC_CONNECTOR_SCRIPT_NAME
    params = {p["name"]: p for p in doc["parameters"]}
    assert set(PARAMS) <= set(params)
    for text in (doc["description"], params["Max incidents per run"]["description"]):
        assert "100" in text or "incident" in text
    assert "read-only" in doc["description"].lower() or "read only" in doc["description"].lower()
    assert (
        "double" in params["Collections"]["description"].lower()
        or "twice" in params["Collections"]["description"].lower()
        or "TI Collection Connector" in doc["description"]
    )


class TestClosedConnection:
    def test_a_server_close_before_any_page_fails_naming_the_closed_connection_not_dns(
        self, connector_output: MockConnectorOutput, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        import requests

        gib.raise_on(
            "imc_updated",
            requests.exceptions.ConnectionError(
                "('Connection aborted.', RemoteDisconnected('Remote end closed connection without response'))"
            ),
        )

        with failed_run(connector_output, IntegrationError) as info:
            _run(external_context=external_context)()

        assert "connection closed" in str(info) and "DNS" not in str(info), str(info)
        assert _ctx(external_context, CTX_SYNC_TOKEN) is None
