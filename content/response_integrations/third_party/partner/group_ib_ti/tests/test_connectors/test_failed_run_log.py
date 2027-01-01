"""A connector run that fails says why in the connector's log.

The platform shows a scheduled run's log rows only when the script returns a package, so a failed scheduled run
writes one ERROR row naming the problem and returns an empty package instead of raising. A Test run raises, as the
platform's Test dialog shows the failure itself, and never moves the stored position.
"""

from __future__ import annotations

import json
import sys

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_collection_connector, ti_imc_incidents_connector, ti_ioc_connector
from group_ib_ti.core import connector_common
from group_ib_ti.core.errors import CredentialsError, IntegrationError, ParameterError, safe_failure_text
from group_ib_ti.core.imc import CTX_SYNC_TOKEN

from ..common import failed_run
from ..core.product import MockGroupIBTI
from ..fixtures.generate import imc_incident, imc_page, token_of
from . import test_ti_collection_connector as collection_tests
from . import test_ti_imc_incidents_connector as imc_tests
from . import test_ti_ioc_connector as ioc_tests

# (label, the connector's main, its parameters, the route its first request goes to)
CONNECTORS = [
    ("collection", ti_collection_connector.main, collection_tests.PARAMS, "sequence_list"),
    ("ioc", ti_ioc_connector.main, ioc_tests.PARAMS, "sequence_list"),
    ("imc", ti_imc_incidents_connector.main, imc_tests.PARAMS, "imc_updated"),
]
IDS = [row[0] for row in CONNECTORS]
PLANTED = "planted-secret-0123456789"


def _run(main, params, context=None):
    return set_metadata(parameters=params, external_context=context or MockExternalContext())(main)


def _test_click(monkeypatch: pytest.MonkeyPatch) -> None:
    """The platform starts a Test run with ``False`` as the first argument (the SDK's ``is_test_run``)."""
    monkeypatch.setattr(sys, "argv", ["", "False", ""])


def _position_keys(context: MockExternalContext) -> list[str]:
    return sorted(context._rows)  # noqa: SLF001 - test-only peek at the mock store


def _serve_one(gib: MockGroupIBTI, label: str) -> None:
    if label == "collection":
        cursor = collection_tests.CURSOR
        gib.set_feed(
            collection_tests.COLLECTION, [collection_tests._page([collection_tests._account("a1", cursor + 1)])], cursor
        )
    elif label == "ioc":
        cursor = ioc_tests.CURSOR
        gib.set_feed(
            ioc_tests.COLLECTION,
            [ioc_tests._page([ioc_tests._net("a", cursor + 1, ip="198.51.100.1", score=95)])],
            cursor,
        )
    else:
        gib.set_imc_pages([imc_page([imc_incident(1)], token_of("one"))])


class TestAScheduledRunThatFails:
    @pytest.mark.parametrize(("label", "main", "params", "route"), CONNECTORS, ids=IDS)
    def test_refused_credentials_are_named_in_the_log_and_the_run_returns_no_alert(
        self, label, main, params, route, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail(route, 403)
        context = MockExternalContext()

        with failed_run(connector_output, CredentialsError, match="rejected the credentials") as failure:
            _run(main, params, context)()

        assert "HTTP 403" in failure.text
        assert _position_keys(context) == []  # nothing stored: the next run starts where this one did

    @pytest.mark.parametrize(("label", "main", "params", "route"), CONNECTORS, ids=IDS)
    def test_a_failure_the_code_does_not_know_is_named_by_its_class_only(
        self, label, main, params, route, monkeypatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # An exception nobody classified may carry anything in its text - a URL with a token, a record value.
        def boom(*_args, **_kwargs):
            raise RuntimeError("https://user:{}@tap.example.invalid/api/v2".format(PLANTED))

        monkeypatch.setattr("group_ib_ti.core.utils_manager.GIBConnector.__init__", boom)

        with failed_run(connector_output, RuntimeError) as failure:
            _run(main, params)()

        assert PLANTED not in "\n".join(failure.log_rows) and PLANTED not in failure.debug_output
        assert "RuntimeError" in failure.row

    def test_a_parameter_the_run_cannot_use_is_quoted_as_written(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        with failed_run(connector_output, ParameterError, match="not one this connector polls") as failure:
            _run(ti_collection_connector.main, {**collection_tests.PARAMS, "Collection": "no/such"})()

        assert failure.is_a(ValueError)  # a ParameterError is a ValueError


class TestATestRun:
    @pytest.mark.parametrize(("label", "main", "params", "route"), CONNECTORS, ids=IDS)
    def test_a_failure_is_raised_for_the_test_dialog_and_logged_too(
        self, label, main, params, route, monkeypatch, caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        _test_click(monkeypatch)
        gib.fail(route, 403)

        with caplog.at_level("ERROR"), pytest.raises(CredentialsError, match="rejected the credentials"):
            _run(main, params)()

        assert "CredentialsError: " in caplog.text and "Traceback" not in caplog.text

    @pytest.mark.parametrize(("label", "main", "params", "route"), CONNECTORS, ids=IDS)
    def test_the_alerts_are_shown_and_the_stored_position_does_not_move(
        self, label, main, params, route, monkeypatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        _test_click(monkeypatch)
        _serve_one(gib, label)
        context = MockExternalContext()

        _run(main, params, context)()

        assert len(connector_output.results.json_output.alerts) == 1
        assert _position_keys(context) == []  # the next scheduled run reads the same records again

    def test_a_scheduled_run_after_a_test_run_delivers_the_same_records(
        self, monkeypatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        _serve_one(gib, "collection")
        _test_click(monkeypatch)
        _run(ti_collection_connector.main, collection_tests.PARAMS, context)()
        connector_output.flush()
        monkeypatch.setattr(sys, "argv", ["", "True", ""])
        _serve_one(gib, "collection")  # the mock serves a page once

        _run(ti_collection_connector.main, collection_tests.PARAMS, context)()

        assert [a.ticket_id for a in connector_output.results.json_output.alerts] == ["a1"]
        assert [v for k, v in context._rows.items() if k.endswith("timestamp")] == [  # noqa: SLF001
            json.dumps(collection_tests.CURSOR + 1)
        ]

    def test_a_rejected_token_is_not_dropped_by_a_test_run(
        self, monkeypatch, caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        context = MockExternalContext()
        gib.set_imc_pages([imc_page([imc_incident(1)], token_of("one"))])
        _run(ti_imc_incidents_connector.main, imc_tests.PARAMS, context)()  # a scheduled run stores a token
        stored = imc_tests._ctx(context, CTX_SYNC_TOKEN)
        connector_output.flush()
        _test_click(monkeypatch)
        gib._route_calls["imc_updated"] = 0  # noqa: SLF001 - the fault counts calls from the scheduled run on
        gib.fail("imc_updated", 400, {"code": 3, "message": "decode sync token: invalid token"}, times=1)
        gib.set_imc_pages([imc_page([imc_incident(2)], token_of("two"))])

        with caplog.at_level("WARNING"):
            _run(ti_imc_incidents_connector.main, imc_tests.PARAMS, context)()

        assert "InvalidCursorException" in caplog.text  # the token was rejected and the run re-synchronised
        assert imc_tests._ctx(context, CTX_SYNC_TOKEN) == stored


class TestAFailureAfterThePositionWasSaved:
    def test_the_row_says_the_position_moved_and_the_failure_is_raised(
        self, monkeypatch, caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The package cannot be written a second time, so this one failure still leaves the script as an exception.
        _serve_one(gib, "collection")

        calls = []

        def refuse(*_args, **_kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise OSError("stdout is gone")

        monkeypatch.setattr("soar_sdk.SiemplifyConnectors.SiemplifyConnectorExecution.return_package", refuse)

        with caplog.at_level("ERROR"), pytest.raises(OSError, match="stdout is gone"):
            _run(ti_collection_connector.main, collection_tests.PARAMS)()

        assert connector_common.POSITION_SAVED_TAIL in caplog.text
        assert len(calls) == 1  # a second package would put two JSON objects on stdout


class TestThePositionAndThePackage:
    def test_a_position_that_cannot_be_stored_is_named_and_nothing_is_delivered(
        self, monkeypatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        _serve_one(gib, "collection")

        def broken(*_args, **_kwargs):
            raise Exception("Failed saving timestamps to db, ERROR: {}".format(PLANTED))  # noqa: TRY002 - the SDK's

        monkeypatch.setattr("soar_sdk.SiemplifyConnectors.SiemplifyConnectorExecution.save_timestamp", broken)

        with failed_run(connector_output, match="could not be stored") as failure:
            _run(ti_collection_connector.main, collection_tests.PARAMS)()

        assert connector_common.POSITION_SAVED_TAIL not in failure.text
        assert PLANTED not in "\n".join(failure.log_rows)

    def test_alerts_that_cannot_be_written_stop_the_run_before_the_position_moves(
        self, monkeypatch, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The package is JSON: a value json cannot write must be found while the position can still stay.
        _serve_one(gib, "collection")
        context = MockExternalContext()
        real = ti_collection_connector.build_alerts

        def with_a_set(*args, **kwargs):
            alerts = real(*args, **kwargs)
            alerts[0].events[0]["unwritable"] = {1, 2}
            return alerts

        monkeypatch.setattr(ti_collection_connector, "build_alerts", with_a_set)

        with failed_run(connector_output):
            _run(ti_collection_connector.main, collection_tests.PARAMS, context)()

        assert _position_keys(context) == []


class TestWhatTheOperatorIsTold:
    @pytest.mark.parametrize(
        ("main", "params", "name"),
        [
            (ti_collection_connector.main, collection_tests.PARAMS, "Max records per run"),
            (ti_ioc_connector.main, ioc_tests.PARAMS, "Max records per run"),
            (ti_imc_incidents_connector.main, imc_tests.PARAMS, "Max incidents per run"),
        ],
        ids=IDS,
    )
    def test_a_number_parameter_that_is_not_a_number_is_named(
        self, main, params, name, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        with failed_run(connector_output, ParameterError, match=name + " must be a whole number") as failure:
            _run(main, {**params, name: "abc"})()

        assert "abc" not in failure.text  # the parameter is named, its value is not repeated

    @pytest.mark.parametrize(("label", "main", "params", "route"), CONNECTORS[:2], ids=IDS[:2])
    def test_a_start_date_the_library_cannot_read_is_named(
        self, label, main, params, route, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        with failed_run(connector_output, ParameterError, match="^Start date: "):
            _run(main, {**params, "Start date": "18.10.2026"})()

    @pytest.mark.parametrize(("label", "main", "params", "route"), CONNECTORS, ids=IDS)
    def test_a_missing_api_key_is_named(
        self, label, main, params, route, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        with failed_run(connector_output, ParameterError, match="API key not set"):
            _run(main, {**params, "API key": ""})()

    @pytest.mark.parametrize(("label", "main", "params", "route"), CONNECTORS[:2], ids=IDS[:2])
    def test_a_404_on_the_first_request_names_the_api_url(
        self, label, main, params, route, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail(route, 404)

        with failed_run(connector_output, IntegrationError, match="HTTP 404") as failure:
            _run(main, params)()

        assert "API URL" in failure.text


class TestTheTextOfAFailure:
    def test_only_texts_the_integration_wrote_are_shown(self) -> None:
        assert safe_failure_text(IntegrationError("Group-IB API unavailable (HTTP 503)")) == (
            "Group-IB API unavailable (HTTP 503)"
        )
        assert safe_failure_text(ParameterError("Max records per run must be at least 1, got 0")) == (
            "Max records per run must be at least 1, got 0"
        )
        for unknown in (ValueError(PLANTED), KeyError(PLANTED), json.JSONDecodeError(PLANTED, PLANTED, 0)):
            text = safe_failure_text(unknown)
            assert PLANTED not in text and text

    def test_an_unclassified_failure_says_where_it_was_raised(self) -> None:
        def somewhere():
            raise RuntimeError(PLANTED)

        try:
            somewhere()
        except RuntimeError as exc:
            text = safe_failure_text(exc)

        assert "raised in test_failed_run_log.py" in text and "somewhere" in text and PLANTED not in text
