"""Every entry point against every server failure class.

401/403 -> clear credentials message; 429/5xx -> clean stop; a body of the wrong shape -> named
by type and keys. Actions end FAILED with the message (no traceback into run history); connectors
keep the portions they consumed, save their cursor and log the class; a failure on the very first
call (sequence_list) ends the run with one ERROR row naming it and no alert.
"""

from __future__ import annotations

import json

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockActionOutput, MockConnectorOutput
from integration_testing.set_meta import set_metadata
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import (
    attach_report_pdf,
    enrich_ioc,
    get_imc_incident,
    get_report,
    get_risk_score,
    get_whois,
    list_imc_incident_matches,
    ping,
    resolve_imc_matches,
    search_compromised_email,
    search_cve,
    search_ti,
)
from group_ib_ti.connectors import ti_collection_connector, ti_imc_incidents_connector, ti_ioc_connector
from group_ib_ti.core.errors import ApiUnavailableError, CredentialsError, IntegrationError, UnexpectedResponseError

from ..common import CONFIG_PATH, EntityType, failed_run
from ..core.product import TI_FIXTURES, MockGroupIBTI, load_fixture
from ..fixtures.generate import IMC_INCIDENT_IDS, IMC_POINTERS, REPORT_IDS, account_group, imc_incident, uuid_of
from ..test_connectors.test_ti_collection_connector import PARAMS as COLLECTION_PARAMS
from ..test_connectors.test_ti_ioc_connector import PARAMS as IOC_PARAMS

# The canonical "not JSON" body: quotes, parens, slashes and an `=` to tempt a lazy parser, and a
# face that must never show up in a result message or a log line. See tests/fixtures/ti/INDEX.md.
PENGUIN = (TI_FIXTURES / "not_json_penguin.txt").read_text(encoding="utf-8")

# (label, status, body, phrase expected in the message, error class for connectors)
FAULTS = [
    ("401", 401, {"code": 1, "message": "Unauthorized"}, "rejected the credentials", CredentialsError),
    ("403", 403, {"code": 1, "message": "Forbidden"}, "rejected the credentials", CredentialsError),
    ("429", 429, {"code": 9, "message": "Too many requests"}, "unavailable (HTTP 429)", ApiUnavailableError),
    ("503", 503, "<html>bad gateway</html>", "unavailable (HTTP 503)", ApiUnavailableError),
    # Shape faults: the message names the route, the shape it got and what it expected ("instead of").
    # A string body never decodes as JSON, so ciaops reports it first ("not JSON").
    ("null body", 200, None, "instead of", UnexpectedResponseError),
    ("list body", 200, [], "instead of", UnexpectedResponseError),
    ("string body", 200, PENGUIN, "not JSON", UnexpectedResponseError),
    ("items missing", 200, {"count": 0, "seqUpdate": 1}, "instead of", UnexpectedResponseError),
    # A 200 without a body, and a 204. ciaops 3.4.0 reads both as "nothing" on /search
    # (`global_search` -> []) and as "no such record" on a by-id read (`EmptyRecordError`, a NotFoundException): a
    # server hiccup must stay a visible failure, never "not found".
    ("empty body", 200, "", "not JSON", UnexpectedResponseError),
    ("204", 204, "", "Unexpected HTTP status code: 204", IntegrationError),
]
FAULT_IDS = [f[0] for f in FAULTS]

ACTIONS = [
    ("ping", ping, "granted_collections", {}, [], "granted_collections"),
    # Get WHOIS over utils/graph; Search TI = /search, then one pull per collection it named.
    ("get-whois", get_whois, "graph", {}, [create_entity("198.51.100.1", EntityType.ADDRESS)], "graph"),
    # Search TI = the grant read (it proves the key and the URL), then one pull per target collection;
    # /search only with `Also ask global search` on, after the pulls.
    (
        "search-ti-grants",
        search_ti,
        "granted_collections",
        {},
        [create_entity("a" * 64, EntityType.FILEHASH)],
        "granted_collections",
    ),
    (
        "search-ti",
        search_ti,
        "search",
        {"Also ask global search": "true"},
        [create_entity("a" * 64, EntityType.FILEHASH)],
        "search",
    ),
    ("search-ti-updated", search_ti, "updated", {}, [create_entity("a" * 64, EntityType.FILEHASH)], "updated"),
    # The enrichment actions - an IoC lookup (ioc/primary/updated), scoring alone, /search for e-mail.
    ("enrich-ioc", enrich_ioc, "updated", {}, [create_entity("198.51.100.2", EntityType.ADDRESS)], "updated"),
    ("get-risk-score", get_risk_score, "scoring", {}, [create_entity("198.51.100.2", EntityType.ADDRESS)], "scoring"),
    (
        "search-compromised-email",
        search_compromised_email,
        "search",
        {},
        [create_entity("user-1@example.invalid", EntityType.USER)],
        "search",
    ),
    # The compromised pull after /search succeeded: the path that tolerates a per-collection 403 must
    # still end FAILED on every other fault.
    (
        "search-compromised-email-updated",
        search_compromised_email,
        "updated",
        {},
        [create_entity("user-1@example.invalid", EntityType.USER)],
        "updated",
    ),
    ("search-cve", search_cve, "updated", {}, [create_entity("CVE-2026-0001", EntityType.CVE)], "updated"),
    # One record by id (the by-id route), then - Attach Report PDF - one PDF download, no entities. The
    # attach rows fault the record read first (the record is read before the
    # PDF); the "-pdf" / "-file" rows fault the download route after the record was found.
    (
        "get-report",
        get_report,
        "by_id",
        {"Report collection": "apt/threat", "Report ID": REPORT_IDS["apt/threat"]},
        [],
        "by_id",
    ),
    (
        "attach-report-pdf",
        attach_report_pdf,
        "by_id",
        {"Report collection": "apt/threat", "Report ID": REPORT_IDS["apt/threat"]},
        [],
        "by_id",
    ),
    (
        "attach-report-pdf-pdf",
        attach_report_pdf,
        "threat_pdf",
        {"Report collection": "apt/threat", "Report ID": REPORT_IDS["apt/threat"]},
        [],
        "threat_pdf",
    ),
    (
        "attach-report-pdf-analytic",
        attach_report_pdf,
        "by_id",
        {"Report collection": "hi/analytic", "Report ID": REPORT_IDS["hi/analytic"]},
        [],
        "by_id",
    ),
    (
        "attach-report-pdf-analytic-file",
        attach_report_pdf,
        "analytic_pdf",
        {"Report collection": "hi/analytic", "Report ID": REPORT_IDS["hi/analytic"]},
        [],
        "analytic_pdf",
    ),
    # IMC: the incident read (`imc_by_id`), the nothing-matching probe an unknown id triggers (`imc_updated`),
    # the match walk (`imc_matches`) and the by-id resolution of a pointer (`by_id`).
    ("get-imc-incident", get_imc_incident, "imc_by_id", {"Incident ID": IMC_INCIDENT_IDS[1]}, [], "imc_by_id"),
    (
        "get-imc-incident-probe",
        get_imc_incident,
        "imc_updated",
        {"Incident ID": uuid_of("matrix-unknown")},
        [],
        "imc_updated",
    ),
    ("list-imc-matches", list_imc_incident_matches, "imc_by_id", {"Incident ID": IMC_INCIDENT_IDS[1]}, [], "imc_by_id"),
    (
        "list-imc-matches-walk",
        list_imc_incident_matches,
        "imc_matches",
        {"Incident ID": IMC_INCIDENT_IDS[1]},
        [],
        "imc_matches",
    ),
    ("resolve-imc-matches", resolve_imc_matches, "imc_by_id", {"Incident ID": IMC_INCIDENT_IDS[1]}, [], "imc_by_id"),
    (
        "resolve-imc-matches-walk",
        resolve_imc_matches,
        "imc_matches",
        {"Incident ID": IMC_INCIDENT_IDS[1]},
        [],
        "imc_matches",
    ),
    ("resolve-imc-matches-record", resolve_imc_matches, "by_id", {"Incident ID": IMC_INCIDENT_IDS[1]}, [], "by_id"),
]
# The attach rows that fault the download need the record found first.
ARMED_RECORDS = {
    "attach-report-pdf-pdf": ("apt/threat", "report_apt_threat.json"),
    "attach-report-pdf-analytic-file": ("hi/analytic", "report_hi_analytic.json"),
}
# The IMC rows that fault a later step need the incident (and its matches) found first.
ARMED_INCIDENTS = {"list-imc-matches-walk", "resolve-imc-matches-walk", "resolve-imc-matches-record"}
# A fault whose message differs from the generic one on a given entry point.
PHRASES = {
    # All of the e-mail's collections not granted: no verdict at all -> FAILED naming the grant, not the key.
    ("search-compromised-email-updated", "403"): "not granted",
    # Every collection on the list refused -> FAILED with the fixed licence message, never
    # "not found in 0 collections searched".
    ("search-ti-updated", "403"): "no collection on the list is available to this account",
    # A 5xx on the one collection /search named is that collection's note (the SDK's retries are spent);
    # with nothing found the entity is pending and a single-entity run ends FAILED naming the class.
    ("search-compromised-email-updated", "503"): "did not answer (HTTP 503",
    ("search-ti-updated", "503"): "did not answer (HTTP 503",
    # Get Risk Score with one entity: every scoring request refused and nothing proved the key ->
    # FAILED naming key, grant and API URL as the possible causes.
    ("get-risk-score", "403"): "every scoring request",
    # The PDF routes answer bytes, not JSON: a 200 body that does not start with %PDF- is "not a PDF" whatever
    # it is (null, a list, an envelope, the penguin) - the body itself is never repeated.
    # A 403 on a PDF route after the record on the same collection answered 200: the key and the collection grant
    # are proven, so the message names the PDF entitlement, not the credentials.
    ("attach-report-pdf-pdf", "403"): "entitlement",
    ("attach-report-pdf-analytic-file", "403"): "entitlement",
    ("attach-report-pdf-pdf", "null body"): "not a PDF",
    ("attach-report-pdf-pdf", "list body"): "not a PDF",
    ("attach-report-pdf-pdf", "items missing"): "not a PDF",
    ("attach-report-pdf-pdf", "string body"): "not a PDF",
    ("attach-report-pdf-analytic-file", "null body"): "not a PDF",
    ("attach-report-pdf-analytic-file", "list body"): "not a PDF",
    ("attach-report-pdf-analytic-file", "items missing"): "not a PDF",
    ("attach-report-pdf-analytic-file", "string body"): "not a PDF",
    ("attach-report-pdf-pdf", "empty body"): "not a PDF",
    ("attach-report-pdf-analytic-file", "empty body"): "not a PDF",
    # The record route answering no body is named as such - never "no such report".
    ("get-report", "empty body"): "answered without a body (HTTP 200)",
    ("get-report", "204"): "answered without a body (HTTP 204)",
    ("attach-report-pdf", "empty body"): "answered without a body (HTTP 200)",
    ("attach-report-pdf", "204"): "answered without a body (HTTP 204)",
    ("attach-report-pdf-analytic", "empty body"): "answered without a body (HTTP 200)",
    ("attach-report-pdf-analytic", "204"): "answered without a body (HTTP 204)",
    # IMC: a 403 on a resolution route is checked against the grant list; when the list names the collection and
    # no record of it was read, the run ends FAILED saying so (never "not granted", never "nothing found").
    # A 5xx on a route is that lookup's failure; with every lookup failed the run ends FAILED naming the class.
    # The same per-collection rule on the match walk.
    ("resolve-imc-matches-record", "403"): "HTTP 403 although",
    ("resolve-imc-matches-record", "503"): "HTTP 503",
    ("resolve-imc-matches-walk", "503"): "did not answer (HTTP 503",
    ("list-imc-matches-walk", "503"): "did not answer (HTTP 503",
    # The incident page's own shape rule names the renamed key.
    ("get-imc-incident-probe", "items missing"): "'incidents' list",
}

# Shapes that a given route legitimately answers with - the matrix must not flag those.
LEGITIMATE = {
    ("search", "null body"),  # the documented no-hit answer
    ("search", "list body"),  # an empty hit list
    # An account with no grants. Search TI reads an empty list as unreadable (it names nothing), and the run
    # goes on - the targets answer here; with every target refused it ends FAILED (test_search_ti_failures.py).
    ("granted_collections", "list body"),
    # Not legitimate on `graph`: an unknown IP answers every WHOIS key (empty) and an unknown domain a 404,
    # so an object with none of the keys is a renamed key - FAILED, the earlier GIB_TI_whois_* verdict kept.
}
# Faults an entry point deliberately survives: the run completes and the result says so. (A scoring
# 403 is tolerated only when another scoring route answered 200 in the same run - with one entity
# nothing proves the key, so the matrix expects FAILED; see test_get_risk_score.)
TOLERATED: set[tuple[str, str]] = set()
# What Search TI survives by design - the run completes. A grant list that cannot be read (5xx, a
# body that is not a list) only stops the 403 classification: the target pulls go on and prove the key themselves. A 5xx
# on the optional /search is a note on the entity. (A 401 / 403 / 429 on either still fails the run.)
SURVIVED: set[tuple[str, str]] = {
    ("search-ti-grants", "503"),
    ("search-ti-grants", "null body"),
    ("search-ti-grants", "string body"),
    ("search-ti-grants", "items missing"),
    ("search-ti", "503"),
    ("search-ti-grants", "empty body"),  # An unreadable grant list, as the penguin is
}


def _run_action(module, params, entities):
    set_metadata(integration_config_file_path=CONFIG_PATH, parameters=params, entities=entities)(module.main)()


@pytest.mark.parametrize("fault", FAULTS, ids=FAULT_IDS)
@pytest.mark.parametrize("action", ACTIONS, ids=[a[0] for a in ACTIONS])
def test_actions_end_failed_with_a_clear_message(
    action, fault, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    label, module, route, params, entities, _ = action
    fault_label, status, body, phrase, _ = fault
    if (route, fault_label) in LEGITIMATE:
        pytest.skip("that body is a documented answer on this route")
    if label.startswith("search-ti"):
        gib.set_search_result("a" * 64, load_fixture("search_200_hash.json"))
    if label.startswith("search-compromised-email"):
        gib.set_search_result(
            "email:user-1@example.invalid", load_fixture("search_200_email.json")
        )  # pulls follow the email: form's /search, not the plain one
    if label in ARMED_RECORDS:
        collection, fixture = ARMED_RECORDS[label]
        gib.set_record(collection, params["Report ID"], load_fixture(fixture))
    if label in ARMED_INCIDENTS:
        gib.set_incident(imc_incident(1))
        gib.set_imc_matches(
            IMC_INCIDENT_IDS[1], "compromised-accounts", [load_fixture("imc_matches_compromisedAccount_page1.json")]
        )
        gib.set_imc_matches(IMC_INCIDENT_IDS[1], "breached-db", [load_fixture("imc_matches_breachedDb_page1.json")])
        for n, pointer in enumerate(IMC_POINTERS["compromisedAccount"], start=1):
            gib.set_record("compromised/account_group", pointer, account_group(n))
    phrase = PHRASES.get((label, fault_label), phrase)
    gib.fail(route, status, body)

    _run_action(module, params, entities)  # must not raise

    results = action_output.results
    if (label, fault_label) in SURVIVED:
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, (label, fault_label, results.output_message)
        assert "Traceback" not in results.output_message and "o_o" not in json.dumps(results.json_output.json_result)
        return
    if (route, fault_label) in TOLERATED:
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, label
        (item,) = results.json_output.json_result["entities"]
        assert item["score"] is None and f"HTTP {status}" in item["score_note"] and "not granted" in item["score_note"]
        assert "Traceback" not in results.output_message
        return
    assert results.execution_state.value == EXECUTION_STATE_FAILED, label
    assert phrase in results.output_message, (label, fault_label, results.output_message)
    assert "Traceback" not in results.output_message
    # Run history belongs to an action: no connector wording (saved cursor, connector log).
    assert "saved cursor" not in results.output_message and "connector log" not in results.output_message, (
        label,
        fault_label,
    )
    if fault_label == "string body":
        assert "o_o" not in results.output_message  # the penguin never escapes into run history


class TestCollectionConnector:
    @pytest.mark.parametrize("fault", FAULTS, ids=FAULT_IDS)
    def test_failure_on_the_first_call_is_a_clean_error(
        self, fault, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        fault_label, status, body, phrase, error_cls = fault
        if ("sequence_list", fault_label) in LEGITIMATE:
            pytest.skip("that body is a documented answer on this route")
        gib.fail("sequence_list", status, body)

        with failed_run(connector_output, IntegrationError) as info:
            set_metadata(parameters=COLLECTION_PARAMS)(ti_collection_connector.main)()

        assert info.is_a(error_cls)
        assert phrase in str(info)

    @pytest.mark.parametrize("fault", FAULTS, ids=FAULT_IDS)
    def test_failure_mid_run_keeps_the_consumed_portions_and_their_cursor(
        self, fault, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from ..test_connectors.test_ti_collection_connector import COLLECTION, CURSOR, _account, _page

        fault_label, status, body, phrase, error_cls = fault
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1)]), _page([_account("a2", CURSOR + 2)])], CURSOR)
        gib.fail("updated", status, body, after=1)  # page 1 arrives, page 2 fails
        external_context = MockExternalContext()
        run = set_metadata(parameters=COLLECTION_PARAMS, external_context=external_context)(
            ti_collection_connector.main
        )

        if error_cls is CredentialsError:
            # A credentials failure repeats every cycle: the run must fail, even mid-run.
            with failed_run(connector_output, CredentialsError):
                run()
            return
        with caplog.at_level("ERROR"):
            run()

        alerts = connector_output.results.json_output.alerts
        assert [a.ticket_id for a in alerts] == ["a1"]
        assert [v for k, v in external_context._rows.items() if k.endswith("timestamp")] == [json.dumps(CURSOR + 1)]  # noqa: SLF001
        assert error_cls.__name__ in caplog.text and phrase in caplog.text
        assert "Traceback" not in caplog.text

    @pytest.mark.parametrize("fault", FAULTS, ids=FAULT_IDS)
    def test_failure_with_nothing_consumed_fails_the_run_instead_of_ending_green(
        self, fault, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from ..test_connectors.test_ti_collection_connector import COLLECTION, CURSOR

        fault_label, status, body, phrase, error_cls = fault
        gib.set_feed(COLLECTION, [], CURSOR)
        gib.fail("updated", status, body)  # the very first page fails (e.g. a revoked grant)

        with failed_run(connector_output, IntegrationError) as info:
            set_metadata(parameters=COLLECTION_PARAMS)(ti_collection_connector.main)()

        assert info.is_a(error_cls) and phrase in str(info)

    def test_an_echoed_cursor_on_the_first_page_fails_the_run_and_saves_nothing(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # Fault catalogue: a cursor echoed unchanged on a non-empty page.
        from ..test_connectors.test_ti_collection_connector import COLLECTION, CURSOR, _account, _page

        gib.set_feed(COLLECTION, [{**_page([_account("a1", CURSOR + 1)]), "seqUpdate": CURSOR}], CURSOR)
        external_context = MockExternalContext()
        with failed_run(connector_output, UnexpectedResponseError) as info:
            set_metadata(parameters=COLLECTION_PARAMS, external_context=external_context)(
                ti_collection_connector.main
            )()
        assert "does not advance" in str(info)
        assert not [k for k in external_context._rows if k.endswith("timestamp")]  # noqa: SLF001

    def test_an_echoed_cursor_mid_run_keeps_the_consumed_portions(
        self, caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from ..test_connectors.test_ti_collection_connector import COLLECTION, CURSOR, _account, _page

        echoed = {**_page([_account("a2", CURSOR + 2)]), "seqUpdate": CURSOR}  # page 2 answers the cursor it was sent
        gib.set_feed(COLLECTION, [_page([_account("a1", CURSOR + 1)]), echoed], CURSOR)
        external_context = MockExternalContext()
        with caplog.at_level("ERROR"):
            set_metadata(parameters=COLLECTION_PARAMS, external_context=external_context)(
                ti_collection_connector.main
            )()
        assert [a.ticket_id for a in connector_output.results.json_output.alerts] == ["a1"]
        assert [v for k, v in external_context._rows.items() if k.endswith("timestamp")] == [json.dumps(CURSOR + 1)]  # noqa: SLF001
        assert "UnexpectedResponseError" in caplog.text


class TestIoCConnector:
    @pytest.mark.parametrize("fault", FAULTS, ids=FAULT_IDS)
    def test_failure_mid_run_keeps_the_consumed_portions(
        self, fault, caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from ..test_connectors.test_ti_ioc_connector import COLLECTION, CURSOR, _net, _page

        fault_label, status, body, phrase, error_cls = fault
        pages = [
            _page([_net("a", CURSOR + 1, ip="198.51.100.1", score=95)]),
            _page([_net("b", CURSOR + 2, ip="198.51.100.2", score=95)]),
        ]
        gib.set_feed(COLLECTION, pages, CURSOR)
        gib.fail("updated", status, body, after=1)
        external_context = MockExternalContext()
        run = set_metadata(parameters=IOC_PARAMS, external_context=external_context)(ti_ioc_connector.main)
        if error_cls is CredentialsError:
            with failed_run(connector_output, CredentialsError):
                run()
            return

        with caplog.at_level("ERROR"):
            run()

        alerts = connector_output.results.json_output.alerts
        assert len(alerts) == 1 and alerts[0].display_id.endswith(str(CURSOR + 1))
        assert [v for k, v in external_context._rows.items() if k.endswith("timestamp")] == [json.dumps(CURSOR + 1)]  # noqa: SLF001
        assert error_cls.__name__ in caplog.text

    def test_an_echoed_cursor_fails_the_run_and_saves_nothing(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from ..test_connectors.test_ti_ioc_connector import COLLECTION, CURSOR, _net, _page

        gib.set_feed(
            COLLECTION, [{**_page([_net("a", CURSOR + 1, ip="198.51.100.1", score=95)]), "seqUpdate": CURSOR}], CURSOR
        )
        external_context = MockExternalContext()
        with failed_run(connector_output, UnexpectedResponseError):
            set_metadata(parameters=IOC_PARAMS, external_context=external_context)(ti_ioc_connector.main)()
        assert not [k for k in external_context._rows if k.endswith("timestamp")]  # noqa: SLF001


class TestImcConnector:
    """the IMC incidents connector against every fault on `imc/incidents/updated`."""

    @pytest.mark.parametrize("fault", FAULTS, ids=FAULT_IDS)
    def test_failure_on_the_first_page_is_a_clean_error(
        self, fault, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from ..test_connectors.test_ti_imc_incidents_connector import PARAMS as IMC_PARAMS

        fault_label, status, body, phrase, error_cls = fault
        gib.fail("imc_updated", status, body)

        with failed_run(connector_output, IntegrationError) as info:
            set_metadata(parameters=IMC_PARAMS)(ti_imc_incidents_connector.main)()

        assert info.is_a(error_cls)
        assert phrase in str(info) or (fault_label == "items missing" and "'incidents' list" in str(info))
        assert "Traceback" not in str(info)

    @pytest.mark.parametrize("fault", FAULTS, ids=FAULT_IDS)
    def test_failure_mid_run_keeps_the_consumed_pages_and_their_token(
        self, fault, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        from group_ib_ti.core.imc import CTX_SYNC_TOKEN

        from ..fixtures.generate import token_of
        from ..test_connectors.test_ti_imc_incidents_connector import PARAMS as IMC_PARAMS
        from ..test_connectors.test_ti_imc_incidents_connector import _ctx, _many

        fault_label, status, body, phrase, error_cls = fault
        gib.set_imc_pages([_many(100, token_of("m1")), _many(100, token_of("m2"), first=3000)])
        gib.fail("imc_updated", status, body, after=1)  # page 1 arrives, page 2 fails
        external_context = MockExternalContext()
        run = set_metadata(
            parameters={**IMC_PARAMS, "Max incidents per run": "300"}, external_context=external_context
        )(ti_imc_incidents_connector.main)

        if error_cls is CredentialsError:
            with failed_run(connector_output, CredentialsError):
                run()
            return
        with caplog.at_level("ERROR"):
            run()

        assert len(connector_output.results.json_output.alerts) == 100
        assert json.loads(_ctx(external_context, CTX_SYNC_TOKEN)) == token_of("m1")
        assert error_cls.__name__ in caplog.text and "Traceback" not in caplog.text
        assert token_of("m1") not in caplog.text and token_of("m2") not in caplog.text


def test_schema_drift_is_logged_as_a_warning_not_an_error(
    caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
) -> None:
    from ..test_connectors.test_ti_collection_connector import COLLECTION, CURSOR, _account, _page

    record = _account("a1", CURSOR + 1)
    record["brandNewField"] = 1
    del record["service"]
    gib.set_feed(COLLECTION, [_page([record])], CURSOR)

    with caplog.at_level("WARNING"):
        set_metadata(parameters=COLLECTION_PARAMS)(ti_collection_connector.main)()

    assert "Schema drift on compromised/account_group" in caplog.text
    assert "brandNewField" in caplog.text and "service" in caplog.text
    assert len(connector_output.results.json_output.alerts) == 1  # the run still delivers


@pytest.mark.parametrize(
    "collection", sorted(__import__("group_ib_ti.core.case_feeds", fromlist=["CASE_COLLECTIONS"]).CASE_COLLECTIONS)
)
def test_a_documented_record_raises_no_drift_warning(
    collection, caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
) -> None:
    slug = collection.replace("/", "_")
    page = load_fixture(f"updated_{slug}_page.json")
    gib.set_feed(collection, [page], load_fixture(f"sequence_list_{slug}.json")["list"][collection])

    with caplog.at_level("WARNING"):
        set_metadata(parameters={**COLLECTION_PARAMS, "Report collection": collection})(ti_collection_connector.main)()

    assert "Schema drift" not in caplog.text, caplog.text


@pytest.mark.parametrize(
    ("ioc_type", "page"), [("network", "ioc_primary_network_page.json"), ("file", "ioc_primary_file_page.json")]
)
def test_documented_ioc_records_raise_no_drift_warning(
    ioc_type, page, caplog, connector_output: MockConnectorOutput, gib: MockGroupIBTI
) -> None:
    gib.set_feed(
        "ioc/primary", [load_fixture(page)], load_fixture("sequence_list_ioc_primary.json")["list"]["ioc/primary"]
    )

    with caplog.at_level("WARNING"):
        set_metadata(parameters={**IOC_PARAMS, "IoC type": ioc_type})(ti_ioc_connector.main)()

    assert "Schema drift" not in caplog.text, caplog.text
