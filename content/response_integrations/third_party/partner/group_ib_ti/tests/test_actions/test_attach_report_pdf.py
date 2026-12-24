"""Attach Report PDF: the report's PDF as a case attachment.

apt/threat and hi/threat ids go to ``common/threat/<id>/pdf``; an hi/analytic id is first read by id, its
``file.name`` ("/<id>/file/<hash>") then downloaded. The body must start with ``%PDF-`` (the live
Content-Type is application/pdf on one route and application/octet-stream on the other), must fit the cap,
and - for hi/analytic - must hash to ``file.hash``. The PDF never reaches a log line or a message.
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest
import requests
import yaml
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import attach_report_pdf
from group_ib_ti.core.report import ATTACH_KEYS, PDF_COLLECTIONS

from ..common import INTEGRATION_PATH, result_example
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession
from ..fixtures.generate import REPORT_IDS
from .enrich_helpers import run

BODIES = load_fixture("report_pdf_bodies.json")
PDF = BODIES["pdf"]
PDF_SHA256 = BODIES["sha256"]
ANALYTIC = REPORT_IDS["hi/analytic"]


def params(collection: str = "apt/threat", report_id: str | None = None, cap: str | None = None) -> dict:
    out = {"Report collection": collection, "Report ID": REPORT_IDS[collection] if report_id is None else report_id}
    if cap is not None:
        out["Max PDF Size MB"] = cap
    return out


def paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


def result(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


def arm(gib: MockGroupIBTI, collection: str, body: str = PDF) -> None:
    """Serve the fixture record by id and ``body`` on that collection's PDF route."""
    gib.set_record(collection, REPORT_IDS[collection], load_fixture(f"report_{collection.replace('/', '_')}.json"))
    if collection == "hi/analytic":
        gib.set_analytic_pdf(BODIES["analytic_file_name"], body)
    else:
        gib.set_threat_pdf(REPORT_IDS[collection], body)


class TestAttachReportPdf:
    @pytest.mark.parametrize("collection", ["apt/threat", "hi/threat"])
    def test_a_threat_report_pdf_is_attached_from_the_common_route(
        self,
        collection: str,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        arm(gib, collection)

        run(attach_report_pdf, [], params(collection))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        # The record first (it proves the id exists in the named collection and names the attachment), then the
        # one download: common/threat/<id>/pdf serves both collections.
        assert paths(gib_session) == [
            f"/api/v2/{collection}/{REPORT_IDS[collection]}",
            f"/api/v2/common/threat/{REPORT_IDS[collection]}/pdf",
        ]
        out = result(action_output)
        assert set(out) == ATTACH_KEYS, set(out)
        assert out["collection"] == collection and out["id"] == REPORT_IDS[collection]
        assert out["found"] is True and out["attached"] is True
        assert (
            out["size_bytes"] == len(PDF.encode())
            and out["sha256"] == PDF_SHA256
            and out["filename"] == f"{REPORT_IDS[collection]}.pdf"
        )
        ((title, filename, size, digest),) = platform.attachments
        assert filename == f"{REPORT_IDS[collection]}.pdf" and size == len(PDF.encode()) and digest == PDF_SHA256
        assert REPORT_IDS[collection] in title and "campaign report" in title  # the record's title names the attachment
        assert "attached" in results.output_message and str(len(PDF.encode())) in results.output_message

    def test_a_found_report_without_a_pdf_is_found_but_not_attached(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # A report that exists but has no PDF (or none generated yet) answers
        # 404 on the PDF route. That is not "no such report" - Get Report finds it - and no probe is needed: the
        # record's 200 already proved the API URL.
        gib.set_record("hi/threat", REPORT_IDS["hi/threat"], load_fixture("report_hi_threat.json"))  # no PDF served

        run(attach_report_pdf, [], params("hi/threat"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert paths(gib_session) == [
            f"/api/v2/hi/threat/{REPORT_IDS['hi/threat']}",
            f"/api/v2/common/threat/{REPORT_IDS['hi/threat']}/pdf",
        ]
        out = result(action_output)
        assert (
            out["found"] is True and out["attached"] is False and out["notes"] == ["no PDF for this report (HTTP 404)"]
        )
        assert out["sha256"] is None and out["size_bytes"] is None
        assert "no PDF for this report" in results.output_message and "No such report" not in results.output_message
        assert platform.attachments == []

    def test_an_id_of_another_collection_is_not_found_on_the_named_one_and_the_pdf_route_is_never_asked(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # An hi/threat id passed with `Report collection` = apt/threat: the by-id lookup on apt/threat decides, so the
        # result never attributes an hi/threat PDF to apt/threat.
        arm(gib, "hi/threat")

        run(attach_report_pdf, [], params("apt/threat", REPORT_IDS["hi/threat"]))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert paths(gib_session) == [
            f"/api/v2/apt/threat/{REPORT_IDS['hi/threat']}",
            "/api/v2/user/granted_collections",
        ]
        out = result(action_output)
        assert (
            out["collection"] == "apt/threat"
            and out["found"] is False
            and out["notes"] == ["no such report (HTTP 404)"]
        )
        assert platform.attachments == []

    def test_an_analytic_report_is_read_by_id_then_downloaded_by_its_file_name(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        arm(gib, "hi/analytic")

        run(attach_report_pdf, [], params("hi/analytic"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert paths(gib_session) == [
            f"/api/v2/hi/analytic/{ANALYTIC}",
            f"/api/v2/hi/analytic{BODIES['analytic_file_name']}",
        ]
        out = result(action_output)
        assert out["attached"] is True and out["sha256"] == PDF_SHA256
        ((title, filename, size, digest),) = platform.attachments
        assert filename == f"{ANALYTIC}.pdf" and digest == PDF_SHA256
        assert "Synthetic intelligence insights" in title  # the record's title names the attachment

    def test_a_body_that_is_not_a_pdf_is_not_attached(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The live Content-Type lies (octet-stream on the analytic route): only the magic decides.
        arm(gib, "hi/threat", BODIES["not_pdf"])

        run(attach_report_pdf, [], params("hi/threat"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert "not a PDF" in results.output_message and "%PDF-" in results.output_message
        assert "Sign in" not in results.output_message and "session expired" not in results.output_message
        assert platform.attachments == []
        out = result(action_output)
        assert out["attached"] is False and out["found"] is True and out["sha256"] is None

    def test_a_pdf_above_the_cap_is_not_attached_and_the_message_names_size_and_cap(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        big = PDF + "x" * (2 * 1024 * 1024)
        arm(gib, "apt/threat", big)

        run(attach_report_pdf, [], params("apt/threat", cap="1"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert (
            "2.0 MB" in results.output_message
            and "Max PDF Size MB" in results.output_message
            and " 1" in results.output_message
        )
        assert platform.attachments == []
        out = result(action_output)
        assert (
            out["attached"] is False
            and out["size_bytes"] == len(big.encode())
            and out["sha256"] == hashlib.sha256(big.encode()).hexdigest()
        )

    @pytest.mark.parametrize("saved", ["6", "20", "50"])
    def test_a_value_saved_under_the_earlier_range_is_read_as_five_and_the_run_goes_on(
        self, saved: str, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A playbook step keeps the value it was saved with (the earlier default was 20): it must not start failing.
        arm(gib, "apt/threat")

        run(attach_report_pdf, [], params("apt/threat", cap=saved))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and result(action_output)["attached"] is True
        assert result(action_output)["notes"] == [
            f"Max PDF Size MB {saved} is above what the platform takes as a case attachment: 5 used"
        ]
        assert len(platform.attachments) == 1

    def test_a_saved_twenty_still_refuses_a_six_megabyte_pdf_at_five(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "apt/threat", PDF + "x" * (6 * 1024 * 1024))

        run(attach_report_pdf, [], params("apt/threat", cap="20"))

        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED and platform.attachments == []
        assert "above the Max PDF Size MB of 5" in action_output.results.output_message

    @pytest.mark.parametrize("bad", ["0", "51", "ten"])
    def test_the_cap_parameter_is_bounded_to_1_50(
        self, bad: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(attach_report_pdf, [], params("apt/threat", cap=bad))
        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        assert "Max PDF Size MB" in action_output.results.output_message
        assert gib_session.request_history == []

    def test_the_default_cap_admits_a_pdf_of_three_megabytes(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "apt/threat", PDF + "x" * (3 * 1024 * 1024))
        run(attach_report_pdf, [], params("apt/threat"))
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and result(action_output)["attached"] is True
        )
        assert len(platform.attachments) == 1

    # The PDF is added to the case as a file (the platform's case-attachment call, 5 MB at most). It used to travel as
    # a result attachment - base64 inside the result JSON, which the case wall offers as a JSON download only.

    def test_a_pdf_above_the_case_attachment_limit_is_failed_before_the_platform_is_asked(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        big = PDF + "x" * (6 * 1024 * 1024)
        arm(gib, "apt/threat", big)

        run(attach_report_pdf, [], params("apt/threat"))  # 6 MB: over the default, which is the platform's own limit

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        message = results.output_message
        assert (
            "6.0 MB" in message and "Max PDF Size MB" in message and "5 MB" in message and "nothing attached" in message
        ), message
        assert platform.attachments == []
        out = result(action_output)
        assert out["found"] is True and out["attached"] is False
        assert out["size_bytes"] == len(big.encode()) and out["sha256"] == hashlib.sha256(big.encode()).hexdigest()

    def test_the_file_goes_to_the_case_and_not_into_the_result(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "hi/threat")

        run(attach_report_pdf, [], params("hi/threat"))

        (payload,) = platform.attachment_payloads
        assert (
            payload["name"] == REPORT_IDS["hi/threat"] and payload["type"] == ".pdf" and payload["is_favorite"] is False
        )
        assert payload["orig_size"] == len(PDF.encode()) and payload["size"] == len(payload["base64_blob"])
        assert "case_identifier" in payload and "alert_identifier" in payload  # the SDK's own field names
        assert REPORT_IDS["hi/threat"] in payload["description"] and "Group-IB TI hi/threat" in payload["description"]
        assert platform.result_attachments == []  # nothing travels as a result attachment
        assert "JVBERi0" not in json.dumps(result(action_output))  # and the result JSON holds no encoded PDF

    def test_a_platform_that_refuses_the_file_fails_the_run_and_says_nothing_was_attached(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "apt/threat")
        platform.attachment_error = Exception(
            "403 Client Error: Forbidden for url: https://soar.example/api/external/v1/sdk/AddAttachment: b'synthetic "
            "platform body'"
        )

        run(attach_report_pdf, [], params("apt/threat"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        message = results.output_message
        assert "The platform did not accept" in message and "Nothing attached" in message and "HTTP 403" in message, (
            message
        )
        assert (
            "synthetic platform body" not in message and "soar.example" not in message
        )  # the platform's answer is not repeated
        out = result(action_output)
        assert out["found"] is True and out["attached"] is False and out["filename"] is None

    def test_a_gateway_page_that_mentions_a_size_is_not_called_a_size_refusal(
        self,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        arm(gib, "apt/threat")
        platform.attachment_error = Exception(
            "503 Server Error: Service Unavailable for url: https://soar.example/AddAttachment: "
            "b'<style>body{font-size:12px}</style>penguin'"
        )

        with caplog.at_level("DEBUG"):
            run(attach_report_pdf, [], params("apt/threat"))

        message = action_output.results.output_message
        assert "HTTP 503" in message and "size limit" not in message and "Nothing attached" in message, message
        for surface in (message, caplog.text):  # the platform's answer reaches neither the message nor the log
            assert "penguin" not in surface and "soar.example" not in surface and "font-size" not in surface

    def test_a_refusal_for_size_names_the_platform_limit(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "apt/threat")
        platform.attachment_error = Exception("400 Client Error: Bad Request: b'Attachment size should be < 5MB'")

        run(attach_report_pdf, [], params("apt/threat"))

        message = action_output.results.output_message
        assert "the platform's attachment size limit" in message and "Nothing attached" in message, message

    # A multi-MB download can fail with "TLS/SSL connection has
    # been closed (EOF)" and succeed on retry; ciaops retries body-read errors only for ContentDecodingError, and
    # `classify` read the SSL text as a certificate problem - a message that invites turning Verify SSL off.

    def test_a_tls_drop_during_the_analytic_download_is_retried_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "hi/analytic")
        gib.raise_on(
            "analytic_pdf",
            requests.exceptions.SSLError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol"),
            times=1,
        )

        run(attach_report_pdf, [], params("hi/analytic"))

        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and result(action_output)["attached"] is True
        )
        assert gib.calls("analytic_pdf") == 2 and len(platform.attachments) == 1  # one raised, one served

    def test_a_second_tls_drop_names_the_closed_connection_not_a_certificate(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "hi/analytic")
        gib.raise_on(
            "analytic_pdf",
            requests.exceptions.SSLError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol"),
            times=2,
        )

        run(attach_report_pdf, [], params("hi/analytic"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert (
            "connection closed during the download" in results.output_message and "re-run" in results.output_message
        ), results.output_message
        assert "certificate" not in results.output_message.lower() and "Verify SSL" not in results.output_message
        assert gib.calls("analytic_pdf") == 2 and platform.attachments == []
        assert result(action_output)["found"] is True and result(action_output)["attached"] is False

    @pytest.mark.parametrize(
        ("collection", "route", "entitlement"),
        [("apt/threat", "threat_pdf", "(common/threat)"), ("hi/analytic", "analytic_pdf", "(hi/analytic file)")],
        ids=["threat_pdf", "analytic_pdf"],
    )
    def test_a_403_on_the_retried_download_still_names_the_pdf_entitlement(
        self,
        collection: str,
        route: str,
        entitlement: str,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # The entitlement wording applied to the first attempt only - a 403 answered
        # to the retry fell back to the credentials-and-grant text the record read had just disproven.
        arm(gib, collection)
        gib.raise_on(
            route,
            requests.exceptions.SSLError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol"),
            times=1,
        )
        gib.fail(
            route, 403, {"code": 1, "message": "Forbidden"}, after=1, times=1
        )  # the first call is the planned raise

        run(attach_report_pdf, [], params(collection))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert gib.calls(route) == 2, gib.calls(route)
        assert "entitlement" in results.output_message and entitlement in results.output_message, results.output_message
        assert (
            "rejected the credentials" not in results.output_message and "is not granted" not in results.output_message
        )
        assert platform.attachments == [] and result(action_output)["found"] is True

    def test_a_404_on_the_retried_download_is_the_no_pdf_outcome(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "apt/threat")
        gib.raise_on(
            "threat_pdf",
            requests.exceptions.SSLError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol"),
            times=1,
        )
        gib.fail("threat_pdf", 404, {"code": 404, "message": "Not Found"}, after=1, times=1)

        run(attach_report_pdf, [], params("apt/threat"))

        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and action_output.results.result_value is False
        )
        assert (
            result(action_output)["found"] is True
            and result(action_output)["attached"] is False
            and platform.attachments == []
        )
        assert any("no PDF for this report" in note for note in result(action_output)["notes"]), result(action_output)[
            "notes"
        ]

    def test_a_connection_drop_during_the_threat_download_is_retried_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib, "apt/threat")
        gib.drop_connection("threat_pdf", times=1)
        run(attach_report_pdf, [], params("apt/threat"))
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and result(action_output)["attached"] is True
        )
        assert gib.calls("threat_pdf") == 2

    def test_a_handshake_failure_on_the_record_read_keeps_the_certificate_wording(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # A genuine TLS failure (not a mid-body EOF) is not retried and keeps the shared wording.
        arm(gib, "apt/threat")
        gib.raise_on(
            "by_id", requests.exceptions.SSLError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"), times=1
        )
        run(attach_report_pdf, [], params("apt/threat"))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "certificate" in results.output_message
        assert gib.calls("by_id") == 1

    # The record read and the probe never saw a transport fault in a test.
    @pytest.mark.parametrize(
        "exc",
        [
            requests.exceptions.Timeout("synthetic read timeout"),
            requests.exceptions.ConnectionError("synthetic connection drop"),
        ],
        ids=["timeout", "drop"],
    )
    @pytest.mark.parametrize("route", ["by_id", "granted_collections"])
    def test_a_transport_fault_on_the_record_read_or_the_probe_ends_failed_with_a_classified_message(
        self, route: str, exc: Exception, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        report_id = REPORT_IDS["apt/threat"] if route == "by_id" else "f" * 40  # an unknown id makes the probe fire
        arm(gib, "apt/threat")
        gib.raise_on(route, exc, times=1)

        run(attach_report_pdf, [], params("apt/threat", report_id))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert "Group-IB API" in results.output_message and "Traceback" not in results.output_message
        assert "synthetic" not in results.output_message  # the classified sentence, not the transport text
        assert result(action_output)["attached"] is False and platform.attachments == []

    def test_an_unknown_id_is_not_found_after_one_probe(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        run(attach_report_pdf, [], params("hi/threat", "f" * 40))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        # The by-id read answers the 404 (the PDF route is never asked for an id the collection does not know).
        assert paths(gib_session) == [f"/api/v2/hi/threat/{'f' * 40}", "/api/v2/user/granted_collections"]
        out = result(action_output)
        assert out["found"] is False and out["attached"] is False and out["notes"] == ["no such report (HTTP 404)"]
        assert platform.attachments == []

    def test_an_unknown_analytic_id_is_not_found_on_the_record_read(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        run(attach_report_pdf, [], params("hi/analytic", "f" * 40))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert paths(gib_session) == [f"/api/v2/hi/analytic/{'f' * 40}", "/api/v2/user/granted_collections"]
        assert result(action_output)["found"] is False

    def test_a_404_on_the_probe_is_the_api_url(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail("granted_collections", 404, {"code": 404, "message": "Not Found"})
        run(attach_report_pdf, [], params("apt/threat", "f" * 40))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "API URL" in results.output_message
        assert platform.attachments == [] and result(action_output)["found"] is False

    def test_a_404_on_a_collection_the_account_is_not_granted_names_the_grant(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.granted_collections = [g for g in gib.granted_collections if g.get("collection") != "apt/threat"]
        run(attach_report_pdf, [], params("apt/threat", "f" * 40))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "apt/threat is not among this account's granted entries" in results.output_message
            and "Ping" in results.output_message
        )
        assert "Not Found" not in results.output_message

    def test_an_analytic_record_whose_file_pointer_is_missing_is_a_wrong_shape(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        record = {**load_fixture("report_hi_analytic.json"), "file": {"hash": PDF_SHA256, "size": 0}}
        gib.set_record("hi/analytic", ANALYTIC, record)

        run(attach_report_pdf, [], params("hi/analytic"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "'file'" in results.output_message
            and "dict{hash, size}" in results.output_message
            and "string 'name'" in results.output_message
        )
        assert len(gib_session.request_history) == 1  # nothing downloaded

    @pytest.mark.parametrize("bad_hash", [None, "", 123], ids=["absent", "empty", "int"])
    def test_an_analytic_report_without_a_usable_hash_is_attached_with_an_unverified_note(
        self, bad_hash, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A missing or retyped `file.hash` must not look like a verified download.
        record = load_fixture("report_hi_analytic.json")
        file = {k: v for k, v in record["file"].items() if k != "hash"}
        if bad_hash is not None:
            file["hash"] = bad_hash
        gib.set_record("hi/analytic", ANALYTIC, {**record, "file": file})
        gib.set_analytic_pdf(BODIES["analytic_file_name"], PDF)

        run(attach_report_pdf, [], params("hi/analytic"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        out = result(action_output)
        assert out["attached"] is True and out["sha256"] == PDF_SHA256
        (note,) = out["notes"]
        assert note.startswith("file.hash absent or not a string: integrity not verified"), note
        # Named by shape, never by value.
        assert note.endswith(
            {None: "(file.hash is null)", "": "(file.hash is str)", 123: "(file.hash is int)"}[bad_hash]
        ), note
        assert "123" not in note
        assert len(platform.attachments) == 1

    def test_a_verified_analytic_download_carries_no_integrity_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib, "hi/analytic")
        run(attach_report_pdf, [], params("hi/analytic"))
        assert result(action_output)["notes"] == []

    def test_a_dangling_analytic_file_pointer_is_failed_not_no_such_report(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A dangling file pointer 404s persistently although the record exists.
        arm(gib, "hi/analytic")
        gib.fail("analytic_pdf", 404, {"code": 404, "message": "Not Found"})

        run(attach_report_pdf, [], params("hi/analytic"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert "dangling" in results.output_message and "no such report" not in results.output_message.lower()
        out = result(action_output)
        assert out["found"] is True and out["attached"] is False
        assert platform.attachments == []

    @pytest.mark.parametrize(
        "file_name",
        [f"/{REPORT_IDS['hi/analytic']}/file/..", "/", f"/{REPORT_IDS['hi/analytic']}/../file/x"],
        ids=["dot-dot", "slash", "dot-dot-segment"],
    )
    def test_an_analytic_file_name_that_is_not_a_path_to_a_file_is_a_wrong_shape_not_a_traceback(
        self,
        file_name: str,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # Ciaops rejects a dot segment with InputException, which `classify` does
        # not know - without a guard the run died with a traceback and no result JSON.
        record = load_fixture("report_hi_analytic.json")
        gib.set_record("hi/analytic", ANALYTIC, {**record, "file": {**record["file"], "name": file_name}})

        run(attach_report_pdf, [], params("hi/analytic"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert "file.name" in results.output_message
        # Named by shape, never by value: no traceback and no path fragment in run history.
        assert (
            "Traceback" not in results.output_message
            and "/../" not in results.output_message
            and "file/.." not in results.output_message
        )
        assert result(action_output)["attached"] is False and platform.attachments == []

    def test_an_analytic_download_whose_hash_differs_from_the_record_is_not_attached(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # file.hash is the sha256 of the downloaded bytes -
        # a mismatch is not the file the record describes.
        arm(gib, "hi/analytic", PDF + "tampered")

        run(attach_report_pdf, [], params("hi/analytic"))

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "sha256" in results.output_message
            and "file.hash" in results.output_message
        )
        assert platform.attachments == []
        assert result(action_output)["attached"] is False

    @pytest.mark.parametrize(
        ("route", "status"),
        [("by_id", 401), ("by_id", 403), ("threat_pdf", 401)],
        ids=["by_id-401", "by_id-403", "threat_pdf-401"],
    )
    def test_credentials_failures_end_failed(
        self, status: int, route: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # A 401 is never an entitlement, on any route; a 403 on the record read names the collection grant. (The
        # 403-on-the-PDF-route row is in the test below.)
        arm(gib, "apt/threat")  # the record is read first; a fault on either request ends the run
        gib.fail(route, status, {"code": 1, "message": "Forbidden"})
        run(attach_report_pdf, [], params("apt/threat"))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "rejected the credentials" in results.output_message
        )
        assert ("apt/threat is not granted" in results.output_message) is (status == 403)

    @pytest.mark.parametrize(
        ("collection", "route", "route_fragment", "entitlement", "other_entitlement"),
        [
            ("apt/threat", "threat_pdf", "common/threat/", "(common/threat)", "(hi/analytic file)"),
            (
                "hi/analytic",
                "analytic_pdf",
                "hi/analytic/",
                "(hi/analytic file)",
                "(common/threat)",
            ),  # the entitlement named must be the route's own
        ],
        ids=["threat_pdf", "analytic_pdf"],
    )
    def test_a_403_on_the_pdf_route_after_a_found_record_names_the_pdf_entitlement_not_the_credentials(
        self,
        collection: str,
        route: str,
        route_fragment: str,
        entitlement: str,
        other_entitlement: str,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # The record on the same collection has just answered 200, so the key and the
        # collection grant are proven - a 403 on the PDF route is the PDF entitlement, and the message must say so.
        arm(gib, collection)
        gib.fail(route, 403, {"code": 1, "message": "Forbidden"})

        run(attach_report_pdf, [], params(collection))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert "HTTP 403" in results.output_message and route_fragment in results.output_message, results.output_message
        assert "record" in results.output_message and "readable" in results.output_message
        assert "entitlement" in results.output_message
        assert entitlement in results.output_message and other_entitlement not in results.output_message, (
            results.output_message
        )
        assert (
            "rejected the credentials" not in results.output_message and "is not granted" not in results.output_message
        )
        assert "Forbidden" not in results.output_message  # no server text
        assert (
            result(action_output)["found"] is True
            and result(action_output)["attached"] is False
            and platform.attachments == []
        )

    # The non-TLS "connection closed" marker - a chunked body that ends
    # early.
    def test_a_broken_chunked_body_twice_names_the_closed_connection(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "apt/threat")
        gib.raise_on(
            "threat_pdf",
            requests.exceptions.ChunkedEncodingError(
                "('Connection broken: IncompleteRead(1024 bytes read, 4096 more expected)')"
            ),
            times=2,
        )

        run(attach_report_pdf, [], params("apt/threat"))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "connection closed during the download" in results.output_message
            and "certificate" not in results.output_message.lower()
        )
        assert gib.calls("threat_pdf") == 2 and platform.attachments == []

    def test_a_broken_chunked_body_once_is_retried_and_attached(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "apt/threat")
        gib.raise_on(
            "threat_pdf",
            requests.exceptions.ChunkedEncodingError(
                "('Connection broken: IncompleteRead(1024 bytes read, 4096 more expected)')"
            ),
            times=1,
        )

        run(attach_report_pdf, [], params("apt/threat"))

        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and result(action_output)["attached"] is True
        )
        assert gib.calls("threat_pdf") == 2 and len(platform.attachments) == 1

    @pytest.mark.parametrize("route", ["by_id", "threat_pdf"])
    def test_a_5xx_on_either_request_ends_failed(
        self, route: str, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        arm(gib, "hi/threat")
        gib.fail(route, 503, "<html>bad gateway</html>")
        run(attach_report_pdf, [], params("hi/threat"))
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_FAILED
            and "HTTP 503" in action_output.results.output_message
        )
        assert platform.attachments == []

    @pytest.mark.parametrize(
        ("overrides", "fragment"),
        [
            ({"Report collection": "apt/threat_actor"}, "Report collection must be one of"),  # actors have no PDF
            ({"Report collection": "malware/malware"}, "Report collection must be one of"),
            ({"Report ID": ""}, "Report ID is required"),
            ({"Report ID": "a b"}, "no quotes, slashes or spaces"),
            # A bare dot segment passes the character class but ciaops refuses it
            # with InputException - it must be refused here, before any request, with result JSON written.
            ({"Report ID": "."}, "Report ID must be a single identifier"),
            ({"Report ID": ".."}, "Report ID must be a single identifier"),
            ({"Report ID": "..."}, "Report ID must be a single identifier"),
            # `updated` is the feed route - `apt/threat/updated` answers a page
            # envelope that would read as a found report.
            ({"Report ID": "updated"}, "not a reserved path segment (updated)"),
            ({"Report ID": "Updated"}, "not a reserved path segment (updated)"),
            ({"Report ID": "UPDATED"}, "not a reserved path segment (updated)"),
        ],
    )
    def test_bad_parameters_fail_before_any_request(
        self, overrides: dict, fragment: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(attach_report_pdf, [], {**params("apt/threat"), **overrides})
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and fragment in results.output_message
        assert "Traceback" not in results.output_message
        assert result(action_output)["attached"] is False  # the result JSON is written on every path
        assert gib_session.request_history == []

    def test_the_pdf_body_never_reaches_a_log_line_or_the_message(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib, "apt/threat")
        with caplog.at_level("DEBUG"):
            run(attach_report_pdf, [], params("apt/threat"))
        encoded = base64.b64encode(PDF.encode()).decode()
        for surface in (caplog.text, action_output.results.output_message, json.dumps(result(action_output))):
            assert "synthetic Group-IB TI report body" not in surface and encoded[:40] not in surface


def test_the_attach_report_pdf_definition_matches_the_code() -> None:
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "attach_report_pdf.yaml").read_text(encoding="utf-8"))
    params_ = {p["name"]: p for p in doc["parameters"]}
    assert set(params_) == {"Report collection", "Report ID", "Max PDF Size MB"}
    assert params_["Report collection"]["type"] == "string" and all(
        c in params_["Report collection"]["description"] for c in PDF_COLLECTIONS
    )
    assert (
        params_["Max PDF Size MB"]["default_value"] == "5"
        and "is read as 5" in params_["Max PDF Size MB"]["description"]
    )
    assert (
        "added to the case as an attachment an analyst can open" in doc["description"]
        and "result JSON, which the platform limits" not in doc["description"]
    )
    assert doc["script_result_name"] == "is_success" and doc["name"] == "Attach Report PDF"
    example = json.loads(result_example(doc))
    assert set(example) == ATTACH_KEYS and example["attached"] is True


class TestTheCaseAttachmentCall:
    """`post_case_attachment` itself: one POST to the platform's AddAttachment address, and a refusal is an
    exception."""

    class _Response:
        def __init__(self, status: int) -> None:
            self.status_code = status

    class _Siemplify:
        def __init__(self, status: int) -> None:
            outer = self
            self.posted: list = []
            self.status = status

            class _Session:
                def post(self, address, json=None):  # noqa: A002 - the SDK's own keyword
                    outer.posted.append((address, json))
                    return TestTheCaseAttachmentCall._Response(outer.status)

            class _Addresses:
                def provide_add_attachment_address(self):
                    return "https://soar.invalid/AddAttachment"

            self.session, self.address_provider = _Session(), _Addresses()

        def validate_siemplify_error(self, response) -> None:
            if response.status_code >= 400:
                raise Exception(f"{response.status_code} Client Error")

    @pytest.fixture(autouse=True)
    def the_real_call(self, monkeypatch: pytest.MonkeyPatch):
        import importlib

        report = importlib.import_module("group_ib_ti.core.report")
        monkeypatch.undo()  # the autouse platform fixture replaced the function; this class tests the real one
        return report

    def test_the_attachment_names_the_action_s_own_case_and_alert(self, the_real_call) -> None:
        siemplify = self._Siemplify(200)
        siemplify.case_id, siemplify.alert_id = "3187", "SYNTHETIC-ALERT-1"

        payload = the_real_call.case_attachment(siemplify, "abc123", "a title", b"%PDF-1.7 synthetic")

        assert payload["case_identifier"] == "3187" and payload["alert_identifier"] == "SYNTHETIC-ALERT-1"
        assert payload["name"] == "abc123" and payload["type"] == ".pdf" and payload["description"] == "a title"
        assert base64.b64decode(payload["base64_blob"]) == b"%PDF-1.7 synthetic" and payload["orig_size"] == 18

    def test_it_posts_the_payload_to_the_platform(self, the_real_call) -> None:
        siemplify = self._Siemplify(200)
        the_real_call.post_case_attachment(siemplify, {"name": "x"})
        assert siemplify.posted == [("https://soar.invalid/AddAttachment", {"name": "x"})]

    def test_a_refused_post_raises(self, the_real_call) -> None:
        with pytest.raises(Exception, match="403"):
            the_real_call.post_case_attachment(self._Siemplify(403), {"name": "x"})
