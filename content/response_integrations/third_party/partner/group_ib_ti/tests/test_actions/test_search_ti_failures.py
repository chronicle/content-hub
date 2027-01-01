"""Search TI's direct collection search: failure paths and what the documentation says.

A grant list that names nothing usable is unreadable, and an entity none of whose collections answered is never
"not found" - a run where that is every looked-up entity ends FAILED naming the licence. A run-level failure on
the optional ``/search`` keeps what the targets found. A failed ``attacks/ddos`` says so in the JSON.
``attacks/ddos`` is last with ``Collections`` set too. The YAML and the release note say what the code
does. Timeout / TLS / deadline cells of the fault matrix.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import requests
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import search_ti
from group_ib_ti.core import enrichment
from group_ib_ti.core.enrichment import PARAM_GLOBAL_SEARCH

from ..common import EntityType, note_is
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession
from ..fixtures.generate import LOOKUP_HASHES, LOOKUP_IP
from .enrich_helpers import EXPIRED_DEADLINE, entity, run
from .test_search_ti_targets import HASH_TARGETS, IP_TARGETS, asked, insight, paths, rows, serve

ROOT = Path(__file__).resolve().parents[2]
HASH = LOOKUP_HASHES["sha256"]
ON = {PARAM_GLOBAL_SEARCH: "true"}
MESSAGE = (
    "Search TI: no collection on the list is available to this account (every one answered HTTP 403 or 404): check the "
    "account's licence and the API URL, or name collections this account is granted in Collections - Ping lists them."
    " Or a temporary account-wide block after many requests - wait a few minutes and run the action again."
)


def refuse_all(gib: MockGroupIBTI, targets: list[str], status: int) -> None:
    for slug in targets:
        gib.fail_collection(slug, status)


class TestNothingAvailable:
    def test_the_message_is_fixed_text(self) -> None:
        assert enrichment.SEARCH_NOTHING_AVAILABLE == MESSAGE

    @pytest.mark.parametrize(
        "grants",
        [[], [{"route": "ioc/primary"}, {"collection": None}, "ioc/primary"]],
        ids=["empty list", "no collection key"],
    )
    def test_a_grant_list_naming_nothing_and_every_target_403_fails_the_run(
        self, grants, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # An expired licence (an empty array or a 401 is the signal): never "not found in 0
        # collections".
        gib.granted_collections = grants
        refuse_all(gib, IP_TARGETS, 403)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert results.output_message == MESSAGE and platform.insights == []
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]
            and results.json_output.json_result["entities"] == []
        )

    @pytest.mark.parametrize("grants", [[], [{"route": "ioc/primary"}]], ids=["empty list", "no collection key"])
    def test_a_grant_list_naming_nothing_is_unreadable_a_403_is_unanswered(
        self, grants, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.granted_collections = grants
        gib.fail_collection("suspicious_ip/vpn", 403)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        # Not "not granted" (settled, not found): the list says nothing, so the 403 leaves the answer unknown.
        assert (
            results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]
            and "HTTP 403" in results.output_message
        )
        assert results.output_message != MESSAGE  # the other collections answered

    def test_a_grant_list_naming_nothing_does_not_stop_a_find(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.granted_collections = []
        serve(gib, "ip", "malware/cnc")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and entity(action_output)["found"] is True
        )

    @pytest.mark.parametrize("status", [403, 404])
    def test_a_readable_grant_list_and_every_target_refused_fails_the_run(
        self, status, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.granted_collections = [{"collection": "compromised/account_group"}]  # readable, names no target
        refuse_all(gib, IP_TARGETS, status)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.output_message == MESSAGE
        assert platform.insights == [] and asked(gib) == IP_TARGETS  # every target was still requested

    def test_one_collection_in_collections_that_is_not_available_fails_the_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail_collection("osi/public_leak", 404)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "osi/public_leak"})

        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_FAILED
            and action_output.results.output_message == MESSAGE
        )

    def test_only_some_entities_affected_they_are_pending_and_the_run_completes(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        refuse_all(gib, HASH_TARGETS, 404)  # every hash target; the IP still has eight of its own

        run(search_ti, [create_entity(HASH, EntityType.FILEHASH), create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        body = results.json_output.json_result
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and body["summary"]["pending"] == [HASH]
        assert [item["value"] for item in body["entities"]] == [LOOKUP_IP] and body["entities"][0]["found"] is False
        assert "no collection on its list is available to this account (HTTP 403 or 404)" in results.output_message
        assert len(platform.insights) == 1 and "not found in 7 collections searched" in platform.insights[0][1]

    def test_a_list_of_ddos_alone_answering_empty_is_still_a_completed_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Nothing refused: the scoped feed is never counted as searched, which is not "nothing available".
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "attacks/ddos"})

        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and entity(action_output)["found"] is False
        )


class TestGlobalSearchFailureKeepsTheTargets:
    @pytest.mark.parametrize("how", ["429", "401", "timeout", "tls"])
    def test_what_the_targets_found_stays_in_the_result(
        self, how, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "malware/cnc", "hi/threat")
        if how == "timeout":
            gib.raise_on("search", requests.exceptions.ReadTimeout("synthetic read timeout"), times=99)
        elif how == "tls":
            gib.raise_on("search", requests.exceptions.SSLError("certificate verify failed"), times=99)
        else:
            gib.fail("search", int(how))

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is True
        phrase = {"429": "HTTP 429", "401": "rejected the credentials", "timeout": "timeout", "tls": "TLS handshake"}[
            how
        ]
        assert phrase in results.output_message and "Results for 1 of 1 entities were kept." in results.output_message
        item = entity(action_output)
        assert item["found"] is True and set(item["records"]) == {"malware/cnc", "hi/threat"} and item["reports"]
        assert results.json_output.json_result["summary"]["pending"] == [] and "Report ID" in insight(platform)

    def test_nothing_found_and_a_failed_target_stays_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail_collection("hi/threat", 503)
        gib.fail("search", 429)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.json_output.json_result["summary"][
            "pending"
        ] == [LOOKUP_IP]
        assert results.json_output.json_result["entities"] == []


class TestFailedDdosSaysSo:
    @pytest.mark.parametrize(
        ("how", "reason"),
        [("503", "HTTP 503"), ("403", "HTTP 403"), ("404", "HTTP 404"), ("drop", "connection"), ("timeout", "timeout")],
    )
    def test_the_row_and_one_note_name_the_failure_and_nothing_else_changes(
        self, how, reason, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        if how == "drop":
            gib.drop_collection("attacks/ddos")
        elif how == "timeout":
            gib._collection_faults["attacks/ddos"] = [
                requests.exceptions.ReadTimeout("synthetic read timeout"),
                None,
                None,
            ]
        else:
            gib.fail_collection("attacks/ddos", int(how))

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        item = entity(action_output)
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert rows(item)["attacks/ddos"] == {
            "collection": "attacks/ddos",
            "pulled": True,
            "records": 0,
            "search_count": None,
            "via": "target",
            "status": "not searched",
        }
        assert item["notes"] == [
            f"attacks/ddos was not searched ({reason}); it is searched within your hunting rules only"
        ]
        # Never in the insight, never pending, not counted, not in the run's message.
        assert (
            insight(platform)
            == f"Group-IB TI: IP {LOOKUP_IP} not found in 11 collections searched: ioc/primary, malware/cnc, "
            f"hi/threat, apt/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, "
            f"suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface."
        )
        assert "ddos" not in results.output_message and "could not be searched" not in results.output_message

    def test_an_empty_answer_still_says_searched_within_your_hunting_rules_and_no_note(
        self, action_output: MockActionOutput
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert rows(item)["attacks/ddos"]["status"] == "searched within your hunting rules" and item["notes"] == []

    def test_a_failed_ddos_next_to_a_find_keeps_the_find(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "malware/cnc")
        gib.fail_collection("attacks/ddos", 503)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert (
            item["found"] is True
            and rows(item)["attacks/ddos"]["status"] == "not searched"
            and "ddos" not in insight(platform)
        )


class TestDdosLastWithCollections:
    def test_ddos_is_asked_after_the_collections_outside_the_list(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        run(
            search_ti,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
            {"Collections": "attacks/ddos, osi/public_leak, malware/cnc"},
        )

        assert asked(gib) == ["malware/cnc", "osi/public_leak", "attacks/ddos"]
        assert [row["collection"] for row in entity(action_output)["collections"]][-1] == "attacks/ddos"


class TestDocs:
    def test_the_global_search_parameter_says_what_a_failed_search_leaves(self) -> None:
        definition = yaml.safe_load((ROOT / "actions" / "search_ti.yaml").read_text(encoding="utf-8"))
        (parameter,) = [p for p in definition["parameters"] if p["name"] == PARAM_GLOBAL_SEARCH]
        text = parameter["description"]
        assert "a note on the entity and a sentence in the insight" not in text
        assert (
            "An answer that is late or cut off at about 50 s is used, with a note and a sentence in the insight" in text
        )
        assert "is a note in the result only" in text and "it never leaves the entity pending" in text
        assert "HTTP 400" in text and "5xx" in text and "drops the connection" in text and "55 s" in text
        assert (
            "401, 403, 404, 429, a timeout, a TLS failure or an answer of the wrong shape" in text
            and "fails the run" in text
        )

    def test_the_search_ti_release_note_is_regressive(self) -> None:
        notes = yaml.safe_load((ROOT / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))
        # The note is looked up by its subject, not taken as notes[0].
        (note,) = [n for n in notes if note_is(n, "search-ti-direct")]
        assert note.get("regressive", False) is True and note.get("removed", False) is False


class TestFaultCells:
    @pytest.mark.parametrize(
        ("exc", "phrase"),
        [
            (requests.exceptions.ReadTimeout("synthetic read timeout"), "timeout"),
            (requests.exceptions.SSLError("certificate verify failed"), "TLS handshake"),
        ],
        ids=["timeout", "tls"],
    )
    def test_a_timeout_or_tls_failure_on_the_grant_read_fails_the_run_before_any_target(
        self, exc, phrase, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.raise_on("granted_collections", exc, times=99)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message
        assert (
            gib.updated_requests == []
            and "Traceback" not in results.output_message
            and "synthetic" not in results.output_message
        )

    def test_the_grant_read_under_a_spent_deadline_is_still_made_once(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=EXPIRED_DEADLINE)

        seen = paths(gib_session)
        assert seen[0] == "/api/v2/user/granted_collections" and seen.count("/api/v2/user/granted_collections") == 1
        assert "Traceback" not in action_output.results.output_message

    def test_a_5xx_grant_read_under_a_spent_deadline_does_not_crash(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("granted_collections", 503)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=EXPIRED_DEADLINE)

        results = action_output.results
        assert "Traceback" not in results.output_message and "synthetic" not in results.output_message
        assert results.execution_state.value in (EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED)

    def test_a_tls_failure_on_a_target_fails_the_run(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib._collection_faults["malware/cnc"] = [requests.exceptions.SSLError("certificate verify failed"), None, None]

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "TLS handshake" in results.output_message
        assert asked(gib) == ["ioc/primary", "malware/cnc"]

    @pytest.mark.parametrize(
        ("exc", "phrase"),
        [
            (requests.exceptions.ReadTimeout("synthetic read timeout"), "timeout"),
            (requests.exceptions.SSLError("certificate verify failed"), "TLS handshake"),
        ],
        ids=["timeout", "tls"],
    )
    def test_a_timeout_or_tls_failure_on_the_optional_search_fails_the_run(
        self, exc, phrase, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.raise_on("search", exc, times=99)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message
        assert asked(gib) == IP_TARGETS and "Traceback" not in results.output_message

    def test_a_dropped_connection_on_the_optional_search_is_a_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.raise_on("search", requests.exceptions.ConnectionError("synthetic connection drop"), times=99)

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        results = action_output.results
        item = entity(action_output)
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and results.json_output.json_result["summary"]["pending"] == []
        )
        assert item["notes"] == [
            "Group-IB /search did not answer (connection failed): collections outside the default list were not named"
        ]
        assert (
            insight(platform)
            == f"Group-IB TI: IP {LOOKUP_IP} not found in 11 collections searched: ioc/primary, malware/cnc, "
            f"hi/threat, apt/threat, suspicious_ip/scanner, suspicious_ip/tor_node, suspicious_ip/open_proxy, "
            f"suspicious_ip/socks_proxy, suspicious_ip/vpn, hi/open_threats, attacks/deface."
        )
