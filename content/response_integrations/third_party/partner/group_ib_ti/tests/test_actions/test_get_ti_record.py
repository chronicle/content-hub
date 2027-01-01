"""`Get TI Record by ID` - one or more TI records by collection and id.

Every test imports the action inside its body.
"""

from __future__ import annotations

import importlib
import json

import pytest
import requests
import yaml
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.core.feed import FEED_LIMITS
from group_ib_ti.core.report import REPORT_COLLECTIONS
from group_ib_ti.core.transport import MIB, ResponseTooLarge

from ..common import INTEGRATION_PATH, result_example
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import account_group, bank_card_group, forums, public_leak, sha1
from .enrich_helpers import run

# The allow-list: every collection Search TI can pull, minus the report feeds (Get Report) and
# compromised/breacheddb (Search Compromised Email).
ALLOWED = sorted(set(FEED_LIMITS) - set(REPORT_COLLECTIONS) - {"compromised/breacheddb"})
# These go through the hunting-scoped /updated?q=id:<id>&limit=1, never by id -
# public_leak (the 64 KiB view); discord / messenger / signature / yara (by id answers 404 / 400 / 204 for
# known ids); attacks/ddos (by id serves records from the global view, outside the customer's scope).
# The seven default-scoped collections whose by-id route ignores the account's hunting scope also use the
# scoped feed view (q=id: is an exact single-record lookup on all seven).
SCOPED_SEVEN = [
    "compromised/access",
    "compromised/account_group",
    "compromised/bank_card_group",
    "compromised/masked_card",
    "compromised/spd",
    "darkweb/forums",
    "osi/git_repository",
]
Q_ID = [
    "attacks/ddos",
    "compromised/discord",
    "compromised/messenger",
    "malware/signature",
    "malware/yara",
    "osi/public_leak",
    *SCOPED_SEVEN,
]
BY_ID = [c for c in ALLOWED if c not in Q_ID]
SUSPICIOUS_IP = [c for c in BY_ID if c.startswith("suspicious_ip/")]
IP_ID = "198.51.100.7"  # TEST-NET-2

# The result schema: a fixed JSON key set.
TOP_KEYS = {"collection", "requested", "found", "records", "notes"}
ROW_KEYS = {"position", "id", "found", "record", "note"}

PAN = "4111111111111111"  # a public test card number
LEAK_ID = sha1("leak-1")  # 40 hex, like public_leak ids
OTHER_LEAK_ID = sha1("leak-2")


def _action():
    """The action module."""
    return importlib.import_module("group_ib_ti.actions.get_ti_record")


def params(collection: str, ids: str, **extra: str) -> dict:
    return {"Collection": collection, "Record IDs": ids, **extra}


def result(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


def rows(action_output: MockActionOutput) -> list[dict]:
    return result(action_output)["records"]


def paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


def _rec(rid: str, **fields) -> dict:
    return {"id": rid, "seqUpdate": 1_700_000_000_000_001, **fields}


def _page(items: list[dict]) -> dict:
    return {"count": len(items), "items": items, "seqUpdate": items[-1]["seqUpdate"] if items else 0}


def _by_id_rid(collection: str, label: str) -> str:
    """A well-formed id for a by-id collection: an IP on suspicious_ip/* (the route checks the IP format), else 40
    hex."""
    return IP_ID if collection.startswith("suspicious_ip/") else sha1(label)


def _qid_rid(collection: str, n: int = 1) -> str:
    """A well-formed id per q=id: collection: public_leak and ddos 40 hex, discord 19 digits,
    messenger 32 hex, signature / yara decimal digits (ints on /updated)."""
    if collection == "compromised/discord":
        return str(1_100_000_000_000_000_000 + n)
    if collection == "compromised/messenger":
        return sha1(f"msg-{n}")[:32]
    if collection in ("malware/signature", "malware/yara"):
        return str(4_000_000 + n)
    return sha1(f"{collection}-{n}")


def _serve(gib: MockGroupIBTI, collection: str, record: dict) -> None:
    """A record where the action will look for it: the feed view (one page) or the by-id route."""
    if collection in Q_ID:
        gib.set_updated_pages(collection, [_page([record])])
    else:
        gib.set_record(collection, record["id"], record)


def _qid_record(collection: str, rid: str, n: int = 1) -> dict:
    if collection == "osi/public_leak":
        return {**public_leak(n), "id": rid}
    if collection in ("malware/signature", "malware/yara"):
        return _rec(int(rid))  # the feed answers the id as an int; the action compares it as a string
    return _rec(rid)


# -- the collection allow-list -------------------------------------------------------------------------


class TestAllowList:
    def test_the_route_table_splits_the_allow_list_thirteen_by_id_thirteen_by_feed_view(self) -> None:
        _action()
        from group_ib_ti.core.ti_record import FEED_VIEW

        assert set(FEED_VIEW) == set(Q_ID) and len(BY_ID) == 13 and len(Q_ID) == 13 and len(ALLOWED) == 26

    @pytest.mark.parametrize("collection", BY_ID)
    def test_every_allowed_collection_is_fetched_by_id_on_its_own_route(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The by-id collections; suspicious_ip/* ids are IPs.
        rid = _by_id_rid(collection, f"allowed-{collection}")
        gib.set_record(collection, rid, _rec(rid, title="synthetic"))
        run(_action(), [], params(collection, rid))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert paths(gib_session) == [f"/api/v2/{collection}/{rid}"]  # one GET by id, nothing else
        (row,) = rows(action_output)
        assert row["found"] is True and row["record"]["id"] == rid

    @pytest.mark.parametrize("collection", REPORT_COLLECTIONS)
    def test_a_report_collection_is_refused_before_any_request_and_points_to_get_report(
        self, collection: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(_action(), [], params(collection, sha1("r")))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "Get Report" in results.output_message
        assert gib_session.request_history == []

    def test_breacheddb_is_refused_before_any_request_and_points_to_search_compromised_email(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(_action(), [], params("compromised/breacheddb", sha1("b")))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "Search Compromised Email" in results.output_message
        )
        assert gib_session.request_history == []

    @pytest.mark.parametrize(
        "collection", ["foo/bar", "", "compromised/breached", "ioc/common", "utils/graph", "osi/public_leak/updated"]
    )
    def test_any_other_collection_is_refused_before_any_request(
        self, collection: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(_action(), [], params(collection, sha1("x")))
        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        assert gib_session.request_history == []

    def test_the_collection_is_matched_case_insensitively_and_trimmed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        rid = sha1("case")
        # A by-id collection for the generic case test.
        gib.set_record("hi/open_threats", rid, _rec(rid))
        run(_action(), [], params("  Hi/Open_Threats ", rid))
        assert paths(gib_session) == [f"/api/v2/hi/open_threats/{rid}"]


# -- the id list ------------------------------------------------------------------------------------------------------


class TestIdList:
    # The id-list tests run on a by-id collection.
    def test_ids_are_split_on_commas_and_line_breaks_stripped_and_deduplicated_in_order(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        a, b, c = sha1("a"), sha1("b"), sha1("c")
        for rid in (a, b, c):
            gib.set_record("hi/open_threats", rid, _rec(rid))
        run(_action(), [], params("hi/open_threats", f"  {a} ,{b}\n{a},, {c} \n"))
        assert paths(gib_session) == [f"/api/v2/hi/open_threats/{rid}" for rid in (a, b, c)]
        out = result(action_output)
        assert set(out) == TOP_KEYS and out["requested"] == [a, b, c] and out["found"] == 3
        assert [r["position"] for r in out["records"]] == [1, 2, 3] and all(set(r) == ROW_KEYS for r in out["records"])

    def test_more_than_ten_ids_after_deduplication_fail_before_any_request(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        ids = ",".join(sha1(f"many-{n}") for n in range(11))
        run(_action(), [], params("hi/open_threats", ids))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED and "10" in results.output_message
        )  # text: "at most 10 record IDs"
        assert gib_session.request_history == []

    def test_ten_ids_with_duplicates_are_accepted(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        ids = [sha1(f"ten-{n}") for n in range(10)]
        for rid in ids:
            gib.set_record("hi/open_threats", rid, _rec(rid))
        run(_action(), [], params("hi/open_threats", ",".join(ids + ids[:3])))
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED and len(paths(gib_session)) == 10
        )

    def test_no_id_at_all_fails_before_any_request(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(_action(), [], params("hi/open_threats", " ,\n, "))
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_FAILED and gib_session.request_history == []
        )

    @pytest.mark.parametrize("bad", ["updated", "..", "a/b", 'x"y', "id with space", "q:x", "<b>"])
    def test_a_forbidden_id_is_refused_by_position_never_echoed_and_the_others_are_fetched(
        self,
        bad: str,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        good = sha1("good")
        gib.set_record("hi/open_threats", good, _rec(good))
        with caplog.at_level("DEBUG"):
            run(_action(), [], params("hi/open_threats", f"{bad},{good}"))
        assert paths(gib_session) == [f"/api/v2/hi/open_threats/{good}"]  # the refused id is never sent
        first, second = rows(action_output)
        assert first["position"] == 1 and first["found"] is False and first["id"] is None and first["note"]
        assert second["found"] is True
        # Named by its position, never by its value (it may be something pasted by mistake).
        assert "1" in first["note"] or "position" in first["note"]
        if bad not in ("updated", ".."):  # short tokens that also occur in ordinary text are not asserted
            for surface in (caplog.text, action_output.results.output_message):
                assert bad not in surface, surface


# -- by id: found, trusted 404, errors per id ------------------------------------------------------------------


class TestById:
    def test_an_unknown_id_is_not_found_after_one_grant_probe(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        known, unknown = sha1("known"), sha1("unknown")
        gib.set_record("malware/cnc", known, _rec(known))
        run(_action(), [], params("malware/cnc", f"{unknown},{known},{sha1('unknown-2')}"))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert paths(gib_session).count("/api/v2/user/granted_collections") == 1  # the first 404 is checked once
        first, second, third = rows(action_output)
        assert (
            first["found"] is False and "404" in first["note"] and second["found"] is True and third["found"] is False
        )
        assert result(action_output)["found"] == 1

    def test_a_404_on_a_collection_the_account_is_not_granted_names_the_grant(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.granted_collections = [g for g in gib.granted_collections if g.get("collection") != "malware/cnc"]
        run(_action(), [], params("malware/cnc", sha1("unknown")))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "malware/cnc" in results.output_message
            and "granted" in results.output_message
        )

    def test_all_ids_not_found_is_completed_with_result_false(self, action_output: MockActionOutput) -> None:
        run(_action(), [], params("malware/cnc", f"{sha1('u1')},{sha1('u2')}"))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False

    def test_a_401_fails_the_run(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail("by_id", 401, {"code": 1, "message": "Unauthorized"})
        run(_action(), [], params("malware/cnc", sha1("x")))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "rejected the credentials" in results.output_message
        )

    def test_a_403_refuses_the_collection_and_the_remaining_ids_are_not_requested(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"})
        run(_action(), [], params("malware/cnc", f"{sha1('a')},{sha1('b')},{sha1('c')}"))
        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "malware/cnc" in results.output_message
            and "granted" in results.output_message
        )
        assert gib.calls("by_id") == 1
        assert "Forbidden" not in results.output_message  # the server's text is not repeated

    @pytest.mark.parametrize(
        "arrange",
        [
            lambda gib: gib.fail("by_id", 429, {"code": 9, "message": "slow down"}, after=1),
            lambda gib: gib.raise_on("by_id", requests.exceptions.ReadTimeout("synthetic read timeout"), after=1),
            lambda gib: gib.raise_on("by_id", requests.exceptions.SSLError("synthetic tls failure"), after=1),
        ],
        ids=["429", "timeout", "tls"],
    )
    def test_a_run_level_fault_ends_failed_and_keeps_what_was_found(
        self, arrange, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        first = sha1("first")
        gib.set_record("malware/cnc", first, _rec(first))
        arrange(gib)
        run(_action(), [], params("malware/cnc", f"{first},{sha1('second')}"))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert rows(action_output)[0]["found"] is True and rows(action_output)[0]["record"]["id"] == first
        assert "synthetic" not in results.output_message and "Traceback" not in results.output_message

    @pytest.mark.parametrize(
        ("arrange", "fragment"),
        [
            (lambda gib: gib.fail("by_id", 500, {"code": 500, "message": "boom"}, times=1), "HTTP 500"),
            (lambda gib: gib.drop_connection("by_id", times=1), "connection"),
            (
                lambda gib: gib.raise_on(
                    "by_id", ResponseTooLarge("malware/cnc", None, 32 * MIB, 32 * MIB + 1, "size"), times=1
                ),
                "cap",
            ),
            (lambda gib: gib.fail("by_id", 200, [], times=1), "instead of"),
        ],
        ids=["5xx", "drop", "too-large", "wrong-shape"],
    )
    def test_a_per_id_fault_is_a_note_on_that_id_and_the_run_goes_on(
        self, arrange, fragment: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        second = sha1("second")
        gib.set_record("malware/cnc", second, _rec(second))
        arrange(gib)
        run(_action(), [], params("malware/cnc", f"{sha1('first')},{second}"))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        first_row, second_row = rows(action_output)
        assert first_row["found"] is False and fragment in first_row["note"] and second_row["found"] is True
        assert "boom" not in json.dumps(result(action_output))  # the server's text is not carried


class TestByIdNotFoundForms:
    """A "not found" answer looks different on every by-id route."""

    @pytest.mark.parametrize(
        "body",
        [{"code": 5, "details": [], "message": "not found"}, {"message": "Not Found"}, {"error": "not found"}, ""],
        ids=["code-details-message", "message", "error", "empty"],
    )
    def test_a_404_with_any_body_is_not_found_after_the_grant_probe(
        self, body, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # Three JSON shapes, and an empty body (darkweb/forums); checked on a by-id collection.
        gib.fail("by_id", 404, body)
        run(_action(), [], params("hi/open_threats", sha1("unknown")))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        (row,) = rows(action_output)
        assert row["found"] is False and paths(gib_session).count("/api/v2/user/granted_collections") == 1

    def test_a_204_with_an_empty_body_is_not_found(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.fail("by_id", 204, "")
        run(_action(), [], params("malware/cnc", sha1("unknown")))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        (row,) = rows(action_output)
        assert row["found"] is False and row["record"] is None

    @pytest.mark.parametrize("collection", SUSPICIOUS_IP)
    def test_a_suspicious_ip_400_saying_not_found_is_not_found(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # A valid IP the feed doesn't hold answers 400 whose message says not found.
        gib.fail("by_id", 400, {"code": 3, "message": "ip not found"})
        run(_action(), [], params(collection, IP_ID))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        (row,) = rows(action_output)
        assert row["found"] is False

    @pytest.mark.parametrize("collection", SUSPICIOUS_IP)
    @pytest.mark.parametrize("bad", ["not-an-ip", "198.51.100", "198.51.100.300", sha1("x")])
    def test_a_suspicious_ip_id_that_is_not_an_ip_is_refused_by_position_before_any_request(
        self, collection: str, bad: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # A malformed IP answers 400, or 500 on tor_node - never sent.
        run(_action(), [], params(collection, bad))
        assert [p for p in paths(gib_session) if p.startswith(f"/api/v2/{collection}")] == []
        (row,) = rows(action_output)
        assert row["position"] == 1 and row["found"] is False and row["id"] is None

    def test_a_phishing_group_500_is_a_per_id_failure_never_not_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # attacks/phishing_group answers an unknown id with 500 text/plain. Unknown is never "not found": the note
        # says the server answered 500 and that this collection also does so for an unknown id.
        gib.fail("by_id", 500, "Internal Server Error", times=1)
        run(_action(), [], params("attacks/phishing_group", sha1("unknown")))
        (row,) = rows(action_output)
        assert row["found"] is False and row["record"] is None
        assert "500" in row["note"] and "unknown id" in row["note"]
        assert "not found" not in row["note"].lower().replace("unknown id", "")


# -- the feed-view route /updated?q=id: -----------------------------------------------------------------------------


class TestFeedViewRoute:
    """13 collections are fetched from one hunting-scoped feed page, never by id."""

    def _ask(self, gib_session: GroupIBTISession, collection: str) -> list[dict]:
        return [
            query_params(r.request)
            for r in gib_session.request_history
            if r.request.url.path.endswith(f"/{collection}/updated")
        ]

    @pytest.mark.parametrize("collection", Q_ID)
    def test_the_exact_record_comes_from_one_feed_page_and_never_from_the_by_id_route(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        rid = _qid_rid(collection)
        record = _qid_record(collection, rid)
        gib.set_updated_pages(collection, [_page([record])])
        run(_action(), [], params(collection, rid))
        (asked,) = self._ask(gib_session, collection)  # one page only: no terminal-page request
        assert "id:" in asked["q"] and rid in asked["q"] and asked.get("apply_hunting_rules") != "0"
        assert gib.calls("by_id") == 0
        (row,) = rows(action_output)
        assert (
            row["found"] is True and str(row["record"]["id"]) == rid
        )  # signature / yara ids are ints, compared as strings

    @pytest.mark.parametrize("collection", Q_ID)
    def test_of_two_items_the_exact_one_is_kept(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        rid, other = _qid_rid(collection, 1), _qid_rid(collection, 2)
        gib.set_updated_pages(collection, [_page([_qid_record(collection, other, 2), _qid_record(collection, rid, 1)])])
        run(_action(), [], params(collection, rid))
        (row,) = rows(action_output)
        assert row["found"] is True and str(row["record"]["id"]) == rid

    @pytest.mark.parametrize("collection", Q_ID)
    def test_two_items_none_exact_is_ambiguous(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        rid = _qid_rid(collection, 1)
        gib.set_updated_pages(
            collection,
            [
                _page([
                    _qid_record(collection, _qid_rid(collection, 2), 2),
                    _qid_record(collection, _qid_rid(collection, 3), 3),
                ])
            ],
        )
        run(_action(), [], params(collection, rid))
        (row,) = rows(action_output)
        assert row["found"] is False and row["record"] is None and "ambiguous" in row["note"]

    @pytest.mark.parametrize("collection", Q_ID)
    def test_one_item_with_another_id_is_a_mismatch(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        rid = _qid_rid(collection, 1)
        gib.set_updated_pages(collection, [_page([_qid_record(collection, _qid_rid(collection, 2), 2)])])
        run(_action(), [], params(collection, rid))
        (row,) = rows(action_output)
        assert row["found"] is False and "differs" in row["note"]  # core/imc.py ID_MISMATCH_NOTE

    @pytest.mark.parametrize("collection", Q_ID)
    def test_no_item_is_not_found_in_the_feed_view_without_a_by_id_fallback(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        run(_action(), [], params(collection, _qid_rid(collection)))
        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        (row,) = rows(action_output)
        assert row["found"] is False and "not found in the feed view" in row["note"]
        assert gib.calls("by_id") == 0  # never by id


class TestPublicLeak:
    def _ask(self, gib_session: GroupIBTISession) -> list[dict]:
        return [
            query_params(r.request)
            for r in gib_session.request_history
            if r.request.url.path.endswith("/osi/public_leak/updated")
        ]

    @pytest.mark.parametrize("bad", ["abc", "g" * 40, LEAK_ID + "0", "*", f"{LEAK_ID[:20]} OR {LEAK_ID[:19]}"])
    def test_a_public_leak_id_must_be_forty_hex(
        self, bad: str, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # The 40-hex rule is public_leak's only.
        run(_action(), [], params("osi/public_leak", bad))
        assert self._ask(gib_session) == []
        (row,) = rows(action_output)
        assert row["found"] is False and row["id"] is None

    def test_a_cut_leak_carries_the_data_note(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.set_updated_pages(
            "osi/public_leak", [_page([{**public_leak(1), "id": LEAK_ID, "dataTruncated": True, "size": 12_400_000}])]
        )
        run(_action(), [], params("osi/public_leak", LEAK_ID))
        (row,) = rows(action_output)
        assert row["record"]["data_note"].startswith("data holds the first 64 KiB of a 12.4 MB text")

    def test_with_the_switch_on_the_leak_dump_and_matches_stay_as_delivered(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = {**public_leak(1), "id": LEAK_ID}
        gib.set_updated_pages("osi/public_leak", [_page([record])])
        run(_action(), [], params("osi/public_leak", LEAK_ID, **{"Mask sensitive data": "true"}))
        (row,) = rows(action_output)
        assert row["record"]["data"] == record["data"] and row["record"]["matches"] == record["matches"]


# -- masking, caps, size guard -----------------------------------------------------------------------------------------


class TestRecordContent:
    # Records are served by `_serve` (feed view for the seven).
    def test_by_default_the_record_arrives_as_delivered(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = account_group(1)
        _serve(gib, "compromised/account_group", record)
        run(_action(), [], params("compromised/account_group", record["id"]))
        (row,) = rows(action_output)
        assert row["record"]["password"] == "Synthetic-Pass-1!"

    def test_with_the_switch_on_the_collection_rules_mask_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = account_group(1)
        _serve(gib, "compromised/account_group", record)
        run(_action(), [], params("compromised/account_group", record["id"], **{"Mask sensitive data": "true"}))
        (row,) = rows(action_output)
        assert row["record"]["password"] == "********" and "Synthetic-Pass-1!" not in json.dumps(result(action_output))

    def test_a_string_over_the_cap_is_cut_with_a_marker(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = {**forums(1), "message": "m" * 70_000}
        _serve(gib, "darkweb/forums", record)
        run(_action(), [], params("darkweb/forums", record["id"]))
        (row,) = rows(action_output)
        assert row["record"]["message"].endswith("[omitted 4464 chars]")

    def test_records_that_would_exceed_the_result_budget_are_omitted_with_a_note(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # One record per id; three ~400 KB records against a 1 MB x 0.8 budget - at least one is omitted, the run
        # still returns its JSON.
        ids = [sha1(f"big-{n}") for n in range(3)]
        for rid in ids:
            gib.set_record(
                "hi/open_threats", rid, {**forums(1), "id": rid, **{f"f{k}": "b" * 60_000 for k in range(7)}}
            )
        run(_action(), [], params("hi/open_threats", ",".join(ids)), input_context={"max_json_result_size": 1})
        out = result(action_output)
        omitted = [r for r in out["records"] if r["found"] and r["record"] is None]
        assert omitted and all("omitted" in r["note"] for r in omitted)
        assert any("omitted" in n for n in out["notes"])


# -- the case insight, the output message, the logs --------------------------------------------------------------------


class TestSurfaces:
    # The multi-id surface tests run on a by-id collection; the masking ones are served by `_serve`.
    def test_one_case_insight_per_run_one_line_per_record_never_a_body(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        a, b = forums(1), {**forums(2), "id": sha1("forum-b")}
        gib.set_record("hi/open_threats", a["id"], a)
        gib.set_record("hi/open_threats", b["id"], b)
        missing = sha1("missing")
        run(_action(), [], params("hi/open_threats", f"{a['id']},{b['id']},{missing}"))
        ((title, content),) = platform.case_insights
        assert "hi/open_threats" in title + content
        lines = [line for line in content.splitlines() if line.strip()]
        assert any(a["id"] in line for line in lines) and any(b["id"] in line for line in lines)
        assert any(missing in line and "not found" in line for line in lines)
        assert a["message"] not in content and "Synthetic forum post" not in content  # never the body
        assert platform.insights == []  # a case insight, not an entity insight

    def test_the_insight_shows_a_card_as_bin_and_last_four_whatever_the_switch(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {**bank_card_group(1), "cardInfo": {**bank_card_group(1)["cardInfo"], "number": PAN}}
        _serve(gib, "compromised/bank_card_group", record)
        run(_action(), [], params("compromised/bank_card_group", record["id"]))
        ((title, content),) = platform.case_insights
        assert PAN not in title + content and "411111" in content
        assert rows(action_output)[0]["record"]["cardInfo"]["number"] == PAN  # the result follows the switch (off)

    def test_create_insight_off_writes_none(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = forums(1)
        gib.set_record("hi/open_threats", record["id"], record)
        run(_action(), [], params("hi/open_threats", record["id"], **{"Create insight": "false"}))
        assert platform.case_insights == [] and rows(action_output)[0]["found"] is True

    def test_the_output_message_carries_counts_and_ids_never_a_title(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = forums(1)
        gib.set_record("hi/open_threats", record["id"], record)
        run(_action(), [], params("hi/open_threats", f"{record['id']},{sha1('missing')}"))
        message = action_output.results.output_message
        assert "1 of 2" in message  # text: "Found 1 of 2 records in hi/open_threats ..."
        assert record["topic"] not in message and record["message"] not in message

    def test_no_record_value_reaches_the_log(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        record = account_group(1)
        _serve(gib, "compromised/account_group", record)
        with caplog.at_level("DEBUG"):
            run(_action(), [], params("compromised/account_group", record["id"]))
        for value in ("Synthetic-Pass-1!", record["login"], record["service"]["domain"]):
            assert value not in caplog.text, value


# -- the definition ----------------------------------------------------------------------------------------------------


def test_the_definition_declares_the_parameters_and_the_schema() -> None:
    _action()
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "get_ti_record.yaml").read_text(encoding="utf-8"))
    assert doc["name"] == "Get TI Record by ID" and doc["script_result_name"] == "is_success"
    params_ = {p["name"]: p for p in doc["parameters"]}
    assert set(params_) == {"Collection", "Record IDs", "Mask sensitive data", "Create insight"}
    assert params_["Collection"]["type"] == "string" and params_["Collection"]["is_mandatory"] is True  # no dropdown
    assert params_["Record IDs"]["is_mandatory"] is True
    assert (
        params_["Mask sensitive data"]["type"] == "boolean"
        and str(params_["Mask sensitive data"]["default_value"]).lower() == "false"
    )
    assert (
        params_["Create insight"]["type"] == "boolean"
        and str(params_["Create insight"]["default_value"]).lower() == "true"
    )
    assert json.loads(doc["simulation_data_json"]) == {"Entities": []}
    example = json.loads(result_example(doc))
    assert set(example) == TOP_KEYS and all(set(r) == ROW_KEYS for r in example["records"])
    # Scope: the Search TI flow - the description says it is not part of the IoC chain.
    assert "Search TI" in doc["description"]


def test_the_script_name_constant_and_the_action_count() -> None:
    # 14 action definitions.
    _action()
    from group_ib_ti.core.config import Config

    assert Config.GC_GET_TI_RECORD_SCRIPT_NAME == "Get TI Record by ID"
    assert len(list((INTEGRATION_PATH / "actions").glob("*.yaml"))) == 14
