"""In-memory stand-in for the Group-IB TI API, fed from the fixtures under tests/fixtures.

Every fixture is synthetic, written by tests/fixtures/generate.py from documented response shapes
(see tests/fixtures/ti/INDEX.md). The product object holds the state a test wants the API to be
in; the routes in session.py read from it.
"""

from __future__ import annotations

import json
import pathlib
from typing import Any

FIXTURES: pathlib.Path = pathlib.Path(__file__).parents[1] / "fixtures"
TI_FIXTURES: pathlib.Path = FIXTURES / "ti"


def load_fixture(name: str, product: str = "ti") -> Any:
    """Load a fixture body by file name, e.g. ``load_fixture("search_200_ip.json")``."""
    return json.loads((FIXTURES / product / name).read_text(encoding="utf-8"))


class MockGroupIBTI:
    """State of the mocked TI API for one test.

    Defaults reproduce a quiet, fully granted account: the full granted-collections list, the
    sequence_list bodies of the API's shape, and an empty terminal page for any feed nobody configured.
    Tests override what they need with the ``set_*`` helpers.
    """

    def __init__(self) -> None:
        self.granted_collections: list[dict[str, Any]] = load_fixture("granted_collections.json")
        self.sequence_list_all: dict[str, Any] = load_fixture("sequence_list_all.json")
        # collection -> scoped sequence_list body ({"list": {collection: cursor}})
        self.sequence_list_scoped: dict[str, dict[str, Any]] = {
            "ioc/primary": load_fixture("paging_sequence_list_bootstrap.json"),
            "malware/cnc": load_fixture("sequence_list_malware_cnc.json"),
        }
        # q -> /search body (a list, or None for the API's literal ``null`` no-hit answer)
        self.search_results: dict[str, Any] = {}
        # collection -> pages served in order by GET <collection>/updated
        self._updated_pages: dict[str, list[dict[str, Any]]] = {}
        self._updated_served: dict[str, int] = {}
        # (collection, id) -> bare record for GET <collection>/{id}
        self.records: dict[tuple[str, str], dict[str, Any]] = {}
        # The PDF routes. report id -> body text for GET common/threat/<id>/pdf; the hi/analytic
        # `file.name` ("/<id>/file/<hash>") -> body text for GET hi/analytic/<id>/file/<hash>. Served as the
        # raw bytes of the text (the live Content-Type is application/pdf or application/octet-stream - the
        # body's magic, not the header, decides whether it is a PDF).
        self.threat_pdfs: dict[str, str] = {}
        self.analytic_pdfs: dict[str, str] = {}
        # IMC. `imc/incidents/updated` pages served in order (the terminal page echoes the sent token,
        # as the live API does); every request's params are recorded. incident id -> body for `imc/incidents/<id>`;
        # (incident id, path segment) -> pages served in order for `imc/incidents/<id>/matches/<segment>`
        # (default: `{"matches": []}`).
        self._imc_pages: list[dict[str, Any]] = []
        self._imc_served = 0
        self.imc_requests: list[dict[str, str]] = []
        self.incidents: dict[str, dict[str, Any]] = {}
        self._imc_matches: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._imc_matches_served: dict[tuple[str, str], int] = {}
        self.imc_matches_requests: list[tuple[str, str, dict[str, str]]] = []
        # called before every IMC route answers (e.g. to advance a fake clock)
        self.on_imc = None
        # (method, route tail) -> (status, body) for utils/graph/*
        self.graph: dict[str, tuple[int, Any]] = {
            "ip": (200, load_fixture("graph_ip_200.json")),
            "domain": (200, load_fixture("graph_domain_200.json")),
        }
        # queried value (the `ip=` / `domain=` parameter) -> (status, body), consulted before `graph[kind]`:
        # Get WHOIS walks a host name down to its registrable domain, so one run asks several values
        self.graph_by_value: dict[str, tuple[int, Any]] = {}
        # called before every GET utils/graph/* is answered (e.g. to advance a fake clock)
        self.on_graph = None
        # "ip" | "domain" -> (status, body) for POST scoring/*
        self.scoring: dict[str, tuple[int, Any]] = {
            "ip": (200, load_fixture("scoring_ip_200.json")),
            "domain": (200, load_fixture("scoring_domain_200.json")),
        }
        # The live API echoes every value it was sent (an unknown value is riskScore 0 = no data); the
        # route fills the fixture up that way unless a test switches it off to reproduce a misroute.
        self.scoring_echo = True
        # every (collection, params) GET <collection>/updated received, in order
        self.updated_requests: list[tuple[str, dict[str, str]]] = []
        # called before every GET <collection>/updated is answered (e.g. to advance a fake clock)
        self.on_updated = None
        # called before every GET /search is answered (a fake clock times the /search answer)
        self.on_search = None
        # called with (collection, params) after the request is recorded; may raise (the byte cap)
        self.updated_hook = None
        # collection -> records served by cursor (`set_cursor_feed`)
        self._cursor_feeds: dict[str, list[dict[str, Any]]] = {}
        self._cursor_rules: dict[str, tuple[str, bool]] = {}
        self._cursor_empty_top: dict[str, int | None] = {}
        # Collection -> (params, record) -> bool, the server-side filter a cursor feed applies to every
        # request (`set_cursor_feed(match=...)`); None serves every record.
        self._cursor_match: dict[str, Any] = {}
        # route name -> (status, body) served instead of the normal answer; `after` lets the first
        # N calls of that route succeed (e.g. a 503 on the second /updated page)
        self._faults: dict[str, tuple[int, Any, int, int | None]] = {}
        self._sequences: dict[str, list[tuple[int, Any]]] = {}
        self._raises: dict[str, tuple[BaseException, int, int]] = {}  # route -> (exception, after, times)
        self._route_calls: dict[str, int] = {}
        # Collection -> (status | exception, body, calls left | None) for GET <collection>/updated only -
        # Search TI asks a list of collections, so a fault has to be aimed at one of them.
        self._collection_faults: dict[str, list] = {}

    # -- configuration helpers -----------------------------------------------------------

    def set_search_result(self, query: str, body: Any) -> None:
        """Answer GET /search?q=<query> with ``body`` (``None`` reproduces the no-hit ``null``)."""
        self.search_results[query] = body

    def set_updated_pages(self, collection: str, pages: list[dict[str, Any]]) -> None:
        """Serve ``pages`` in order for GET <collection>/updated, then the terminal empty page."""
        self._updated_pages[collection] = list(pages)
        self._updated_served[collection] = 0

    def set_paging_sequence(self, collection: str) -> list[dict[str, Any]]:
        """Serve the four-response ioc/primary drain (3 portions + empty) for ``collection``.

        23 records, cursors chained exactly as the API returned them. Returns the pages so a
        test can compute expected values from them.
        """
        pages = [
            load_fixture("paging_ioc_primary_portion_1.json"),
            load_fixture("paging_ioc_primary_portion_2.json"),
            load_fixture("paging_ioc_primary_portion_3_final.json"),
            load_fixture("paging_ioc_primary_portion_4_empty_terminal.json"),
        ]
        self.set_updated_pages(collection, pages)
        return pages

    def set_record(self, collection: str, record_id: str, body: dict[str, Any]) -> None:
        self.records[(collection, record_id)] = body

    def set_threat_pdf(self, report_id: str, body: str) -> None:
        """The body ``GET common/threat/<id>/pdf`` serves (apt/threat and hi/threat ids alike)."""
        self.threat_pdfs[report_id] = body

    def set_analytic_pdf(self, file_name: str, body: str) -> None:
        """The body ``GET hi/analytic/<id>/file/<hash>`` serves for an hi/analytic record's ``file.name``."""
        self.analytic_pdfs[file_name.strip("/")] = body

    def set_imc_pages(self, pages: list[dict[str, Any]]) -> None:
        """Serve ``pages`` in order for GET imc/incidents/updated, then the terminal page (empty, the sent token
        echoed)."""
        self._imc_pages = list(pages)
        self._imc_served = 0

    def set_incident(self, incident: dict[str, Any]) -> None:
        self.incidents[str(incident["id"]).lower()] = incident

    def set_imc_matches(self, incident_id: str, segment: str, pages: list[dict[str, Any]]) -> None:
        """Serve ``pages`` in order for GET imc/incidents/<id>/matches/<segment>; a walk that runs past them gets
        `{"matches": []}`."""
        self._imc_matches[(incident_id.lower(), segment)] = list(pages)
        self._imc_matches_served[(incident_id.lower(), segment)] = 0

    def imc_updated(self, params: dict[str, str]) -> dict[str, Any]:
        self.imc_requests.append(params)
        if self.on_imc is not None:
            self.on_imc()
        if self._imc_served < len(self._imc_pages):
            self._imc_served += 1
            return self._imc_pages[self._imc_served - 1]
        return {"incidents": [], "nextSyncToken": params.get("syncToken", "")}

    def imc_matches(self, incident_id: str, segment: str, params: dict[str, str]) -> dict[str, Any]:
        self.imc_matches_requests.append((incident_id, segment, params))
        if self.on_imc is not None:
            self.on_imc()
        key = (incident_id.lower(), segment)
        pages = self._imc_matches.get(key, [])
        index = self._imc_matches_served.get(key, 0)
        if index < len(pages):
            self._imc_matches_served[key] = index + 1
            return pages[index]
        return {"matches": []}

    def fail(
        self, route: str, status: int = 500, body: Any = None, *, after: int = 0, times: int | None = None
    ) -> None:
        """Make ``route`` (``updated``, ``search``, ``sequence_list``, ``granted_collections``,
        ``graph``, ``scoring``, ``by_id``) answer ``(status, body)`` once ``after`` calls went through -
        for ``times`` calls (e.g. one collection's route not granted), or for ever."""
        if body is None and status != 200:
            body = {"code": status, "message": "synthetic fault"}
        self._faults[route] = (status, body, after, times)

    def fail_sequence(self, route: str, answers: list[tuple[int, Any]]) -> None:
        """Serve ``answers`` (status, body) one per call of ``route``, in order, then answer normally
        (e.g. a 400 on the first scoring POST and a 403 on the second)."""
        self._sequences[route] = list(answers)

    def raise_on(self, route: str, exc: BaseException, *, after: int = 0, times: int = 1) -> None:
        """Make calls ``after``..``after+times-1`` of ``route`` raise ``exc`` from the transport (what a
        dropped connection, a read timeout or a TLS failure look like to the client, below ciaops)."""
        self._raises[route] = (exc, after, times)

    def drop_connection(self, route: str, *, after: int = 0, times: int = 1) -> None:
        """A ``requests`` connection error on the given calls of ``route``."""
        import requests

        self.raise_on(route, requests.exceptions.ConnectionError("synthetic connection drop"), after=after, times=times)

    def fail_collection(
        self, collection: str, status: int = 500, body: Any = None, *, times: int | None = None
    ) -> None:
        """Make GET ``collection``/updated - and no other collection - answer ``(status, body)``, for ``times`` calls
        or for ever."""
        if body is None and status != 200:
            body = {"code": status, "message": "synthetic fault"}
        self._collection_faults[collection] = [status, body, times]

    def drop_collection(self, collection: str, *, times: int | None = None) -> None:
        """A ``requests`` connection error on GET ``collection``/updated only."""
        import requests

        self._collection_faults[collection] = [
            requests.exceptions.ConnectionError("synthetic connection drop"),
            None,
            times,
        ]

    def collection_fault(self, collection: str, params: dict[str, str]) -> tuple[Any, Any] | None:
        """Called by the /updated route: the fault to serve for this collection, or None. The request is recorded
        (``updated_requests``) and the clock hook runs, like for a served page."""
        fault = self._collection_faults.get(collection)
        if fault is None or fault[2] == 0:
            return None
        if fault[2] is not None:
            fault[2] -= 1
        self.updated_requests.append((collection, params))
        if self.on_updated is not None:
            self.on_updated()
        return fault[0], fault[1]

    def calls(self, route: str) -> int:
        """How many times a session route was hit (raised calls included - the session records no
        history for a request whose route raised)."""
        return self._route_calls.get(route, 0)

    def raising(self, route: str) -> BaseException | None:
        """Called by a session route before anything else: the exception this call must raise, or None."""
        planned = self._raises.get(route)
        if planned is None:
            return None
        exc, after, times = planned
        calls = self._route_calls.get(route, 0)
        if after <= calls < after + times:
            self._route_calls[route] = calls + 1
            return exc
        return None

    def fault_for(self, route: str) -> tuple[int, Any] | None:
        """Called by every session route; returns the fault to serve, or None."""
        calls = self._route_calls.get(route, 0)
        self._route_calls[route] = calls + 1
        if self._sequences.get(route):
            return self._sequences[route].pop(0)
        fault = self._faults.get(route)
        if fault and calls >= fault[2] and (fault[3] is None or calls < fault[2] + fault[3]):
            return fault[0], fault[1]
        return None

    def set_feed(self, collection: str, pages: list[dict[str, Any]], cursor: int | str) -> None:
        """A whole feed for one test: the dated cursor ``sequence_list?collection=`` returns, and
        the ``/updated`` pages served in order (the empty terminal page is implicit)."""
        self.sequence_list_scoped[collection] = {"list": {collection: cursor}}
        self.set_updated_pages(collection, pages)

    # -- what the routes call ------------------------------------------------------------

    def set_cursor_feed(
        self,
        collection: str,
        records: list[dict[str, Any]],
        cursor: int | str | None = None,
        *,
        top: str = "last",
        hide_seq: bool = False,
        empty_top: int | None = None,
        match=None,
    ) -> None:
        """A feed served the way the live API pages it: items strictly **after** the sent ``seqUpdate`` in feed order,
        at most ``limit`` of them, the top-level ``seqUpdate`` = the last item's, ``count`` = the records left after the
        sent cursor; an exhausted feed answers no items and echoes the cursor. Records may share a ``seqUpdate`` (a
        tie) - the exclusive cursor then skips the mates a page boundary split.

        ``top`` picks the top-level ``seqUpdate``: ``last`` (the last item's, most feeds), ``min`` (the page minimum -
        ``darkweb/forums``) or ``echo`` (the sent cursor, a broken server). ``hide_seq`` serves the items without their
        ``seqUpdate`` (``compromised/breacheddb``); the feed is still ordered by it. ``empty_top`` is the top-level
        ``seqUpdate`` of the exhausted (empty) page instead of the echoed cursor - live ``compromised/breacheddb``
        answers ``0`` there. ``match(params, record)`` is the server-side filter: only the records it accepts for the
        request's parameters are served and counted."""
        self._cursor_feeds[collection] = sorted(records, key=lambda r: int(r["seqUpdate"]))
        self._cursor_rules[collection] = (top, hide_seq)
        self._cursor_empty_top[collection] = empty_top
        self._cursor_match[collection] = match
        if cursor is not None:
            self.sequence_list_scoped[collection] = {"list": {collection: cursor}}

    def _cursor_page(self, collection: str, params: dict[str, str]) -> dict[str, Any]:
        records = self._cursor_feeds[collection]
        match = self._cursor_match.get(collection)
        if match is not None:
            records = [r for r in records if match(params, r)]
        after = int(params.get("seqUpdate") or 0)
        left = [r for r in records if int(r["seqUpdate"]) > after]
        limit = int(params.get("limit") or 100)
        items = left[:limit]
        rule, hide_seq = self._cursor_rules.get(collection, ("last", False))
        if not items and self._cursor_empty_top.get(collection) is not None:
            top = self._cursor_empty_top[collection]
        elif not items or rule == "echo":
            top = after
        elif rule == "min":
            top = min(int(r["seqUpdate"]) for r in items)
        else:
            top = items[-1]["seqUpdate"]
        if hide_seq:
            items = [{k: v for k, v in r.items() if k != "seqUpdate"} for r in items]
        return {"count": len(left), "items": items, "seqUpdate": top}

    def updated(self, collection: str, params: dict[str, str]) -> dict[str, Any]:
        self.updated_requests.append((collection, params))
        if self.on_updated is not None:
            self.on_updated()
        if self.updated_hook is not None:
            self.updated_hook(collection, params)  # may raise, e.g. the transport cap on a page that is too large
        if collection in self._cursor_feeds:
            return self._cursor_page(collection, params)
        pages = self._updated_pages.get(collection)
        index = self._updated_served.get(collection, 0)
        if pages and index < len(pages):
            self._updated_served[collection] = index + 1
            return pages[index]
        cursor = params.get("seqUpdate")
        return {"count": 0, "items": [], "seqUpdate": int(cursor) if cursor and cursor.isdigit() else cursor}

    def sequence_list(self, params: dict[str, str]) -> dict[str, Any]:
        collection = params.get("collection")
        if collection and collection in self.sequence_list_scoped:
            return self.sequence_list_scoped[collection]
        if collection:
            return {"list": {collection: self.sequence_list_all["list"].get(collection, 1)}}
        return self.sequence_list_all
