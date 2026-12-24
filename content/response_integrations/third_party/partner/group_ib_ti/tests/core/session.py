"""Mock HTTP session that routes Group-IB TI API calls to the MockGroupIBTI product.

Built on the integration_testing framework's MockSession: every call is recorded in
``session.request_history`` and answered by the route whose path pattern matches.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession

from .product import MockGroupIBTI

API_PREFIX = "/api/v2"


def query_params(request: MockRequest) -> dict[str, str]:
    """Merge the URL query and the ``params`` kwarg.

    ciaops passes ``params`` as a dict, the former cyberintegrations SDK as a url-encoded string;
    both are accepted.
    """
    merged: dict[str, str] = {k: v[-1] for k, v in urllib.parse.parse_qs(request.url.query).items()}
    params = request.kwargs.get("params")
    if isinstance(params, str):
        merged.update({k: v[-1] for k, v in urllib.parse.parse_qs(params).items()})
    elif isinstance(params, dict):
        merged.update({k: str(v) for k, v in params.items() if v is not None})
    return merged


def query_params_multi(request: MockRequest) -> dict[str, str]:
    """``query_params`` that keeps every value of a repeated key, comma-joined (IMC filters are sent as repeated
    ``filter.statuses=…&filter.statuses=…``; the shared helper keeps only the last one)."""
    values: dict[str, list[str]] = {}

    def add(pairs) -> None:
        for key, value in pairs:
            if value is not None:
                values.setdefault(key, []).append(str(value))

    add(urllib.parse.parse_qsl(request.url.query))
    params = request.kwargs.get("params")
    if isinstance(params, str):
        add(urllib.parse.parse_qsl(params))
    elif isinstance(params, dict):
        add((k, item) for k, v in params.items() for item in (v if isinstance(v, (list, tuple)) else [v]))
    elif isinstance(params, (list, tuple)):
        add(params)
    return {key: ",".join(items) for key, items in values.items()}


def json_body(request: MockRequest) -> Any:
    """Decode a POST body sent as ``json=`` or ``data=``."""
    if request.kwargs.get("json") is not None:
        return request.kwargs["json"]
    data = request.kwargs.get("data")
    if isinstance(data, (str, bytes)):
        try:
            return json.loads(data)
        except ValueError:
            return data
    return data


class GroupIBTISession(MockSession[MockRequest, MockResponse, MockGroupIBTI]):
    """requests.Session replacement handed to the Group-IB SDK poller."""

    def __init__(self, product: MockGroupIBTI | None = None) -> None:
        super().__init__(product or MockGroupIBTI())

    @property
    def product(self) -> MockGroupIBTI:
        return self._product

    def get_routed_functions(self):  # noqa: D102 - framework hook
        return [
            self.imc_updated,
            self.imc_matches,
            self.imc_by_id,
            self.granted_collections,
            self.sequence_list,
            self.search,
            self.graph_lookup,
            self.graph_pivot,
            self.scoring,
            self.updated,
            self.threat_pdf,
            self.analytic_pdf,
            self.by_id,
        ]

    # -- IMC -------------------------------------------------------------------------

    @router.get(rf"{API_PREFIX}/imc/incidents/updated")
    def imc_updated(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("imc_updated")
        if planned is not None:
            raise planned
        fault = self.product.fault_for("imc_updated")
        if fault:
            # every request sent is recorded, answered or refused - a rejected token is a request the connector made
            self.product.imc_requests.append(query_params_multi(request))
            return MockResponse(fault[1], status_code=fault[0])
        return MockResponse(self.product.imc_updated(query_params_multi(request)))

    @router.get(rf"{API_PREFIX}/imc/incidents/[^/]+/matches/[^/]+")
    def imc_matches(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("imc_matches")
        if planned is not None:
            raise planned
        fault = self.product.fault_for("imc_matches")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        parts = request.url.path[len(API_PREFIX) + 1 :].split("/")  # imc / incidents / <id> / matches / <segment>
        return MockResponse(self.product.imc_matches(parts[2], parts[4], query_params(request)))

    @router.get(rf"{API_PREFIX}/imc/incidents/(?!updated$)[^/]+$")
    def imc_by_id(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("imc_by_id")
        if planned is not None:
            raise planned
        fault = self.product.fault_for("imc_by_id")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        incident_id = request.url.path.rsplit("/", 1)[-1]
        incident = self.product.incidents.get(incident_id.lower())
        if incident is None:
            return MockResponse({"code": 5, "message": "not found", "details": []}, status_code=404)
        return MockResponse(incident)

    @router.get(rf"{API_PREFIX}/common/threat/[^/]+/pdf")
    def threat_pdf(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("threat_pdf")
        if planned is not None:
            raise planned
        fault = self.product.fault_for("threat_pdf")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        report_id = request.url.path[len(API_PREFIX) + 1 :].split("/")[2]
        body = self.product.threat_pdfs.get(report_id)
        if body is None:
            return MockResponse({"code": 404, "message": "Not Found"}, status_code=404)
        return MockResponse(body)

    @router.get(rf"{API_PREFIX}/hi/analytic/[^/]+/file/[^/]+")
    def analytic_pdf(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("analytic_pdf")
        if planned is not None:
            raise planned
        fault = self.product.fault_for("analytic_pdf")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        file_name = request.url.path[len(API_PREFIX) + 1 + len("hi/analytic/") :]
        body = self.product.analytic_pdfs.get(file_name)
        if body is None:
            return MockResponse({"code": 404, "message": "Not Found"}, status_code=404)
        return MockResponse(body)

    @router.get(rf"{API_PREFIX}/user/granted_collections")
    def granted_collections(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("granted_collections")
        if planned is not None:
            raise planned
        fault = self.product.fault_for("granted_collections")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        return MockResponse(self.product.granted_collections)

    @router.get(rf"{API_PREFIX}/sequence_list")
    def sequence_list(self, request: MockRequest) -> MockResponse:
        fault = self.product.fault_for("sequence_list")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        return MockResponse(self.product.sequence_list(query_params(request)))

    @router.get(rf"{API_PREFIX}/search")
    def search(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("search")  # A deadline stop or a drop on /search
        if planned is not None:
            raise planned
        if self.product.on_search is not None:
            self.product.on_search()
        fault = self.product.fault_for("search")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        query = query_params(request).get("q", "")
        # The live API answers a no-hit search with the 4-byte body ``null``, HTTP 200.
        return MockResponse(self.product.search_results.get(query))

    @router.get(rf"{API_PREFIX}/utils/graph/(ip|domain)")
    def graph_lookup(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("graph")  # A transport-level ResponseTooLarge on utils/graph
        if planned is not None:
            raise planned
        fault = self.product.fault_for("graph")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        kind = request.url.path.rsplit("/", 1)[-1]
        if self.product.on_graph is not None:
            self.product.on_graph()
        value = query_params(request).get(kind, "")
        status, body = self.product.graph_by_value.get(value) or self.product.graph[kind]
        return MockResponse(body, status_code=status)

    @router.post(rf"{API_PREFIX}/utils/graph/(find|count-neighbours|count-samples|fetch-nodes-tags|get-nodes-tenures)")
    def graph_pivot(self, request: MockRequest) -> MockResponse:
        fault = self.product.fault_for("graph")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        route = request.url.path.rsplit("/", 1)[-1]
        status, body = self.product.graph[route]
        return MockResponse(body, status_code=status)

    @router.post(rf"{API_PREFIX}/scoring/(ip|domain)")
    def scoring(self, request: MockRequest) -> MockResponse:
        fault = self.product.fault_for("scoring")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        kind = request.url.path.rsplit("/", 1)[-1]
        status, body = self.product.scoring[kind]
        if (
            self.product.scoring_echo
            and status == 200
            and isinstance(body, dict)
            and isinstance(body.get("items"), dict)
        ):
            # Echo every requested value, as the live API does: unknown ones score 0 (= no data).
            requested = (json_body(request) or {}).get("ips" if kind == "ip" else "domains") or []
            items = dict(body["items"])
            for value in requested:
                items.setdefault(value, {kind: value, "riskScore": 0})
            body = {**body, "items": items}
        return MockResponse(body, status_code=status)

    @router.get(rf"{API_PREFIX}/(?!imc/)(.+)/updated")
    def updated(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("updated")
        if planned is not None:
            raise planned
        collection = request.url.path[len(API_PREFIX) + 1 : -len("/updated")]
        fault = self.product.fault_for("updated")
        if fault:
            if fault[0] == 200:  # a scripted 200 is still a served page: record it like a normal one
                self.product.updated_requests.append((collection, query_params(request)))
                if self.product.on_updated is not None:
                    self.product.on_updated()
            return MockResponse(fault[1], status_code=fault[0])
        aimed = self.product.collection_fault(collection, query_params(request))  # One collection's own fault
        if aimed is not None:
            if isinstance(aimed[0], BaseException):
                raise aimed[0]
            return MockResponse(aimed[1], status_code=aimed[0])
        return MockResponse(self.product.updated(collection, query_params(request)))

    @router.get(rf"{API_PREFIX}/(?!imc/)([a-z_]+/[a-z_]+)/(?!updated$)[^/]+")
    def by_id(self, request: MockRequest) -> MockResponse:
        planned = self.product.raising("by_id")
        if planned is not None:
            raise planned
        fault = self.product.fault_for("by_id")
        if fault:
            return MockResponse(fault[1], status_code=fault[0])
        collection, _, record_id = request.url.path[len(API_PREFIX) + 1 :].rpartition("/")
        record = self.product.records.get((collection, record_id))
        if record is None:
            return MockResponse({"code": 5, "message": "not found"}, status_code=404)
        return MockResponse(record)
