"""Get WHOIS (was Get-Graph-Info): utils/graph/ip|domain trimmed to the WHOIS fields, written under GIB_TI_whois_.

A 404 is "no record" only once some request in the run answered 2xx (else one probe decides); the
IP body is read snake_case-first with a camelCase fallback; PII never reaches the result.
"""

from __future__ import annotations

import json

import pytest
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_whois
from group_ib_ti.core.enrichment import PREFIX_IOC, PREFIX_WHOIS

from ..common import INTEGRATION_PATH, EntityType, result_example
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from .enrich_helpers import EXPIRED_DEADLINE, FakeClock, deadline_in, entity, platform_props, run

IP = "198.51.100.1"
DOMAIN = "example.com"
NOT_FOUND = load_fixture("graph_domain_404_no_data.json")
WHOIS_KEYS = {"entity", "value", "entity_type", "found", "whois", "whois_domain", "notes"}
WHOIS_PROPS = {
    "registrar",
    "created",
    "updated",
    "asn",
    "country",
    "netname",
    "domain",
    "found",
    "checked_at",
    "provider",
    "range",
    "expires",
    "name_servers",
    "too_large",
}
SUMMARY_KEYS = {"entity_type", "total", "looked_up", "found", "skipped", "pending"}
# Planted in the fixtures: registrant and RIR contact data, the raw WHOIS text, the person object's handle.
PII = (
    "+1-555-0100",
    "+1-555-0101",
    "+1.5550100",
    "+1.5550101",
    "example.invalid",
    "Registrant Person",
    "Synthetic Person",
    "1 Synthetic Street",
    "SP1-SYNTH",
    "DomainName: EXAMPLE.COM",
    "inetnum: ",
    '"values"',
    '"values_raw"',
    '"response"',
    '"md5"',
    "hostmaster",
    "dmarc",
    "mailto",  # the SOA / TXT mailboxes planted inside the dns values
    "Synthetic Province",
    "Synthetic City",
    "SYN-ZIP",
    "Synthetic Org",
)  # python-whois history labels


def _paths(gib_session: GroupIBTISession) -> list[tuple[str, dict]]:
    return [(r.request.url.path, query_params(r.request)) for r in gib_session.request_history]


def _domain_body(mutate) -> dict:
    """The domain fixture after ``mutate(body)`` - the inner shape drifted, the top-level keys intact."""
    body = load_fixture("graph_domain_200.json")
    mutate(body)
    return body


def _ip_body(mutate) -> dict:
    body = load_fixture("graph_ip_200.json")
    mutate(body)
    return body


def _rename_parsed_field(body: dict) -> None:
    for server in body["whois"] + body["whois_history"]:
        server["parsed"] = [{"name": e["field"], "value": e["value"]} for e in server["parsed"]]


def _rename_parsed(body: dict) -> None:
    for server in body["whois"]:
        server["records"] = server.pop("parsed")


def _rename_ip_summary(body: dict) -> None:
    body["summary"] = body.pop("whois_summary")
    body["summaryV2"] = body.pop("whoisSummary")


def _rename_ip_summary_fields(body: dict) -> None:
    body["whois_summary"] = {"autonomous_system": body["whois_summary"]["asn"]}
    body["whoisSummary"] = {"autonomousSystem": body["whoisSummary"]["asn"]}


def _object_ip_summary_values(body: dict) -> None:
    for key in ("whois_summary", "whoisSummary"):
        body[key] = {field: {"v": value} for field, value in body[key].items() if value}


def _object_parsed_values(body: dict) -> None:
    for server in body["whois"]:
        server["parsed"] = [
            {"field": e["field"], "value": [{"v": x} if i % 2 else [x] for i, x in enumerate(e["value"])]}
            for e in server["parsed"]
        ]


def _rename_ip_parsed_field(body: dict) -> None:
    for key in ("whois_history", "whoisHistory"):
        for snapshot in body[key]:
            for obj in snapshot["data"]:
                obj["parsed"] = [{"label": e["field"], "value": e["value"]} for e in obj["parsed"]]


class TestGetWhois:
    def test_ip_and_domain_whois_are_trimmed_written_and_returned(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        run(
            get_whois,
            [
                create_entity(IP, EntityType.ADDRESS),
                create_entity(DOMAIN.upper(), EntityType.HOSTNAME),
                create_entity("admin@example.com", EntityType.USER),
            ],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        result = results.json_output.json_result
        assert set(result["summary"]) == SUMMARY_KEYS
        assert result["summary"] == {
            "entity_type": "whois",
            "total": 3,
            "looked_up": 2,
            "found": 2,
            "skipped": ["admin@example.com"],
            "pending": [],
        }
        by_kind = {e["entity_type"]: e for e in result["entities"]}
        assert set(by_kind) == {"ip", "domain"} and all(set(e) == WHOIS_KEYS for e in result["entities"])

        ip_whois = by_kind["ip"]["whois"]
        assert by_kind["ip"]["found"] is True and by_kind["ip"]["value"] == IP
        assert ip_whois["asn"] == "AS64496" and ip_whois["country"] == "ZZ" and ip_whois["netname"] == "EXAMPLE-NET"
        assert (
            ip_whois["range"] == {"start": "198.51.100.0", "end": "198.51.100.255"} and "history" not in ip_whois
        )  # History dropped
        assert "phone" not in json.dumps(ip_whois)
        # An IP has no registration dates: the graph record's own index stamps (planted 2026-01-20/21) are not shown as
        # them.
        assert ip_whois["created"] is None and ip_whois["updated"] is None and "2026-01-2" not in json.dumps(result)
        # The history projection is gone; nothing from it reaches the result.
        assert "Example Organisation" not in json.dumps(result)

        dom_whois = by_kind["domain"]["whois"]
        assert by_kind["domain"]["found"] is True and by_kind["domain"]["value"] == DOMAIN
        # Live labels: PascalCase `CreationDate` from the registry, read into `created`; the record's own `created_at`
        # is not a WHOIS date.
        assert (
            dom_whois["registrar"] == "Example Registrar"
            and dom_whois["created"] == "2020-01-01T00:00:00Z"
            and dom_whois["expires"] == "2027-01-01T00:00:00Z"
        )
        assert dom_whois["name_servers"] == ["NS1.EXAMPLE", "NS2.EXAMPLE"]
        # projected to the A/AAAA/NS/MX/CNAME records: the SOA (mailbox inside its value) and TXT (DMARC rua=) entries
        # are not carried
        assert dom_whois["dns"] == [
            {"type": "A", "value": "198.51.100.9"},
            {"type": "NS", "value": "ns1.example"},
            {"type": "MX", "value": "10 mx1.example"},
        ]
        assert "2019-06-15" not in json.dumps(result)
        for value in PII:
            assert value not in json.dumps(result), value

        assert _paths(gib_session) == [
            ("/api/v2/utils/graph/ip", {"ip": IP}),
            ("/api/v2/utils/graph/domain", {"domain": DOMAIN}),
        ]
        # Written wholesale under the prefix, is_suspicious untouched. One insight per looked-up entity.
        assert [e.identifier.lower() for e in platform.updated_entities] == [IP, DOMAIN] and [
            w.lower() for w, _, _ in platform.insights
        ] == [IP, DOMAIN]
        props = platform_props(platform, by_kind["domain"])
        assert {k[len(PREFIX_WHOIS) :] for k in props if k.startswith(PREFIX_WHOIS)} == WHOIS_PROPS
        assert (
            props[PREFIX_WHOIS + "registrar"] == "Example Registrar"
            and props[PREFIX_WHOIS + "found"] == "True"
            and props[PREFIX_WHOIS + "asn"] == ""
        )
        # an apex is its own registrable domain; an IP has none
        assert (
            by_kind["domain"]["whois_domain"] == DOMAIN
            and props[PREFIX_WHOIS + "domain"] == DOMAIN
            and by_kind["domain"]["notes"] == []
        )
        assert (
            by_kind["ip"]["whois_domain"] is None
            and platform_props(platform, by_kind["ip"])[PREFIX_WHOIS + "domain"] == ""
        )
        assert (
            props[PREFIX_WHOIS + "created"] == "2020-01-01T00:00:00Z"
            and props[PREFIX_WHOIS + "updated"] == "2025-06-01T00:00:00Z"
        )
        assert platform_props(platform, by_kind["ip"])[PREFIX_WHOIS + "asn"] == "AS64496"
        assert all(not e.is_suspicious and e.is_enriched for e in platform.updated_entities)
        assert "Looked up 2 of 3" in results.output_message and "2 found" in results.output_message

    def test_an_unknown_domain_404_after_a_proven_url_is_not_found(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.graph["domain"] = (404, load_fixture("graph_domain_404_no_data.json"))

        run(
            get_whois,
            [create_entity(IP, EntityType.ADDRESS), create_entity("zzqnotakit98765.example", EntityType.HOSTNAME)],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        (_, dom) = results.json_output.json_result["entities"]
        assert dom["found"] is False and dom["whois"] == {} and dom["notes"] == ["no WHOIS record (HTTP 404)"]
        assert platform_props(platform, dom)[PREFIX_WHOIS + "found"] == "False"
        assert [p for p, _ in _paths(gib_session)] == [
            "/api/v2/utils/graph/ip",
            "/api/v2/utils/graph/domain",
        ]  # no probe needed

    def test_a_404_as_the_first_answer_is_checked_with_one_probe(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.graph["domain"] = (404, load_fixture("graph_domain_404_no_data.json"))

        run(
            get_whois,
            [
                create_entity("zzqnotakit98765.example", EntityType.HOSTNAME),
                create_entity("zzqnotakit98766.example", EntityType.HOSTNAME),
            ],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        assert [e["found"] for e in results.json_output.json_result["entities"]] == [False, False]
        # graph 404 -> probe once -> the URL is proven *and* the probe lists utils/graph -> the second 404 needs no
        # probe.
        assert any(g["collection"] == "utils/graph" for g in gib.granted_collections)
        assert [p for p, _ in _paths(gib_session)] == [
            "/api/v2/utils/graph/domain",
            "/api/v2/user/granted_collections",
            "/api/v2/utils/graph/domain",
        ]

    def test_a_first_domain_404_with_utils_graph_absent_from_the_probe_fails_naming_the_grant(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # The probe proves the base URL, not the WHOIS route. `utils/graph` is an entry of user/granted_collections -
        # when the probe's list lacks it, the domain 404 is a route that is not granted or not exposed, never
        # "no record": FAILED, nothing written.
        gib.graph["domain"] = (404, load_fixture("graph_domain_404_no_data.json"))
        gib.granted_collections = [g for g in gib.granted_collections if g["collection"] != "utils/graph"]
        e = create_entity("zzqnotakit98765.example", EntityType.HOSTNAME)
        e.additional_properties.update({PREFIX_WHOIS + "registrar": "Old Registrar", PREFIX_WHOIS + "found": "True"})

        run(get_whois, [e, create_entity(IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "HTTP 404" in results.output_message
            and "utils/graph" in results.output_message
            and "not granted" in results.output_message
        )
        assert "API URL" in results.output_message and "Ping" in results.output_message
        assert results.json_output.json_result["entities"] == [] and platform.updated_entities == []
        assert (
            e.additional_properties[PREFIX_WHOIS + "registrar"] == "Old Registrar"
            and e.additional_properties[PREFIX_WHOIS + "found"] == "True"
        )
        assert sorted(results.json_output.json_result["summary"]["pending"]) == sorted([IP, "zzqnotakit98765.example"])
        assert [p for p, _ in _paths(gib_session)] == ["/api/v2/utils/graph/domain", "/api/v2/user/granted_collections"]

    def test_an_ip_404_is_never_an_unknown_ip_it_fails_the_run_naming_the_api_url(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # An unknown or invalid IP answers HTTP 200 with every value empty - only a domain ever answers 404. A 404 on
        # utils/graph/ip is the route missing at this API URL (a gateway or proxy rewriting it), so it is the
        # lookup-404 failure, never found: false over the earlier verdict.
        gib.graph["ip"] = (404, {"code": 404, "message": "Not Found"})
        e = create_entity(IP, EntityType.ADDRESS)
        e.additional_properties.update({PREFIX_WHOIS + "asn": "AS64496", PREFIX_WHOIS + "found": "True"})

        run(get_whois, [e])

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "HTTP 404" in results.output_message
            and "API URL" in results.output_message
        )
        # A 404 can also be the route not granted / not exposed (the domain path says
        # so
        # through its probe); an Address-only run has no probe, so the message names both causes - and no server text.
        assert (
            "utils/graph" in results.output_message
            and "not granted" in results.output_message
            and "Ping" in results.output_message
        )
        assert "Not Found" not in results.output_message and "Server said" not in results.output_message
        assert results.json_output.json_result["entities"] == [] and platform.updated_entities == []
        assert (
            e.additional_properties[PREFIX_WHOIS + "asn"] == "AS64496"
            and e.additional_properties[PREFIX_WHOIS + "found"] == "True"
        )
        assert results.json_output.json_result["summary"]["pending"] == [IP]
        # Pinned: an unproven IP 404 does not trigger the user/granted_collections probe - the wording above is the
        # chosen remedy; the probe is the alternative.
        assert [p for p, _ in _paths(gib_session)] == ["/api/v2/utils/graph/ip"]

    def test_an_ip_404_after_a_found_domain_writes_the_domain_and_fails_the_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.graph["ip"] = (404, {"code": 404, "message": "Not Found"})

        run(get_whois, [create_entity(DOMAIN, EntityType.HOSTNAME), create_entity(IP, EntityType.ADDRESS)])

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_FAILED
            and "HTTP 404" in results.output_message
            and "API URL" in results.output_message
        )
        assert "1 of 2" in results.output_message and "were written" in results.output_message
        assert [e.identifier.lower() for e in platform.updated_entities] == [DOMAIN]
        assert [e["entity"] for e in results.json_output.json_result["entities"]] == [DOMAIN]
        assert results.json_output.json_result["summary"]["pending"] == [IP]

    def test_a_404_without_a_proven_url_fails_the_run_naming_the_api_url(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.graph["domain"] = (404, load_fixture("graph_domain_404_no_data.json"))
        gib.fail("granted_collections", 404, {"code": 404, "message": "Not Found"})

        run(
            get_whois,
            [create_entity("zzqnotakit98765.example", EntityType.HOSTNAME), create_entity(IP, EntityType.ADDRESS)],
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "API URL" in results.output_message
        assert results.json_output.json_result["entities"] == [] and platform.updated_entities == []
        assert sorted(results.json_output.json_result["summary"]["pending"]) == sorted([IP, "zzqnotakit98765.example"])

    # -- a host name is reduced to its registrable domain --
    # Live: a host the graph knows answers 200 with is_sld false, empty whois[] and an `sld` hint naming the
    # registrable domain; an unknown deeper host answers 404. WHOIS is per registered domain, so the FQDN as
    # entered would read as "no record" over an earlier verdict.

    def test_a_known_subdomain_is_looked_up_by_the_sld_hint(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.graph_by_value["www.example.com"] = (200, load_fixture("graph_domain_200_subdomain.json"))

        run(get_whois, [create_entity("www.example.com", EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        item = entity(action_output)
        assert item["found"] is True and item["value"] == "www.example.com" and item["whois_domain"] == DOMAIN
        assert item["whois"]["registrar"] == "Example Registrar" and item["whois"]["created"] == "2020-01-01T00:00:00Z"
        assert item["notes"] == [f"WHOIS is per registered domain: looked up {DOMAIN}"]
        assert _paths(gib_session) == [
            ("/api/v2/utils/graph/domain", {"domain": "www.example.com"}),
            ("/api/v2/utils/graph/domain", {"domain": DOMAIN}),
        ]
        props = platform_props(platform, item)
        assert (
            props[PREFIX_WHOIS + "domain"] == DOMAIN
            and props[PREFIX_WHOIS + "registrar"] == "Example Registrar"
            and props[PREFIX_WHOIS + "found"] == "True"
        )

    def test_an_unknown_deep_host_walks_up_the_labels_to_the_registered_domain(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.graph_by_value["mail.corp.example.com"] = (404, NOT_FOUND)
        gib.graph_by_value["corp.example.com"] = (404, NOT_FOUND)

        run(get_whois, [create_entity("mail.corp.example.com", EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        item = entity(action_output)
        assert (
            item["found"] is True
            and item["whois_domain"] == DOMAIN
            and item["whois"]["registrar"] == "Example Registrar"
        )
        assert item["notes"] == [f"WHOIS is per registered domain: looked up {DOMAIN}"]
        # the first 404 of the run is still checked with the one probe; the later 404 of the walk is trusted
        assert _paths(gib_session) == [
            ("/api/v2/utils/graph/domain", {"domain": "mail.corp.example.com"}),
            ("/api/v2/user/granted_collections", {}),
            ("/api/v2/utils/graph/domain", {"domain": "corp.example.com"}),
            ("/api/v2/utils/graph/domain", {"domain": DOMAIN}),
        ]
        assert platform_props(platform, item)[PREFIX_WHOIS + "domain"] == DOMAIN

    def test_the_walk_strips_at_most_three_labels(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        for host in ("a.b.c.d.example.com", "b.c.d.example.com", "c.d.example.com", "d.example.com"):
            gib.graph_by_value[host] = (404, NOT_FOUND)

        run(get_whois, [create_entity("a.b.c.d.example.com", EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False
        item = entity(action_output)
        assert (
            item["found"] is False
            and item["whois"] == {}
            and item["whois_domain"] is None
            and item["notes"] == ["no WHOIS record (HTTP 404)"]
        )
        queried = [p["domain"] for path, p in _paths(gib_session) if path.endswith("/domain")]
        assert queried == [
            "a.b.c.d.example.com",
            "b.c.d.example.com",
            "c.d.example.com",
            "d.example.com",
        ]  # the apex is beyond the bound
        assert [path for path, _ in _paths(gib_session)].count("/api/v2/user/granted_collections") == 1
        assert (
            platform_props(platform, item)[PREFIX_WHOIS + "found"] == "False"
            and platform_props(platform, item)[PREFIX_WHOIS + "domain"] == ""
        )

    def test_the_walk_never_goes_below_two_labels(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.graph["domain"] = (404, NOT_FOUND)

        run(get_whois, [create_entity("zzqnotakit98765.example", EntityType.HOSTNAME)])

        assert entity(action_output)["found"] is False and entity(action_output)["notes"] == [
            "no WHOIS record (HTTP 404)"
        ]
        assert [p for p, _ in _paths(gib_session)] == [
            "/api/v2/utils/graph/domain",
            "/api/v2/user/granted_collections",
        ]  # one GET, no strip

    def test_a_walk_that_ends_on_a_non_sld_answer_without_a_hint_is_not_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        hintless = {**load_fixture("graph_domain_200_subdomain.json"), "name": "x.y.example.com"}
        del hintless["sld"]
        gib.graph_by_value["x.y.example.com"] = (200, hintless)
        gib.graph_by_value["y.example.com"] = (200, {**hintless, "name": "y.example.com"})
        gib.graph_by_value[DOMAIN] = (200, {**hintless, "name": DOMAIN})

        run(get_whois, [create_entity("x.y.example.com", EntityType.HOSTNAME)])

        item = entity(action_output)
        assert item["found"] is False and item["whois_domain"] is None
        assert item["notes"] == ["no registrable domain found above x.y.example.com"]
        assert [p["domain"] for _, p in _paths(gib_session)] == ["x.y.example.com", "y.example.com", DOMAIN]

    def test_a_hint_that_is_not_a_string_or_names_the_value_itself_is_not_followed(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        self_hint = {**load_fixture("graph_domain_200_subdomain.json"), "sld": "www.example.com"}
        odd_hint = {
            **load_fixture("graph_domain_200_subdomain.json"),
            "name": "img.example.com",
            "sld": ["example.com"],
        }
        gib.graph_by_value["www.example.com"] = (200, self_hint)
        gib.graph_by_value["img.example.com"] = (200, odd_hint)

        run(
            get_whois,
            [
                create_entity("www.example.com", EntityType.HOSTNAME),
                create_entity("img.example.com", EntityType.HOSTNAME),
            ],
        )

        # no extra hop on the hint; the walk strips instead and reaches the apex
        assert [p["domain"] for _, p in _paths(gib_session)] == ["www.example.com", DOMAIN, "img.example.com", DOMAIN]
        assert [e["found"] for e in action_output.results.json_output.json_result["entities"]] == [True, True]

    def test_an_sld_hint_answering_404_resumes_the_walk_without_asking_the_same_value_twice(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # A hinted 404 used to end as "no record"; the walk goes on - here the strip
        # candidate is the value that already answered 404, so it is not asked again and the entity is "no record".
        gib.graph_by_value["www.example.com"] = (200, load_fixture("graph_domain_200_subdomain.json"))
        gib.graph_by_value[DOMAIN] = (404, NOT_FOUND)

        run(get_whois, [create_entity("www.example.com", EntityType.HOSTNAME)])

        item = entity(action_output)
        assert item["found"] is False and item["notes"] == ["no WHOIS record (HTTP 404)"]
        assert [p["domain"] for _, p in _paths(gib_session) if "domain" in p] == ["www.example.com", DOMAIN]

    def test_an_sld_hint_answering_404_resumes_the_walk_and_reaches_the_registered_domain(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        apex = {**load_fixture("graph_domain_200.json"), "name": "site.example.com"}
        gib.graph_by_value["img.site.example.com"] = (
            200,
            {**load_fixture("graph_domain_200_subdomain.json"), "name": "img.site.example.com", "sld": DOMAIN},
        )
        gib.graph_by_value[DOMAIN] = (404, NOT_FOUND)  # the hint is wrong
        gib.graph_by_value["site.example.com"] = (200, apex)

        run(get_whois, [create_entity("img.site.example.com", EntityType.HOSTNAME)])

        item = entity(action_output)
        assert item["found"] is True and item["whois_domain"] == "site.example.com"
        assert [p["domain"] for _, p in _paths(gib_session) if "domain" in p] == [
            "img.site.example.com",
            DOMAIN,
            "site.example.com",
        ]
        assert [path for path, _ in _paths(gib_session)].count(
            "/api/v2/user/granted_collections"
        ) == 0  # the host's 200 already proved the URL
        assert platform_props(platform, item)[PREFIX_WHOIS + "domain"] == "site.example.com"

    # -- the server's `sld` hint is checked like any value before it is sent or written --

    def test_a_unicode_sld_hint_is_sent_in_its_punycode_form(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        # Live: the graph returns an IDN's `name` in Unicode and answers 404 to a Unicode query; `sld` may follow suit.
        host, apex = "www.xn--bcher-kva.example", "xn--bcher-kva.example"
        gib.graph_by_value[host] = (
            200,
            {**load_fixture("graph_domain_200_subdomain.json"), "name": "www.bücher.example", "sld": "bücher.example"},
        )
        gib.graph_by_value[apex] = (200, {**load_fixture("graph_domain_200.json"), "name": "bücher.example"})

        run(get_whois, [create_entity("www.bücher.example", EntityType.HOSTNAME)])

        item = entity(action_output)
        assert item["found"] is True and item["whois_domain"] == apex
        assert [p["domain"] for _, p in _paths(gib_session)] == [host, apex]
        assert platform_props(platform, item)[PREFIX_WHOIS + "domain"] == apex  # never the server's spelling

    def test_an_sld_hint_that_is_not_a_suffix_of_the_host_is_ignored_and_the_walk_strips(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.graph_by_value["www.site.example"] = (
            200,
            {**load_fixture("graph_domain_200_subdomain.json"), "name": "www.site.example", "sld": "other.example"},
        )
        gib.graph_by_value["site.example"] = (200, {**load_fixture("graph_domain_200.json"), "name": "site.example"})

        run(get_whois, [create_entity("www.site.example", EntityType.HOSTNAME)])

        item = entity(action_output)
        assert item["found"] is True and item["whois_domain"] == "site.example"
        assert [p["domain"] for _, p in _paths(gib_session)] == [
            "www.site.example",
            "site.example",
        ]  # other.example never asked
        assert platform_props(platform, item)[PREFIX_WHOIS + "domain"] == "site.example"

    def test_an_sld_hint_idna_cannot_round_trip_is_ignored(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # `xn--strae-oqa.example` is the IDNA 2008 form of straße.example; the codec maps the hint to strasse.example,
        # which is another name - and not a suffix of the host either, so the walk strips instead.
        host, apex = "www.xn--strae-oqa.example", "xn--strae-oqa.example"
        gib.graph_by_value[host] = (
            200,
            {**load_fixture("graph_domain_200_subdomain.json"), "name": host, "sld": "straße.example"},
        )
        gib.graph_by_value[apex] = (200, {**load_fixture("graph_domain_200.json"), "name": apex})

        run(get_whois, [create_entity(host, EntityType.HOSTNAME)])

        assert entity(action_output)["whois_domain"] == apex
        assert [p["domain"] for _, p in _paths(gib_session)] == [host, apex]

    @pytest.mark.parametrize(
        ("hint", "queried", "expected"),
        [
            ("example.com", "www.example.com", "example.com"),
            ("Example.COM.", "www.example.com", "example.com"),
            ("bücher.example", "www.xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("other.example", "www.site.example", None),  # not a suffix
            ("www.example.com", "www.example.com", None),  # the value itself
            ("example.com", "example.com", None),
            ("corp.local", "www.corp.local", None),  # an internal name is never sent
            ("straße.example", "www.xn--strae-oqa.example", None),  # IDNA cannot round-trip it
            (["example.com"], "www.example.com", None),  # not a string
            ("", "www.example.com", None),
        ],
    )
    def test_usable_hint(self, hint, queried, expected) -> None:
        from group_ib_ti.core.enrichment import _usable_hint

        assert _usable_hint({"sld": hint}, queried) == expected

    # -- the walk never sends the zone of an answer it has seen --

    def test_the_walk_never_sends_the_zone_of_an_answer_it_has_seen(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # `co.test` stands in for a two-label public suffix such as `co.uk` (reserved TLD: no real organisation's name
        # in a test).
        hintless = {**load_fixture("graph_domain_200_subdomain.json"), "name": "a.b.site.co.test", "zone": "co.test"}
        del hintless["sld"]
        gib.graph_by_value["a.b.site.co.test"] = (200, hintless)
        gib.graph_by_value["b.site.co.test"] = (404, NOT_FOUND)
        gib.graph_by_value["site.co.test"] = (404, NOT_FOUND)
        gib.graph_by_value["co.test"] = (
            200,
            {**load_fixture("graph_domain_200.json"), "name": "co.test"},
        )  # the registry's own record - must not be reached

        run(get_whois, [create_entity("a.b.site.co.test", EntityType.HOSTNAME)])

        item = entity(action_output)
        assert (
            item["found"] is False and item["whois_domain"] is None and item["notes"] == ["no WHOIS record (HTTP 404)"]
        )
        assert [p["domain"] for _, p in _paths(gib_session) if "domain" in p] == [
            "a.b.site.co.test",
            "b.site.co.test",
            "site.co.test",
        ]

    def test_without_a_zone_seen_the_walk_can_still_send_a_two_label_public_suffix(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # Pinned, not endorsed: no Public Suffix List is bundled, so a walk made only of 404s stops at two
        # labels.
        for host in ("a.site.co.test", "site.co.test", "co.test"):
            gib.graph_by_value[host] = (404, NOT_FOUND)

        run(get_whois, [create_entity("a.site.co.test", EntityType.HOSTNAME)])

        assert entity(action_output)["found"] is False
        assert [p["domain"] for _, p in _paths(gib_session) if "domain" in p] == [
            "a.site.co.test",
            "site.co.test",
            "co.test",
        ]

    def test_a_name_idna_cannot_round_trip_is_skipped_and_never_sent(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
    ) -> None:
        # IDNA 2003 maps `ß` to `ss` and drops a zero-width joiner - another domain's
        # WHOIS would be written.
        names = ["straße.example", "a‍b.example", "τελος.example"]
        run(get_whois, [create_entity(v, EntityType.HOSTNAME) for v in names])

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and gib_session.request_history == []
            and platform.updated_entities == []
        )
        assert (
            results.json_output.json_result["summary"]["skipped"] == names
            and "Skipped 3 entities that are not an IP or a domain" in results.output_message
        )

    def test_a_body_without_is_sld_is_read_as_the_registered_domain(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        body = load_fixture("graph_domain_200.json")
        del body["is_sld"], body["isSld"]
        gib.graph["domain"] = (200, body)

        run(get_whois, [create_entity(DOMAIN, EntityType.HOSTNAME)])

        item = entity(action_output)
        assert item["found"] is True and item["whois_domain"] == DOMAIN and len(_paths(gib_session)) == 1

    @pytest.mark.parametrize(
        ("entered", "queried"),
        [("Example.COM.", DOMAIN), ("bücher.example", "xn--bcher-kva.example"), ("WWW.Example.com", "www.example.com")],
    )
    def test_the_domain_value_is_normalised_before_the_lookup(
        self, entered, queried, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # Live: the lookup ignores case, a trailing dot answers 404 and a Unicode IDN answers 404 while its punycode
        # form answers 200.
        gib.graph_by_value["www.example.com"] = (200, load_fixture("graph_domain_200_subdomain.json"))

        run(get_whois, [create_entity(entered, EntityType.HOSTNAME)])

        item = entity(action_output)
        assert item["value"] == queried and item["entity"] == entered
        assert _paths(gib_session)[0] == ("/api/v2/utils/graph/domain", {"domain": queried})

    def test_the_walk_does_not_start_a_hop_the_time_slice_cannot_afford(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        gib.on_graph = clock.ticker(70)  # every graph request costs more than the 60 s budget
        gib.graph_by_value["www.example.com"] = (200, load_fixture("graph_domain_200_subdomain.json"))

        run(get_whois, [create_entity("www.example.com", EntityType.HOSTNAME)], input_context=deadline_in(100))

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and "time budget" in results.output_message
        assert (
            results.json_output.json_result["summary"]["pending"] == ["www.example.com"]
            and platform.updated_entities == []
        )
        assert [p["domain"] for _, p in _paths(gib_session)] == [
            "www.example.com"
        ]  # the hop to the hint was not started

    def test_an_ip_answer_with_empty_values_is_not_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Live: an invalid IP answers 200 with a 6-key summary of empties.
        gib.graph["ip"] = (200, load_fixture("graph_ip_200_unknown.json"))

        run(get_whois, [create_entity(IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert (
            item["found"] is False
            and item["whois"].get("asn") in (None, "")
            and action_output.results.result_value is False
        )
        props = platform_props(platform, item)
        assert props[PREFIX_WHOIS + "found"] == "False"
        # The fixture stamps the record's created_at/updated_at: they are not WHOIS dates and do not make the IP found.
        assert item["whois"]["created"] is None and item["whois"]["updated"] is None
        assert props[PREFIX_WHOIS + "created"] == "" and props[PREFIX_WHOIS + "updated"] == ""

    def test_a_camel_case_only_ip_body_is_still_read(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        gib.graph["ip"] = (200, load_fixture("graph_ip_200_camel_only.json"))

        run(get_whois, [create_entity(IP, EntityType.ADDRESS)])

        item = entity(action_output)
        assert (
            item["found"] is True and item["whois"]["asn"] == "AS64496" and "history" not in item["whois"]
        )  # History dropped

    def test_a_private_ip_is_not_looked_up(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(get_whois, [create_entity("10.0.0.1", EntityType.ADDRESS)])

        item = entity(action_output)
        assert (
            item["found"] is False
            and any(n.startswith("not looked up:") for n in item["notes"])
            and gib_session.request_history == []
        )

    def test_internal_ipv6_is_not_looked_up_but_a_global_ipv6_is(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # Loopback, link-local, ULA, unspecified and IPv4-mapped private addresses are
        # internal identifiers - they must not leave the tenant. The documentation prefix 2001:db8::/32 is global here
        # (Python's `is_private` says otherwise, which is why the rule is explicit).
        internal = ["::1", "fe80::1", "fd00::5", "::", "::ffff:10.0.0.1"]
        run(
            get_whois,
            [create_entity(v, EntityType.ADDRESS) for v in internal]
            + [create_entity("2001:db8::1", EntityType.ADDRESS)],
        )

        result = action_output.results.json_output.json_result
        for item in result["entities"][:5]:
            assert item["found"] is False and any(
                n.startswith("not looked up:") and "private" in n for n in item["notes"]
            ), item
        assert [p for p, _ in _paths(gib_session)] == ["/api/v2/utils/graph/ip"] and _paths(gib_session)[0][1] == {
            "ip": "2001:db8::1"
        }
        assert result["summary"]["looked_up"] == 1

    def test_a_cidr_range_is_skipped_and_never_sent(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
    ) -> None:
        # A range passed `detect` (validators accept CIDR) and the internal gate (the
        # `ipaddress` ValueError reads "not an IP address", which is not "private") - and went to utils/graph/ip.
        ranges = ["10.0.0.0/8", "192.168.1.5/32", "fd00::1/128", "198.51.100.0/24"]
        run(get_whois, [create_entity(v, EntityType.ADDRESS) for v in ranges])

        results = action_output.results
        assert (
            results.execution_state.value == EXECUTION_STATE_COMPLETED
            and gib_session.request_history == []
            and platform.updated_entities == []
        )
        assert (
            results.json_output.json_result["summary"]["skipped"] == ranges
            and results.json_output.json_result["entities"] == []
        )
        assert "Skipped 4 entities that are not an IP or a domain" in results.output_message

    def test_multicast_and_site_local_addresses_are_not_looked_up(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        run(get_whois, [create_entity(v, EntityType.ADDRESS) for v in ("ff02::1", "fec0::1", "224.0.0.1")])

        assert gib_session.request_history == []
        for item in action_output.results.json_output.json_result["entities"]:
            assert item["found"] is False and any(
                n.startswith("not looked up:") and "private" in n for n in item["notes"]
            ), item

    def test_cctld_registry_labels_are_read_and_make_the_domain_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A DENIC-style record exposes Domain, Nserver, Status and Changed only - none
        # was
        # on the allow-list or in FOUND_FIELDS, so a domain with a record was written found: false over the earlier
        # verdict.
        body = {
            "id": "x",
            "name": "beispiel.example",
            "whois": [
                {
                    "level": 1,
                    "server": "whois.denic.example",
                    "parsed": [
                        {"field": "Domain", "value": ["beispiel.example"]},
                        {"field": "Nserver", "value": ["ns1.beispiel.example"]},
                        {"field": "Nserver", "value": ["ns2.beispiel.example"]},
                        {"field": "Status", "value": ["connect"]},
                        {"field": "Changed", "value": ["2025-03-04T05:06:07+01:00"]},
                    ],
                }
            ],
            "whois_history": [],
            "dns": [],
        }
        gib.graph["domain"] = (200, body)

        run(get_whois, [create_entity("beispiel.example", EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        item = entity(action_output)
        assert item["found"] is True and item["whois"]["name_servers"] == [
            "ns1.beispiel.example",
            "ns2.beispiel.example",
        ]
        assert (
            item["whois"]["updated"] == "2025-03-04T05:06:07+01:00"
            and item["whois"]["status"] == ["connect"]
            and item["whois"]["registrar"] is None
        )
        props = platform_props(platform, item)
        assert (
            props[PREFIX_WHOIS + "found"] == "True" and props[PREFIX_WHOIS + "updated"] == "2025-03-04T05:06:07+01:00"
        )

    def test_non_string_whois_values_are_written_as_strings(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A numeric `value` entry or a list-valued summary field must not crash the
        # write-back (`", ".join` on ints) - the run died in output_handler with a traceback and nothing written.
        def mutate_domain(body: dict) -> None:
            body["whois"][0]["parsed"].append({"field": "Registrar IANA ID", "value": [1234]})

        def mutate_ip(body: dict) -> None:
            body["whois_summary"]["asn"] = [64496, 64497]
            body["whoisSummary"]["asn"] = [64496, 64497]

        gib.graph["domain"] = (200, _domain_body(mutate_domain))
        gib.graph["ip"] = (200, _ip_body(mutate_ip))

        run(get_whois, [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and "Traceback" not in results.output_message
        ip_item, dom_item = results.json_output.json_result["entities"]
        assert ip_item["found"] is True and dom_item["whois"]["parsed"]["registrar_iana_id"] == "1234"
        assert platform_props(platform, ip_item)[PREFIX_WHOIS + "asn"] == "64496, 64497"
        assert platform_props(platform, dom_item)[PREFIX_WHOIS + "registrar"] == "Example Registrar"

    def test_nested_ip_summary_values_are_dropped_not_written_as_their_repr(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The string-only rule covered `parsed[]` only - a nested object under a
        # summary
        # field, `provider` or `start`/`end` reached JsonResult untouched and the entity property as its Python repr.
        def mutate_ip(body: dict) -> None:
            for key in ("whois_summary", "whoisSummary"):
                body[key]["asn"] = {"nested": 64496}
                body[key]["descr"] = ["Synthetic network", "line two", {"deep": 1}]
            body["provider"] = {"name": "Example ISP"}
            body["start"] = 198

        gib.graph["ip"] = (200, _ip_body(mutate_ip))

        run(get_whois, [create_entity(IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        item = entity(action_output)
        assert item["found"] is True and item["whois"]["asn"] is None and item["whois"]["provider"] is None
        assert item["whois"]["descr"] == ["Synthetic network", "line two"] and item["whois"]["range"]["start"] == "198"
        dumped = json.dumps(results.json_output.json_result)
        assert "nested" not in dumped and "deep" not in dumped
        props = platform_props(platform, item)
        assert props[PREFIX_WHOIS + "asn"] == "" and props[PREFIX_WHOIS + "netname"] == "EXAMPLE-NET"
        assert all("{" not in v and "nested" not in v for v in props.values()), props

    @pytest.mark.parametrize(
        ("body", "phrase"),
        [
            (None, "utils/graph/ip answered null instead of an object"),
            ([], "utils/graph/ip answered list[0] instead of an object"),
            ("text", "not JSON"),
        ],
        ids=["null", "list", "string"],
    )
    def test_a_body_that_is_not_an_object_is_a_wrong_shape(
        self, body, phrase, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.graph["ip"] = (200, body)

        run(get_whois, [create_entity(IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and phrase in results.output_message

    @pytest.mark.parametrize(
        ("kind", "value", "entity_type", "body", "missing"),
        [
            ("ip", IP, EntityType.ADDRESS, {"count": 0}, "whois_summary"),
            (
                "domain",
                DOMAIN,
                EntityType.HOSTNAME,
                {"id": "x", "whois_summary": {}},
                "whois",
            ),  # the IP keys on the domain route: renamed
            # `name` alone is not a WHOIS key, and a WHOIS key of another type is a retyped key, not an
            # empty answer.
            ("domain", DOMAIN, EntityType.HOSTNAME, {"id": "x", "name": DOMAIN, "whois_records": []}, "whois"),
            (
                "domain",
                DOMAIN,
                EntityType.HOSTNAME,
                {"id": "x", "name": DOMAIN, "whois": {}},
                "'whois' is dict{} instead of a list",
            ),
            (
                "ip",
                IP,
                EntityType.ADDRESS,
                {"whois_summary": "AS64496", "whois_history": []},
                "'whois_summary' is str instead of an object",
            ),
            # The inner shape drifts while the top-level keys stay. The `{key, value}` ->
            # `{field, value[]}`
            # change already happened once; a repeat must not be written as "not found" over the earlier verdict.
            (
                "domain",
                DOMAIN,
                EntityType.HOSTNAME,
                {"id": "x", "name": DOMAIN, "whois": None, "whois_history": None},
                "every WHOIS key (whois, whois_history) is null",
            ),
            (
                "domain",
                DOMAIN,
                EntityType.HOSTNAME,
                _domain_body(_rename_parsed_field),
                "whois[].parsed[] entries dict{name, value} instead of {field, value[]}",
            ),
            (
                "domain",
                DOMAIN,
                EntityType.HOSTNAME,
                _domain_body(_rename_parsed),
                "whois[] objects dict{checkedAt, checked_at, level, records, response, server, values} instead of "
                "objects with a 'parsed' list",
            ),
            (
                "ip",
                IP,
                EntityType.ADDRESS,
                _ip_body(_rename_ip_summary),
                "instead of an object with a WHOIS summary key (whois_summary, whoisSummary)",
            ),
            (
                "ip",
                IP,
                EntityType.ADDRESS,
                _ip_body(_rename_ip_summary_fields),
                "whois_summary dict{autonomous_system} instead of one with a WHOIS summary field",
            ),
            # The history is never validated beyond its presence - a drift inside
            # whois_history[].data[].parsed[] no longer fails the run (pinned COMPLETED in test_get_whois_size_cap.py).
            # `whois_history` alone kept the body valid while `whois` (where `found` is read
            # from) was renamed.
            (
                "domain",
                DOMAIN,
                EntityType.HOSTNAME,
                {"id": "x", "name": DOMAIN, "whois_records": [], "whois_history": []},
                "instead of an object with a 'whois' key",
            ),
            # The keys and labels are intact but every value became an object - `_scalar` /
            # `_parsed`
            # drop them all and the record would read as empty, i.e. "not found", on a green run.
            (
                "ip",
                IP,
                EntityType.ADDRESS,
                _ip_body(_object_ip_summary_values),
                "whois_summary dict{asn, country, descr, isp, netname, phone} whose every summary value is an object "
                "instead of text",
            ),
            (
                "domain",
                DOMAIN,
                EntityType.HOSTNAME,
                _domain_body(_object_parsed_values),
                "whois[].parsed[] values that are all objects or lists instead of text",
            ),
        ],
    )
    def test_an_object_without_any_whois_key_is_a_wrong_shape_and_the_earlier_verdict_stays(
        self,
        kind,
        value,
        entity_type,
        body,
        missing,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
    ) -> None:
        # An unknown IP answers every key with empty values and an unknown domain a 404, so an object with
        # none of the WHOIS keys is an API change, not "not found" - it must never overwrite GIB_TI_whois_*.
        gib.graph[kind] = (200, body)
        e = create_entity(value, entity_type)
        e.additional_properties.update({PREFIX_WHOIS + "registrar": "Old Registrar", PREFIX_WHOIS + "found": "True"})

        run(get_whois, [e])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            f"utils/graph/{kind} answered" in results.output_message
            and "instead of" in results.output_message
            and missing in results.output_message
        )
        assert "Traceback" not in results.output_message and results.json_output.json_result["entities"] == []
        assert (
            platform.updated_entities == [] and e.additional_properties[PREFIX_WHOIS + "registrar"] == "Old Registrar"
        )
        assert e.additional_properties[PREFIX_WHOIS + "found"] == "True"

    def test_a_mid_run_failure_writes_the_earlier_entities(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail("graph", 503, "<html>bad gateway</html>", after=1)

        run(get_whois, [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "unavailable (HTTP 503)" in results.output_message
            and "1 of 2" in results.output_message
            and "were written" in results.output_message
        )
        assert [e.identifier.lower() for e in platform.updated_entities] == [IP]
        assert results.json_output.json_result["summary"]["pending"] == [DOMAIN]

    # A 400 from utils/graph/<kind> is one value the route cannot parse - the entity
    # is
    # pending with a fixed note and the run goes on; ciaops's "Server said: <body>" (which may echo the value) never
    # reaches
    # run history, the JSON or the log. Live, the 400 envelopes of this API echo part of the query.
    SERVER_400 = {
        "code": 400,
        "message": 'invalid query: 1:8: unexpected token "SERVER-SAID-WHOIS-3f" near zzqbad.example',
    }

    def test_a_400_on_one_domain_leaves_it_pending_with_a_fixed_note_and_the_next_entity_is_written(
        self,
        caplog: pytest.LogCaptureFixture,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
        platform: PlatformWrites,
    ) -> None:
        gib.fail("graph", 400, self.SERVER_400, times=1)
        bad = create_entity("zzqbad.example", EntityType.HOSTNAME)
        bad.additional_properties.update({PREFIX_WHOIS + "registrar": "Old Registrar", PREFIX_WHOIS + "found": "True"})

        with caplog.at_level("INFO"):
            run(get_whois, [bad, create_entity(DOMAIN, EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        result = results.json_output.json_result
        assert [e["entity"] for e in result["entities"]] == [DOMAIN] and result["entities"][0]["found"] is True
        assert result["summary"]["pending"] == ["zzqbad.example"] and result["summary"]["looked_up"] == 1
        assert (
            "1 entities have no result this run" in results.output_message
            and "utils/graph answered HTTP 400" in results.output_message
        )
        # Nothing written for the refused entity: its earlier verdict stays.
        assert [e.identifier.lower() for e in platform.updated_entities] == [DOMAIN]
        assert (
            bad.additional_properties[PREFIX_WHOIS + "registrar"] == "Old Registrar"
            and bad.additional_properties[PREFIX_WHOIS + "found"] == "True"
        )
        # Fixed text only - no server text, no value - on every output surface.
        for surface in (results.output_message, json.dumps(result), caplog.text):
            assert (
                "SERVER-SAID-WHOIS-3f" not in surface
                and "unexpected token" not in surface
                and "Server said" not in surface
            )
        assert "zzqbad.example" not in caplog.text
        assert [p for p, _ in _paths(gib_session)] == [
            "/api/v2/utils/graph/domain"
        ] * 2  # no probe: a 400 is an answer from the route

    def test_a_400_on_an_ip_is_pending_the_same_way(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail("graph", 400, self.SERVER_400, times=1)

        run(get_whois, [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        assert results.json_output.json_result["summary"]["pending"] == [IP]
        assert [e.identifier.lower() for e in platform.updated_entities] == [DOMAIN]
        assert (
            "utils/graph answered HTTP 400" in results.output_message
            and "SERVER-SAID-WHOIS-3f" not in results.output_message
        )

    def test_a_400_on_every_entity_ends_failed_with_the_fixed_wording(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail("graph", 400, self.SERVER_400)

        run(get_whois, [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert (
            "No entity reached a result" in results.output_message
            and "2 entities: utils/graph answered HTTP 400" in results.output_message
        )
        assert "SERVER-SAID-WHOIS-3f" not in results.output_message and "Server said" not in results.output_message
        assert results.json_output.json_result["entities"] == [] and platform.updated_entities == []
        assert sorted(results.json_output.json_result["summary"]["pending"]) == sorted([IP, DOMAIN])

    def test_a_non_canonical_ipv6_is_looked_up_in_its_canonical_form(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # Firewalls and SIEMs export expanded / upper-case IPv6 and scope ids.
        run(
            get_whois,
            [
                create_entity("2001:0DB8:0000:0000:0000:0000:0000:0001", EntityType.ADDRESS),
                create_entity("2001:db8::2%eth0", EntityType.ADDRESS),
            ],
        )

        result = action_output.results.json_output.json_result
        assert [(e["entity"], e["value"]) for e in result["entities"]] == [
            ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
            ("2001:db8::2%eth0", "2001:db8::2"),
        ]
        assert [q for _, q in _paths(gib_session)] == [{"ip": "2001:db8::1"}, {"ip": "2001:db8::2"}]

    def test_an_ipv4_mapped_ipv6_is_looked_up_as_the_ipv4(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession
    ) -> None:
        # The canonical IPv6 text of `::ffff:<ipv4>` is hex, which the graph treats as
        # an
        # unknown IPv6 (an empty 200 → found: false over the earlier verdict). The IPv4 inside is the address.
        run(get_whois, [create_entity(f"::FFFF:{IP}", EntityType.ADDRESS)])

        item = entity(action_output)
        assert (
            item["entity"] == f"::FFFF:{IP}"
            and item["value"] == IP
            and item["entity_type"] == "ip"
            and item["found"] is True
        )
        assert [q for _, q in _paths(gib_session)] == [{"ip": IP}]

    def test_a_credentials_failure_also_names_the_utils_graph_grant(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # `utils/graph` is an entry of user/granted_collections: a 403 is the key *or* the missing grant, and nothing
        # earlier in the run proved the key - so the message names both.
        gib.fail("graph", 403, {"code": 1, "message": "Forbidden"})

        run(get_whois, [create_entity(IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert "rejected the credentials (HTTP 403)" in results.output_message
        assert (
            "utils/graph" in results.output_message
            and "not granted" in results.output_message
            and "Ping" in results.output_message
        )

    def test_a_rerun_replaces_the_whois_prefix_and_leaves_other_prefixes_alone(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        e = create_entity(DOMAIN, EntityType.HOSTNAME)
        e.additional_properties.update({
            PREFIX_WHOIS + "registrar": "Old Registrar",
            PREFIX_WHOIS + "stale": "x",
            PREFIX_IOC + "found": "True",
        })

        run(get_whois, [e])

        assert e.additional_properties[PREFIX_WHOIS + "registrar"] == "Example Registrar"
        assert (
            PREFIX_WHOIS + "stale" not in e.additional_properties
            and e.additional_properties[PREFIX_IOC + "found"] == "True"
        )

    def test_entities_not_started_within_the_budget_are_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        run(
            get_whois,
            [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)],
            input_context=EXPIRED_DEADLINE,
        )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert [e["entity"] for e in results.json_output.json_result["entities"]] == [
            IP
        ] and results.json_output.json_result["summary"]["pending"] == [DOMAIN]

    def test_no_entity_identifier_or_login_reaches_the_log(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        with caplog.at_level("INFO"):  # Nothing identifying at INFO (urllib3 prints the query string at DEBUG)
            run(get_whois, [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert IP not in caplog.text and DOMAIN not in caplog.text and "analyst@example.com" not in caplog.text


def test_the_definition_has_no_parameters_and_the_stable_schema() -> None:
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "get_whois.yaml").read_text(encoding="utf-8"))
    # Get WHOIS gets `Create insight`.
    assert (
        doc["name"] == "Get WHOIS"
        and [p["name"] for p in doc["parameters"]] == ["Create insight"]
        and doc["script_result_name"] == "is_success"
    )
    example = json.loads(result_example(doc))
    assert set(example["summary"]) == SUMMARY_KEYS and example["summary"]["entity_type"] == "whois"
    assert example["entities"] and all(set(row) == WHOIS_KEYS for row in example["entities"])
    for value in PII:
        assert value not in json.dumps(example)
