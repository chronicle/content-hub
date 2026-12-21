"""Get WHOIS: the size cap on ``utils/graph``, the range memo, the properties and the insight.

- An answer over the 8 MiB ``utils/graph`` cap is that entity's condition, never the run's.
- A too-large answer writes what arrived before the cap (``ResponseTooLarge.head``: IP range and provider; a
  domain's whole current record) plus ``too_large`` and the note, and keeps the earlier ``GIB_TI_whois_*`` it did not
  receive.
- A range memo within the run (an IP inside a too-large range is not requested again); the allowance
  ``min(60 s, budget / 2)`` before every graph request after the first.
- The history is never read, written or validated.
- New properties; logs carry the entity's position, never its value.
- ``Create insight`` (default true) and the WHOIS insight texts.
"""

from __future__ import annotations

import json

import pytest
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from group_ib_ti.actions import get_whois
from group_ib_ti.core.enrichment import PREFIX_WHOIS
from group_ib_ti.core.transport import ResponseTooLarge

from ..common import INTEGRATION_PATH, EntityType, result_example
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from .enrich_helpers import FakeClock, deadline_in, entity, platform_props, run

MIB = 1024 * 1024
IP = "198.51.100.1"  # the fixture IP (graph_ip_200.json: range 198.51.100.0 - 198.51.100.255, provider Example ISP)
BIG_IP = "203.0.113.7"
BIG_IP_2 = "203.0.113.200"
DOMAIN = "example.com"


def _too_large(route: str, head: dict) -> ResponseTooLarge:
    exc = ResponseTooLarge(route, None, 8 * MIB, 8 * MIB + 1, "size")
    exc.head = head  # the top-level fields received before the history
    return exc


BIG_HEAD = {
    "id": "203.0.113.0-203.0.113.255",
    "start": "203.0.113.0",
    "end": "203.0.113.255",
    "provider": "Example Big Provider",
    "created_at": None,
    "updated_at": None,
}


def _graph_paths(gib_session: GroupIBTISession) -> list[tuple[str, dict]]:
    return [
        (r.request.url.path, query_params(r.request))
        for r in gib_session.request_history
        if "/utils/graph/" in r.request.url.path
    ]


def _by_value(action_output: MockActionOutput) -> dict:
    return {e["value"]: e for e in action_output.results.json_output.json_result["entities"]}


class TestTooLarge:
    def test_an_oversized_ip_is_that_entitys_condition_and_the_run_completes(
        self,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        platform: PlatformWrites,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        gib.raise_on("graph", _too_large("utils/graph/ip", BIG_HEAD), after=1, times=1)  # the second request
        with caplog.at_level("DEBUG"):
            run(
                get_whois,
                [
                    create_entity(IP, EntityType.ADDRESS),
                    create_entity(BIG_IP, EntityType.ADDRESS),
                    create_entity(DOMAIN, EntityType.HOSTNAME),
                ],
            )

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True, (
            results.output_message
        )
        rows = _by_value(action_output)
        assert rows[IP]["found"] is True and rows[DOMAIN]["found"] is True
        big = rows[BIG_IP]
        assert big["too_large"] is True
        assert any("too large" in n and "8 MiB" in n for n in big["notes"])  # the note of a partial answer
        assert "history" not in json.dumps(big["whois"])
        # The log names the cap and the entity's position, never its value or the received fields.
        assert BIG_IP not in caplog.text and "Example Big Provider" not in caplog.text and "8 MiB" in caplog.text

    def test_the_part_that_arrived_is_written_for_an_ip(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.raise_on("graph", _too_large("utils/graph/ip", BIG_HEAD), times=1)

        run(get_whois, [create_entity(BIG_IP, EntityType.ADDRESS)])

        big = entity(action_output)
        assert (
            big["whois"]["range"] == {"start": "203.0.113.0", "end": "203.0.113.255"}
            and big["whois"]["provider"] == "Example Big Provider"
        )
        props = platform_props(platform, big)
        assert props[PREFIX_WHOIS + "too_large"] == "True"
        assert (
            props[PREFIX_WHOIS + "range"] == "203.0.113.0 - 203.0.113.255"
            and props[PREFIX_WHOIS + "provider"] == "Example Big Provider"
        )
        assert props[PREFIX_WHOIS + "checked_at"]

    def test_a_too_large_domain_still_gets_its_current_record(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The domain answer carries `whois[]` before the history.
        body = load_fixture("graph_domain_200.json")
        head = {k: body[k] for k in ("id", "name", "created_at", "updated_at", "is_sld", "zone", "whois")}
        gib.raise_on("graph", _too_large("utils/graph/domain", head), times=1)

        run(get_whois, [create_entity(DOMAIN, EntityType.HOSTNAME)])

        dom = entity(action_output)
        assert dom["too_large"] is True and dom["found"] is True  # the received current record proves the record
        assert dom["whois"]["registrar"] == "Example Registrar" and dom["whois"]["created"] == "2020-01-01T00:00:00Z"
        props = platform_props(platform, dom)
        assert props[PREFIX_WHOIS + "registrar"] == "Example Registrar" and props[PREFIX_WHOIS + "too_large"] == "True"

    def test_earlier_properties_that_did_not_arrive_are_kept(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Too large is "we do not know", not "no record" - last month's ASN stays; the received range is updated.
        e = create_entity(BIG_IP, EntityType.ADDRESS)
        e.additional_properties.update({
            PREFIX_WHOIS + "asn": "AS64500",
            PREFIX_WHOIS + "country": "ZZ",
            PREFIX_WHOIS + "found": "True",
            PREFIX_WHOIS + "range": "old",
        })
        gib.raise_on("graph", _too_large("utils/graph/ip", BIG_HEAD), times=1)

        run(get_whois, [e])

        props = e.additional_properties
        assert props[PREFIX_WHOIS + "asn"] == "AS64500" and props[PREFIX_WHOIS + "country"] == "ZZ"
        assert (
            props[PREFIX_WHOIS + "found"] == "True"
        )  # left unchanged: the received part proves nothing about an IP record
        assert (
            props[PREFIX_WHOIS + "range"] == "203.0.113.0 - 203.0.113.255"
            and props[PREFIX_WHOIS + "too_large"] == "True"
        )

    def test_a_too_large_candidate_ends_the_domain_walk(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        gib.raise_on("graph", _too_large("utils/graph/domain", {"id": "x", "name": "www.example.com"}), times=1)

        run(get_whois, [create_entity("www.example.com", EntityType.HOSTNAME)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        # Test fix: the mock session records no history for a request whose route raised (tests/core/product.py
        # `calls`),
        # so the attempts are counted with `gib.calls` - including the one that hit the cap.
        assert gib.calls("graph") == 1  # no further candidate after the cap
        assert entity(action_output)["too_large"] is True


class TestRangeMemo:
    def test_an_ip_inside_a_too_large_range_is_not_requested_again(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # 4 of 5 hosts of one allocation answered the same 108.7 MB record, ~30 s each before the first byte.
        gib.raise_on("graph", _too_large("utils/graph/ip", BIG_HEAD), times=1)

        run(
            get_whois,
            [
                create_entity(BIG_IP, EntityType.ADDRESS),
                create_entity(BIG_IP_2, EntityType.ADDRESS),
                create_entity(IP, EntityType.ADDRESS),
            ],
        )

        # Test fix: the raised (too-large) request is not in request_history; count every attempt with `gib.calls`.
        assert gib.calls("graph") == 2  # BIG_IP (too large) and IP; BIG_IP_2 inside the remembered range is not asked
        assert [p["ip"] for _, p in _graph_paths(gib_session)] == [IP]
        rows = _by_value(action_output)
        assert rows[BIG_IP_2]["too_large"] is True and rows[IP]["found"] is True


class TestRangeMemoWritesNothingInherited:
    def test_an_ip_inside_a_remembered_range_keeps_its_own_properties_and_says_why(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # A host inside the remembered range may have a more specific record of its own - the parent's range and
        # provider are not written onto it.
        second = create_entity(BIG_IP_2, EntityType.ADDRESS)
        second.additional_properties.update({
            PREFIX_WHOIS + "range": "own-range",
            PREFIX_WHOIS + "provider": "own-provider",
        })
        gib.raise_on("graph", _too_large("utils/graph/ip", BIG_HEAD), times=1)

        run(get_whois, [create_entity(BIG_IP, EntityType.ADDRESS), second])

        assert gib.calls("graph") == 1  # the second is not asked
        props = second.additional_properties
        assert props[PREFIX_WHOIS + "range"] == "own-range" and props[PREFIX_WHOIS + "provider"] == "own-provider"
        assert props[PREFIX_WHOIS + "too_large"] == "True"
        row = _by_value(action_output)[BIG_IP_2]
        assert row["whois"].get("range") in (None, {}) and row["whois"].get("provider") is None
        assert any("not asked: inside a range whose WHOIS record is too large" in n for n in row["notes"])  # text


class TestTooLargeInAHostWalk:
    def test_the_domain_actually_looked_up_is_named_when_its_answer_is_too_large(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Www.example.com answers the stub with an `sld` hint; the hinted example.com
        # answers
        # over the cap. The registrar that arrived is example.com's, so the entity says so (settled #6, W9).
        from ..core.product import load_fixture

        gib.graph_by_value["www.example.com"] = (200, load_fixture("graph_domain_200_subdomain.json"))
        head = {
            "id": "d1",
            "name": "example.com",
            "is_sld": True,
            "zone": "com",
            "whois": [{"server": "whois.example", "parsed": [{"field": "registrar", "value": ["Example Registrar"]}]}],
        }
        gib.raise_on("graph", _too_large("utils/graph/domain", head), after=1, times=1)

        run(get_whois, [create_entity("www.example.com", EntityType.HOSTNAME)])

        row = _by_value(action_output)["www.example.com"]
        assert row["whois_domain"] == "example.com" and row["too_large"] is True
        assert platform_props(platform, row)[PREFIX_WHOIS + "domain"] == "example.com"
        (message,) = [m for _, m, _ in platform.insights]
        assert "(looked up example.com)" in message


class TestAllowance:
    def _run_two(self, monkeypatch, gib, tick: float, seconds_left: float) -> None:
        clock = FakeClock()
        monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
        gib.on_graph = clock.ticker(tick)
        run(
            get_whois,
            [create_entity(IP, EntityType.ADDRESS), create_entity("198.51.100.2", EntityType.ADDRESS)],
            input_context=deadline_in(seconds_left),
        )

    def test_a_graph_request_is_not_started_with_less_than_60_s_left(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Budget 0.6 x 200 s = 120 s; allowance min(60, 60) = 60. The first request costs 70 s: 50 s left < 60.
        self._run_two(monkeypatch, gib, tick=70, seconds_left=200)
        result = action_output.results.json_output.json_result
        assert [e["value"] for e in result["entities"]] == [IP] and result["summary"]["pending"] == ["198.51.100.2"]

    def test_on_a_short_budget_the_allowance_is_half_of_it(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Budget 0.6 x 50 s = 30 s; allowance min(60, 15) = 15. The first request costs 20 s: 10 s left < 15.
        self._run_two(monkeypatch, gib, tick=20, seconds_left=50)
        result = action_output.results.json_output.json_result
        assert result["summary"]["pending"] == ["198.51.100.2"]

    def test_a_short_budget_with_enough_left_still_looks_up_the_next(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # Budget 30 s, allowance 15 s; 20 s left after a 10 s request: started (a flat 60 s would refuse it).
        self._run_two(monkeypatch, gib, tick=10, seconds_left=50)
        result = action_output.results.json_output.json_result
        assert [e["value"] for e in result["entities"]] == [IP, "198.51.100.2"] and result["summary"]["pending"] == []


class TestHistoryDropped:
    def test_no_history_in_the_result_of_either_kind(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        run(get_whois, [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)])

        for row in action_output.results.json_output.json_result["entities"]:
            assert "history" not in row["whois"], row["entity_type"]

    @pytest.mark.parametrize("kind", ["ip", "domain"])
    def test_a_drifted_history_never_fails_the_run(
        self, kind, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The history is never validated beyond its presence; a drift there cannot fail a lookup we no longer use.
        body = load_fixture(f"graph_{kind}_200.json")
        for key in ("whois_history", "whoisHistory"):
            if key in body:
                body[key] = [{"data": None, "parsed": "drifted", "first_seen": 1}, "not-an-object"]
        gib.graph[kind] = (200, body)

        run(
            get_whois,
            [
                create_entity(
                    IP if kind == "ip" else DOMAIN, EntityType.ADDRESS if kind == "ip" else EntityType.HOSTNAME
                )
            ],
        )

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED, (
            action_output.results.output_message
        )
        assert entity(action_output)["found"] is True

    def test_a_renamed_parsed_field_inside_the_ip_history_never_fails_the_run(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The inner history is not walked, so a renamed field there is no wrong-shape FAILED case.
        from .test_get_whois import _ip_body, _rename_ip_parsed_field

        gib.graph["ip"] = (200, _ip_body(_rename_ip_parsed_field))
        run(get_whois, [create_entity(IP, EntityType.ADDRESS)])
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and entity(action_output)["found"] is True
        )


class TestNewProperties:
    def test_ip_and_domain_properties(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(get_whois, [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)])

        rows = _by_value(action_output)
        ip_props = platform_props(platform, rows[IP])
        assert (
            ip_props[PREFIX_WHOIS + "provider"] == "Example ISP"
            and ip_props[PREFIX_WHOIS + "range"] == "198.51.100.0 - 198.51.100.255"
        )
        assert ip_props[PREFIX_WHOIS + "too_large"] == "False"
        dom_props = platform_props(platform, rows[DOMAIN])
        assert dom_props[PREFIX_WHOIS + "expires"] == "2027-01-01T00:00:00Z"
        assert dom_props[PREFIX_WHOIS + "name_servers"] == "NS1.EXAMPLE, NS2.EXAMPLE"
        assert dom_props[PREFIX_WHOIS + "range"] == "" and dom_props[PREFIX_WHOIS + "too_large"] == "False"

    def test_a_range_with_a_missing_end_is_empty(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        body = load_fixture("graph_ip_200.json")
        body["end"] = ""
        gib.graph["ip"] = (200, body)

        run(get_whois, [create_entity(IP, EntityType.ADDRESS)])

        assert platform_props(platform, entity(action_output))[PREFIX_WHOIS + "range"] == ""


class TestInsights:
    def test_one_insight_per_looked_up_entity_by_default(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(
            get_whois,
            [
                create_entity(IP, EntityType.ADDRESS),
                create_entity(DOMAIN, EntityType.HOSTNAME),
                create_entity("10.0.0.1", EntityType.ADDRESS),
            ],
        )

        by_entity = {who.lower(): message for who, message, _ in platform.insights}
        # The private IP was not looked up: its insight says so (once per entity).
        assert set(by_entity) == {IP, DOMAIN, "10.0.0.1"} and " was not looked up - private" in by_entity["10.0.0.1"]
        # text
        assert (
            by_entity[IP]
            == "Group-IB TI WHOIS: IP 198.51.100.1 - AS64496, ZZ, EXAMPLE-NET (Example ISP), range 198.51.100.0 - "
            "198.51.100.255."
        )
        dom = by_entity[DOMAIN]
        assert dom.startswith("Group-IB TI WHOIS: domain example.com - registrar Example Registrar, created ")
        assert "expires 2027-01-01" in dom and "name servers NS1.EXAMPLE, NS2.EXAMPLE" in dom and "None" not in dom
        assert all(triggered == "Group-IB TI" for _, _, triggered in platform.insights)

    def test_not_found_and_too_large_get_their_own_texts(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.graph["domain"] = (404, load_fixture("graph_domain_404_no_data.json"))
        gib.raise_on("graph", _too_large("utils/graph/ip", BIG_HEAD), after=1, times=1)

        run(
            get_whois,
            [
                create_entity(IP, EntityType.ADDRESS),
                create_entity(BIG_IP, EntityType.ADDRESS),
                create_entity("zzqnotakit98765.example", EntityType.HOSTNAME),
            ],
        )

        by_entity = {who.lower(): message for who, message, _ in platform.insights}
        assert (
            by_entity["zzqnotakit98765.example"]
            == "Group-IB TI WHOIS: no WHOIS record for domain zzqnotakit98765.example."
        )  # text
        big = by_entity[BIG_IP]
        assert big.startswith(f"Group-IB TI WHOIS: IP {BIG_IP} - ") and "too large" in big  # text

    def test_create_insight_off_writes_none(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        run(
            get_whois,
            [create_entity(IP, EntityType.ADDRESS), create_entity(DOMAIN, EntityType.HOSTNAME)],
            {"Create insight": "false"},
        )

        assert platform.insights == [] and len(platform.updated_entities) == 2


def test_the_definition_has_a_create_insight_parameter_defaulting_to_true() -> None:
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "get_whois.yaml").read_text(encoding="utf-8"))
    (param,) = [p for p in doc["parameters"] if p["name"] == "Create insight"]
    assert (
        param["type"] == "boolean" and str(param["default_value"]).lower() == "true" and param["is_mandatory"] is False
    )
    example = json.loads(result_example(doc))
    assert all("history" not in json.dumps(row.get("whois", {})) for row in example["entities"])
