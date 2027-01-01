"""Get Risk Score: scoring/ip and scoring/domain for IP, domain and URL (its host) entities.

One POST per 50 values, no lookups, no records; the verdict is written under GIB_TI_score_.
"""

from __future__ import annotations

import json

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_risk_score
from group_ib_ti.core.enrichment import PREFIX_SCORE

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession, json_body
from ..fixtures.generate import LOOKUP_IP
from .enrich_helpers import SCORE_KEYS, entity, platform_props, run


def _posts(gib_session: GroupIBTISession, route: str) -> list[dict]:
    return [
        json_body(r.request) for r in gib_session.request_history if r.request.url.path.endswith(f"/scoring/{route}")
    ]


def test_an_api_score_is_written_flagged_and_insighted(
    action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
    item = entity(action_output)
    assert set(item) == SCORE_KEYS
    assert (
        item["entity_type"],
        item["host"],
        item["score"],
        item["score_source"],
        item["classification"],
        item["is_suspicious"],
        item["threshold"],
    ) == ("ip", None, 75, "api", "High", True, 60)
    # One POST, no lookup.
    assert [r.request.url.path for r in gib_session.request_history] == ["/api/v2/scoring/ip"]
    assert _posts(gib_session, "ip") == [{"ips": [LOOKUP_IP]}]
    (written,) = platform.updated_entities
    assert written.is_enriched is True and written.is_suspicious is True
    props = written.additional_properties
    assert (
        props[PREFIX_SCORE + "score"] == "75"
        and props[PREFIX_SCORE + "score_source"] == "api"
        and props[PREFIX_SCORE + "classification"] == "High"
    )
    assert props[PREFIX_SCORE + "is_suspicious"] == "True" and PREFIX_SCORE + "scored_at" in props
    assert not any(k.startswith("GIB_TI_") and not k.startswith(PREFIX_SCORE) for k in props)
    ((who, message, triggered_by),) = platform.insights
    assert who == LOOKUP_IP and "75/100" in message and "source: api" in message and triggered_by == "Group-IB TI"
    assert "1 suspicious" in results.output_message
    assert results.json_output.json_result["summary"] == {
        "entity_type": "score",
        "total": 1,
        "scored": 1,
        "unavailable": 0,
        "not_looked_up": 0,
        "suspicious": 1,
        "skipped": [],
        "pending": [],
    }


def test_ips_domains_and_url_hosts_are_scored_in_one_run(
    action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    entities = [
        create_entity(LOOKUP_IP, EntityType.ADDRESS),
        create_entity("Example.COM.", EntityType.HOSTNAME),
        create_entity("example.net", EntityType.DOMAIN),
        create_entity("https://example.net/login", EntityType.URL),
        create_entity("a" * 64, EntityType.FILEHASH),
    ]

    run(get_risk_score, entities, {"Suspicious threshold": "1"})

    result = action_output.results.json_output.json_result
    rows = [
        (e["entity_type"], e["value"], e["host"], e["score"], e["score_source"], e["classification"])
        for e in result["entities"]
    ]
    assert rows == [
        ("ip", LOOKUP_IP, None, 75, "api", "High"),
        ("domain", "example.com", None, 0, "api", "Unknown"),  # 0 = no data, never benign, never flagged
        ("domain", "example.net", None, 100, "api", "Malicious"),
        ("url", "https://example.net/login", "example.net", 100, "api", "Malicious"),
    ]
    assert "scoring/domain for the URL's host example.net" in result["entities"][3]["score_note"]
    assert (
        result["summary"]["skipped"] == ["a" * 64]
        and result["summary"]["scored"] == 4
        and result["summary"]["suspicious"] == 3
    )
    assert _posts(gib_session, "ip") == [{"ips": [LOOKUP_IP]}] and _posts(gib_session, "domain") == [
        {"domains": ["example.com", "example.net"]}
    ]  # the host once
    assert [e.identifier.lower() for e in platform.updated_entities if e.is_suspicious] == [
        LOOKUP_IP,
        "example.net",
        "https://example.net/login",
    ]


def test_an_ipv4_mapped_ipv6_is_scored_as_the_ipv4(
    action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    # `::ffff:<ipv4>` reported "IPv6 is not supported" although it names a scoreable
    # IPv4.
    run(
        get_risk_score,
        [
            create_entity(f"::ffff:{LOOKUP_IP}", EntityType.ADDRESS),
            create_entity("::ffff:10.0.0.1", EntityType.ADDRESS),
        ],
    )

    scored, private = action_output.results.json_output.json_result["entities"]
    assert (scored["entity"], scored["value"], scored["entity_type"], scored["score"], scored["score_source"]) == (
        f"::ffff:{LOOKUP_IP}",
        LOOKUP_IP,
        "ip",
        75,
        "api",
    )
    assert private["value"] == "10.0.0.1" and private["score"] is None and "private" in private["score_note"]
    assert _posts(gib_session, "ip") == [{"ips": [LOOKUP_IP]}]
    assert [e.is_suspicious for e in platform.updated_entities] == [True, False]


def test_an_idn_domain_and_a_url_on_it_share_one_punycode_scoring_key(
    action_output: MockActionOutput, gib_session: GroupIBTISession
) -> None:
    # A Domain entity went out as `xn--` while the URL's host went out in Unicode -
    # two keys for one name, and the README said the opposite of what the Domain path did.
    run(
        get_risk_score,
        [
            create_entity("bücher.example", EntityType.HOSTNAME),
            create_entity("http://bücher.example/x", EntityType.URL),
        ],
    )

    domain, url = action_output.results.json_output.json_result["entities"]
    assert _posts(gib_session, "domain") == [{"domains": ["xn--bcher-kva.example"]}]
    assert (
        domain["value"] == "xn--bcher-kva.example" and domain["score_source"] == "api" and domain["score"] is not None
    )
    assert url["host"] == "xn--bcher-kva.example" and url["score_source"] == "api" and url["score"] is not None
    assert "xn--bcher-kva.example" in url["score_note"]


def test_credentials_in_a_url_never_reach_the_scoring_request(
    action_output: MockActionOutput, gib_session: GroupIBTISession
) -> None:
    # The host path already sent the host alone; pinned here so the shared URL
    # normalisation (userinfo stripped in `detect`) keeps scoring the host.
    run(get_risk_score, [create_entity("https://user:secret@example.net/login", EntityType.URL)])

    (item,) = action_output.results.json_output.json_result["entities"]
    assert item["entity"] == "https://user:secret@example.net/login" and item["value"] == "https://example.net/login"
    assert item["host"] == "example.net" and item["score"] == 100 and item["score_source"] == "api"
    assert _posts(gib_session, "domain") == [{"domains": ["example.net"]}]
    assert not any(
        "secret" in json.dumps(json_body(r.request)) or "secret" in str(r.request.url)
        for r in gib_session.request_history
    )


def test_a_url_whose_host_idna_cannot_round_trip_is_not_scored_and_says_why(
    action_output: MockActionOutput, gib_session: GroupIBTISession
) -> None:
    run(get_risk_score, [create_entity("http://straße.example/x", EntityType.URL)])

    (item,) = action_output.results.json_output.json_result["entities"]
    assert gib_session.request_history == []
    assert item["score"] is None and item["score_source"] == "none" and item["host"] is None
    assert "IDNA" in item["score_note"] and "strasse" not in item["score_note"]


def test_the_readme_states_the_form_in_which_names_are_sent_to_scoring() -> None:
    # IDNs are sent in their punycode form: `detect` sends `xn--`.
    from pathlib import Path

    readme = Path(__file__).resolve().parents[2].joinpath("README.md").read_text(encoding="utf-8")
    row = next(line for line in readme.splitlines() if line.startswith("| `Get Risk Score` |"))
    assert "sent in their punycode (`xn--`) form" in row and "sent in their Unicode form" not in row


def test_a_name_idna_cannot_round_trip_is_skipped_not_scored(
    action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    # The codec would turn `straße.example` into strasse.example and
    # score that.
    names = ["straße.example", "a‍b.example", "τελος.example"]
    run(get_risk_score, [create_entity(v, EntityType.HOSTNAME) for v in names])

    assert (
        action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        and gib_session.request_history == []
        and platform.updated_entities == []
    )
    assert action_output.results.json_output.json_result["summary"]["skipped"] == names


def test_values_the_api_cannot_score_are_never_sent_and_keep_their_reason(
    action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    entities = [
        create_entity("10.0.0.1", EntityType.ADDRESS),
        create_entity("2001:db8::1", EntityType.ADDRESS),
        create_entity("fileserver.corp.local", EntityType.HOSTNAME),
        create_entity("http://192.0.2.9/path", EntityType.URL),
        create_entity("http://intranet.local/x", EntityType.URL),
        create_entity(
            "2001:0DB8:0000:0000:0000:0000:0000:0002", EntityType.ADDRESS
        ),  # canonicalised by detect; the IPv6 wording is unchanged
    ]

    run(get_risk_score, entities)

    assert (
        action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        and action_output.results.result_value is False
    )
    assert gib_session.request_history == []
    private, ipv6, internal, ip_host, internal_host, expanded = action_output.results.json_output.json_result[
        "entities"
    ]
    assert "private" in private["score_note"] and "IPv6" in ipv6["score_note"] and "internal" in internal["score_note"]
    assert expanded["value"] == "2001:db8::2" and "IPv6" in expanded["score_note"]
    assert (
        ip_host["host"] == "192.0.2.9"
        and "IP address" in ip_host["score_note"]
        and "internal" in internal_host["score_note"]
    )
    assert all(
        e["score"] is None and e["score_source"] == "none" and e["classification"] == "Unknown"
        for e in (private, ipv6, internal, ip_host, internal_host)
    )
    assert all(e.is_enriched and not e.is_suspicious for e in platform.updated_entities)
    assert len(platform.insights) == 6 and all(
        " was not looked up - " in message for _, message, _ in platform.insights
    )
    assert "private" in platform_props(platform, private)[PREFIX_SCORE + "score_note"]


def test_every_scoring_request_refused_is_a_failed_run_that_writes_nothing(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    # Nothing in a Get Risk Score run proves the key before scoring: a 403 on every request is as
    # likely a stale key or the IP allow-list as a missing grant. Writing
    # "unavailable" over last week's verdict on a green run would hide that. FAILED, nothing written.
    ip = create_entity(LOOKUP_IP, EntityType.ADDRESS)
    ip.additional_properties.update({PREFIX_SCORE + "score": "75", PREFIX_SCORE + "classification": "High"})
    gib.fail("scoring", 403, {"code": 1, "message": "FAULT-BODY-TEXT naming 198.51.100.200"})

    run(get_risk_score, [ip, create_entity("example.net", EntityType.DOMAIN)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    message = results.output_message
    assert "every scoring request" in message and "HTTP 403" in message
    assert "API login" in message and "allow-list" in message and "granted" in message and "API URL" in message
    assert "Traceback" not in message and "FAULT-BODY-TEXT" not in message
    assert platform.updated_entities == [] and ip.additional_properties[PREFIX_SCORE + "score"] == "75"
    result = results.json_output.json_result
    assert result["entities"] == [] and result["summary"]["pending"] == [LOOKUP_IP, "example.net"]


def test_a_route_refused_while_another_answered_is_unavailable_not_a_failed_run(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    # scoring/ip answered 200 (the key is proven), scoring/domain answered 403: that route is not
    # granted. The domain is written as "unavailable" and the run says so.
    gib.fail("scoring", 403, {"code": 1, "message": "FAULT-BODY-TEXT"}, after=1)  # the ip POST goes first

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("example.net", EntityType.DOMAIN)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    ip, domain = results.json_output.json_result["entities"]
    assert (ip["score"], ip["score_source"]) == (75, "api")
    # "unavailable", not "none": a playbook and the entity view can tell an error from "no data".
    assert (domain["score"], domain["score_source"], domain["classification"], domain["is_suspicious"]) == (
        None,
        "unavailable",
        "Unknown",
        False,
    )
    assert "HTTP 403" in domain["score_note"] and "not granted" in domain["score_note"]
    assert platform_props(platform, domain)[PREFIX_SCORE + "score_source"] == "unavailable"
    assert (
        "scoring/domain answered HTTP 403" in results.output_message
        and "1 entities got no API score" in results.output_message
    )
    assert "grant" in results.output_message and "FAULT-BODY-TEXT" not in json.dumps(results.json_output.json_result)
    summary = results.json_output.json_result["summary"]
    # `scored` counts entities that got an answer from the API; the unavailable one is counted apart.
    assert summary["pending"] == [] and summary["scored"] == 1 and summary["unavailable"] == 1 and summary["total"] == 2
    assert "Scored 1 of 2" in results.output_message


def test_unsupported_values_are_not_written_either_when_every_request_was_refused(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    # A private IP never reaches the API; still, "nothing was written" means nothing: FAILED, both pending.
    gib.fail("scoring", 403, {"code": 1, "message": "Forbidden"})

    run(
        get_risk_score, [create_entity("10.0.0.1", EntityType.ADDRESS), create_entity("example.net", EntityType.DOMAIN)]
    )

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED and platform.updated_entities == []
    assert results.json_output.json_result["summary"]["pending"] == ["10.0.0.1", "example.net"]


def test_a_400_beside_a_refusal_with_nothing_answered_names_both(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    # scoring/ip answered 400 (one value it cannot parse), scoring/domain 403: no request succeeded,
    # so the run fails - but the diagnosis must mention the 400 batch, not only key/grant/URL.
    gib.fail_sequence(
        "scoring", [(400, {"code": 1, "message": "FAULT-BODY-TEXT"}), (403, {"code": 1, "message": "Forbidden"})]
    )

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("example.net", EntityType.DOMAIN)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    message = results.output_message
    assert "No scoring request succeeded" in message and "HTTP 403" in message and "every scoring request" in message
    assert "HTTP 400" in message and "1 entity whose batch" in message and "FAULT-BODY-TEXT" not in message


def test_the_400_sub_clause_counts_entities_not_values(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    # A hostname and two URLs on that host share one scoring value; the sub-clause counts the three entities.
    gib.fail_sequence(
        "scoring", [(403, {"code": 1, "message": "Forbidden"}), (400, {"code": 1, "message": "FAULT-BODY-TEXT"})]
    )
    entities = [
        create_entity(LOOKUP_IP, EntityType.ADDRESS),
        create_entity("example.net", EntityType.HOSTNAME),
        create_entity("https://example.net/a", EntityType.URL),
        create_entity("https://example.net/b", EntityType.URL),
    ]

    run(get_risk_score, entities)

    results = action_output.results
    assert (
        results.execution_state.value == EXECUTION_STATE_FAILED
        and "3 entities whose batch answered HTTP 400" in results.output_message
    )
    assert len(results.json_output.json_result["summary"]["pending"]) == 4


def test_a_refused_route_first_and_an_answering_route_second_is_tolerated_too(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail(
        "scoring", 403, {"code": 1, "message": "Forbidden"}, times=1
    )  # the ip POST (first) is refused, the domain POST answers

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("example.net", EntityType.DOMAIN)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    ip, domain = results.json_output.json_result["entities"]
    assert ip["score_source"] == "unavailable" and (domain["score"], domain["score_source"]) == (100, "api")


def test_every_scoring_request_404_is_a_failed_run_naming_the_api_url(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.fail("scoring", 404, {"code": 5, "message": "not found"})

    run(get_risk_score, [create_entity("example.net", EntityType.DOMAIN)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert (
        "every scoring request" in results.output_message
        and "HTTP 404" in results.output_message
        and "API URL" in results.output_message
    )
    assert platform.updated_entities == []


def test_a_404_on_one_route_after_another_answered_is_unavailable(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("scoring", 404, {"code": 5, "message": "not found"}, after=1)

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("example.net", EntityType.DOMAIN)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    domain = results.json_output.json_result["entities"][1]
    assert domain["score_source"] == "unavailable" and "HTTP 404" in domain["score_note"]
    assert "scoring/domain answered HTTP 404" in results.output_message and "API URL" in results.output_message


def test_a_malformed_scoring_entry_is_unavailable_and_warned_not_written_as_no_data(
    caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.scoring["ip"] = (200, {"items": {LOOKUP_IP: {"ip": LOOKUP_IP, "risk_score": 75}}})  # renamed key

    with caplog.at_level("WARNING"):
        run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    item = entity(action_output)
    assert (item["score"], item["score_source"], item["classification"]) == (
        None,
        "unavailable",
        "Unknown",
    ) and "unexpected shape" in item["score_note"]
    assert platform_props(platform, item)[PREFIX_SCORE + "score_source"] == "unavailable"
    assert results.json_output.json_result["summary"] == {
        "entity_type": "score",
        "total": 1,
        "scored": 0,
        "unavailable": 1,
        "not_looked_up": 0,
        "suspicious": 0,
        "skipped": [],
        "pending": [],
    }
    assert "unexpected shape" in caplog.text and "risk_score" in caplog.text and "75" not in caplog.text
    # Run history says so too - a drift that lasts would otherwise flip every entity on green runs.
    assert (
        "scoring/ip answered 1 entr" in results.output_message
        and "unexpected shape" in results.output_message
        and "API may have changed" in results.output_message
    )


def test_a_batch_echoed_under_other_keys_names_no_value_in_history_or_log(
    caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.scoring["ip"] = (200, {"items": {"192.0.2.77": {"ip": "192.0.2.77", "riskScore": 10}}})
    gib.scoring_echo = False

    with caplog.at_level("ERROR"):
        run(get_risk_score, [create_entity("198.51.100.200", EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED and "none of the" in results.output_message
    assert "192.0.2.77" not in results.output_message and "198.51.100.200" not in results.output_message
    assert "192.0.2.77" not in caplog.text


def test_a_batch_echoing_none_of_its_keys_ends_failed_not_scored_n_of_n(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.scoring["ip"] = (200, {"items": {}})  # the legacy alias / a misroute answers an empty map
    gib.scoring_echo = False

    run(get_risk_score, [create_entity("198.51.100.200", EntityType.ADDRESS)])

    results = action_output.results
    assert (
        results.execution_state.value == EXECUTION_STATE_FAILED
        and "scoring/ip" in results.output_message
        and "none of the" in results.output_message
    )
    assert platform.updated_entities == [] and "Scored 1 of 1" not in results.output_message


def test_two_malformed_entries_are_counted_and_warned_once_per_shape(
    caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.scoring["ip"] = (
        200,
        {
            "items": {
                LOOKUP_IP: {"ip": LOOKUP_IP, "risk_score": 75},
                "198.51.100.200": {"ip": "198.51.100.200", "risk_score": 10},
            }
        },
    )

    with caplog.at_level("WARNING"):
        run(
            get_risk_score,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("198.51.100.200", EntityType.ADDRESS)],
        )

    assert "scoring/ip answered 2 entries of unexpected shape" in action_output.results.output_message
    assert caplog.text.count("unexpected shape") == 1  # one WARNING per distinct shape, not per entity


def test_all_malformed_ip_entries_still_prove_the_key_for_a_refused_domain_route(
    caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.scoring["ip"] = (200, {"items": {LOOKUP_IP: {"ip": LOOKUP_IP, "risk_score": 75}}})
    gib.fail("scoring", 403, {"code": 1, "message": "Forbidden"}, after=1)  # the domain POST is refused

    with caplog.at_level("WARNING"):
        run(
            get_risk_score,
            [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("example.net", EntityType.DOMAIN)],
        )

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    ip, domain = results.json_output.json_result["entities"]
    assert ip["score_source"] == "unavailable" and "unexpected shape" in ip["score_note"]
    assert domain["score_source"] == "unavailable" and "HTTP 403" in domain["score_note"]
    assert "scoring/domain answered HTTP 403" in results.output_message and "unexpected shape" in results.output_message


def test_the_url_insight_names_the_host_whose_score_it_carries(
    action_output: MockActionOutput, platform: PlatformWrites
) -> None:
    run(get_risk_score, [create_entity("https://example.net/login", EntityType.URL)])

    ((_, message, _),) = platform.insights
    assert "100/100" in message and "host example.net" in message


def test_a_scoring_400_leaves_the_batch_pending_and_a_run_with_nothing_else_fails_naming_it(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.fail("scoring", 400, {"code": 1, "message": "FAULT-BODY-TEXT"})
    e = create_entity("198.51.100.200", EntityType.ADDRESS)
    e.additional_properties[PREFIX_SCORE + "score"] = "75"

    run(get_risk_score, [e])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert (
        "scoring/ip" in results.output_message
        and "HTTP 400" in results.output_message
        and "time budget" not in results.output_message
    )
    assert "FAULT-BODY-TEXT" not in results.output_message
    # The advice fits this action: no "Max records" here, and a re-run of the same value is no fix.
    assert (
        "Max records" not in results.output_message
        and "summary.pending" in results.output_message
        and "cannot parse" in results.output_message
    )
    assert (
        results.json_output.json_result["summary"]["pending"] == ["198.51.100.200"]
        and results.json_output.json_result["entities"] == []
    )
    assert (
        platform.updated_entities == [] and e.additional_properties[PREFIX_SCORE + "score"] == "75"
    )  # the earlier verdict survives


def test_a_scoring_400_on_the_second_batch_keeps_the_first_batchs_scores(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("scoring", 400, {"code": 1, "message": "FAULT-BODY-TEXT"}, after=1)
    entities = [create_entity(f"198.51.100.{i}", EntityType.ADDRESS) for i in range(1, 52)]

    run(get_risk_score, entities)

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    result = results.json_output.json_result
    by_value = {e["value"]: e for e in result["entities"]}
    assert (by_value["198.51.100.1"]["score"], by_value["198.51.100.1"]["score_source"]) == (25, "api")
    assert (
        by_value["198.51.100.3"]["score"],
        by_value["198.51.100.3"]["score_source"],
        by_value["198.51.100.3"]["classification"],
    ) == (0, "api", "Unknown")  # echoed as 0 = no data
    assert (
        result["summary"]["pending"] == ["198.51.100.51"]
        and "HTTP 400" in results.output_message
        and "summary.pending" in results.output_message
    )


def test_a_scoring_400_whose_body_mentions_certificates_is_still_a_tolerated_400(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("scoring", 400, {"code": 1, "message": 'ips[1]: parsing failed: "certificate.example" timed out'})

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert (
        "HTTP 400" in results.output_message
        and "TLS" not in results.output_message
        and "timeout" not in results.output_message.lower()
    )


def test_a_scoring_400_keeps_the_local_reason_on_values_that_were_never_sent(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("scoring", 400, {"code": 1, "message": "FAULT-BODY-TEXT"})

    run(
        get_risk_score,
        [
            create_entity("10.0.0.9", EntityType.ADDRESS),
            create_entity("2001:db8::9", EntityType.ADDRESS),
            create_entity(LOOKUP_IP, EntityType.ADDRESS),
        ],
    )

    result = action_output.results.json_output.json_result
    private, ipv6 = result["entities"]
    assert "private" in private["score_note"] and "HTTP 400" not in private["score_note"]
    assert "IPv6" in ipv6["score_note"] and "HTTP 400" not in ipv6["score_note"]
    assert result["summary"]["pending"] == [LOOKUP_IP]


def test_a_permanent_scoring_status_on_batch_two_stops_the_remaining_batches(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    gib.fail("scoring", 403, {"code": 1, "message": "FAULT-BODY-TEXT"}, after=1)
    entities = [
        create_entity(f"198.51.100.{i}", EntityType.ADDRESS) for i in range(1, 102)
    ]  # three batches of 50, 50, 1

    run(get_risk_score, entities)

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    assert len(_posts(gib_session, "ip")) == 2  # batch 3 never sent
    by_value = {e["value"]: e for e in results.json_output.json_result["entities"]}
    assert (by_value["198.51.100.1"]["score"], by_value["198.51.100.1"]["score_source"]) == (25, "api")
    assert (
        by_value["198.51.100.60"]["score_source"] == "unavailable"
        and by_value["198.51.100.101"]["score_source"] == "unavailable"
    )
    # Batch 1 of this very route answered: the refusal is not "not granted" but a transient one - say so
    # on both surfaces: the entity note and the run history line.
    assert (
        "earlier batch" in by_value["198.51.100.60"]["score_note"]
        and "re-run" in by_value["198.51.100.60"]["score_note"]
    )
    assert "not granted" not in by_value["198.51.100.60"]["score_note"]
    message = results.output_message
    assert "check the account's grants" not in message and ("re-run" in message or "transient" in message)
    summary = results.json_output.json_result["summary"]
    assert summary["pending"] == [] and "51 entities got no API score" in results.output_message
    assert (summary["scored"], summary["unavailable"]) == (50, 51) and "Scored 50 of 101" in results.output_message


def test_a_404_on_a_later_batch_of_an_answered_route_is_transient_not_a_missing_route(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("scoring", 404, {"code": 5, "message": "not found"}, after=1)
    entities = [create_entity(f"198.51.100.{i}", EntityType.ADDRESS) for i in range(1, 52)]

    run(get_risk_score, entities)

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    by_value = {e["value"]: e for e in results.json_output.json_result["entities"]}
    note = by_value["198.51.100.51"]["score_note"]
    assert (
        by_value["198.51.100.51"]["score_source"] == "unavailable"
        and "does not exist" not in note
        and "earlier batch" in note
    )
    assert "API URL" not in results.output_message and "re-run" in results.output_message


def test_a_url_whose_host_batch_is_rejected_is_pending_not_unknown(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.fail("scoring", 400, {"code": 1, "message": "FAULT-BODY-TEXT"})

    run(get_risk_score, [create_entity("https://example.net/login", EntityType.URL)])

    results = action_output.results
    assert (
        results.execution_state.value == EXECUTION_STATE_FAILED
        and "scoring/domain" in results.output_message
        and "HTTP 400" in results.output_message
    )
    assert (
        results.json_output.json_result["summary"]["pending"] == ["https://example.net/login"]
        and platform.updated_entities == []
    )


def test_two_urls_on_one_refused_host_are_both_counted(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    gib.fail(
        "scoring", 403, {"code": 1, "message": "Forbidden"}, after=1
    )  # scoring/ip answers (key proven), scoring/domain is refused

    run(
        get_risk_score,
        [
            create_entity(LOOKUP_IP, EntityType.ADDRESS),
            create_entity("https://example.net/a", EntityType.URL),
            create_entity("https://example.net/b", EntityType.URL),
        ],
    )

    results = action_output.results
    assert (
        results.execution_state.value == EXECUTION_STATE_COMPLETED
        and "2 entities got no API score" in results.output_message
    )
    urls = results.json_output.json_result["entities"][1:]
    assert all(e["score_source"] == "unavailable" and e["host"] == "example.net" for e in urls)


def test_credentials_failure_ends_failed_without_a_traceback_or_connector_wording(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("scoring", 401, {"code": 1, "message": "Unauthorized"})

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    message = action_output.results.output_message
    assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
    assert "rejected the credentials" in message and "Traceback" not in message and "saved cursor" not in message


def test_an_outage_ends_failed_with_nothing_written(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.fail("scoring", 503)

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert (
        results.execution_state.value == EXECUTION_STATE_FAILED and "unavailable (HTTP 503)" in results.output_message
    )
    assert "resumes" not in results.output_message and platform.updated_entities == []
    assert results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP]


def test_malformed_scoring_body_is_named_not_crashed(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    gib.scoring["ip"] = (200, [])

    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
    assert "scoring/ip" in action_output.results.output_message and "instead of" in action_output.results.output_message


@pytest.mark.parametrize("value", ["abc", "0", "101"])
def test_a_bad_threshold_fails_with_its_name(value, action_output: MockActionOutput) -> None:
    run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": value})

    assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
    assert (
        "Suspicious threshold" in action_output.results.output_message
        and "Traceback" not in action_output.results.output_message
    )


def test_threshold_and_insight_parameters_are_honoured(
    action_output: MockActionOutput, platform: PlatformWrites
) -> None:
    run(
        get_risk_score,
        [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
        {"Suspicious threshold": "80", "Create insight": "false"},
    )

    item = entity(action_output)
    assert item["score"] == 75 and item["is_suspicious"] is False
    assert platform.insights == [] and platform.updated_entities[0].is_suspicious is False


def test_a_rerun_replaces_its_own_properties_only(action_output: MockActionOutput, platform: PlatformWrites) -> None:
    e = create_entity("198.51.100.250", EntityType.ADDRESS)  # not in the scoring fixture: echoed as 0 (no data)
    e.additional_properties.update({
        PREFIX_SCORE + "score": "95",
        PREFIX_SCORE + "notes": "old",
        "GIB_TI_ioc_malware": "SynthLoader",
    })

    run(get_risk_score, [e])

    props = platform.updated_entities[0].additional_properties
    assert props[PREFIX_SCORE + "score"] == "0" and PREFIX_SCORE + "notes" not in props
    assert props["GIB_TI_ioc_malware"] == "SynthLoader"


def test_a_programming_error_propagates_as_a_traceback_not_as_a_bad_parameter(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput
) -> None:
    monkeypatch.setattr(
        "group_ib_ti.core.enrichment.score_ips",
        lambda poller, values: (_ for _ in ()).throw(ValueError("boom in score_ips")),
    )

    with pytest.raises(ValueError, match="boom in score_ips"):
        run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])


class TestTheResultValueSaysSomethingWasScored:
    """The action's result is true when at least one entity got a score - whether or not it is suspicious. Which
    entities are suspicious is in the result and in each entity's ``GIB_TI_score_is_suspicious`` property."""

    def test_a_scored_entity_below_the_threshold_is_a_true_result(self, action_output: MockActionOutput) -> None:
        run(get_risk_score, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": "80"})

        results = action_output.results
        assert entity(action_output)["is_suspicious"] is False
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True

    def test_nothing_scored_is_a_false_result(self, action_output: MockActionOutput) -> None:
        run(get_risk_score, [create_entity("10.0.0.5", EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is False

    def test_the_definition_and_the_readme_say_what_the_result_means(self) -> None:
        import yaml

        from ..common import INTEGRATION_PATH

        description = yaml.safe_load(
            (INTEGRATION_PATH / "actions" / "get_risk_score.yaml").read_text(encoding="utf-8")
        )["description"]
        readme = " ".join((INTEGRATION_PATH / "README.md").read_text(encoding="utf-8").split())
        for text in (" ".join(description.split()), readme):
            assert "true when at least one entity was scored" in text


def test_a_message_never_names_the_entities_by_an_internal_key() -> None:
    from group_ib_ti.core import enrichment

    actions = [
        value for name, value in vars(enrichment).items() if name.startswith("ACTION_") and isinstance(value, str)
    ]
    words = {action: enrichment.entity_word(action) for action in actions}
    assert words[enrichment.ACTION_IOC] == "IoC " and words[enrichment.ACTION_CVE] == "CVE "
    assert words[enrichment.ACTION_SCORE] == "" and words[enrichment.ACTION_WHOIS] == ""
    assert not [word for action, word in words.items() if word.strip() == action]
