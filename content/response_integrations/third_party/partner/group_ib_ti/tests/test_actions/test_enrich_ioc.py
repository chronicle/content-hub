"""Enrich IoC: one action for IP, domain, URL and hash entities over ioc/primary only.

The kind is detected per entity; the score is the feed's own riskScore (never the scoring API -
that is Get Risk Score's job); the verdict is written under the GIB_TI_ioc_ prefix.
"""

from __future__ import annotations

import json

import pytest
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import enrich_ioc, get_risk_score
from group_ib_ti.core.enrichment import PREFIX_IOC, PREFIX_SCORE

from ..common import INTEGRATION_PATH, EntityType, result_example
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import LOOKUP_HASHES, LOOKUP_IP, LOOKUP_URL
from .enrich_helpers import EXPIRED_DEADLINE, SCORE_KEYS, STABLE_KEYS, entity, lookups, run


def test_a_feed_scored_ip_is_found_flagged_and_written_under_its_own_prefix(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
    item = entity(action_output)
    assert set(item) == STABLE_KEYS
    assert (
        item["entity_type"] == "ip"
        and item["found"] is True
        and item["collections"] == [{"collection": "ioc/primary", "records": 1}]
    )
    assert (item["score"], item["score_source"], item["classification"], item["is_suspicious"]) == (
        95,
        "feed",
        "Malicious",
        True,
    )
    assert item["context"]["malware"] == ["SynthLoader"] and item["context"]["tlp"] == "TLP:AMBER"
    # The quoted lookup, the bound, and - this action never asks the scoring API.
    calls = [r.request.url.path for r in gib_session.request_history]
    assert calls == ["/api/v2/ioc/primary/updated", "/api/v2/ioc/primary/updated"]
    lookup = gib_session.request_history[0].request
    assert query_params(lookup)["q"] == f'"{LOOKUP_IP}"' and query_params(lookup)["limit"] == "10"
    (written,) = platform.updated_entities
    assert written.is_enriched is True and written.is_suspicious is True
    props = written.additional_properties
    assert (
        props[PREFIX_IOC + "score"] == "95"
        and props[PREFIX_IOC + "score_source"] == "feed"
        and props[PREFIX_IOC + "classification"] == "Malicious"
    )
    assert (
        props[PREFIX_IOC + "is_suspicious"] == "True"
        and props[PREFIX_IOC + "malware"] == "SynthLoader"
        and props[PREFIX_IOC + "found"] == "True"
    )
    assert not any(k.startswith("GIB_TI_") and not k.startswith(PREFIX_IOC) for k in props)
    ((who, message, triggered_by),) = platform.insights
    assert (
        who == LOOKUP_IP
        and "95/100" in message
        and "source: feed" in message
        and "SynthLoader" in message
        and triggered_by == "Group-IB TI"
    )
    assert "1 suspicious" in results.output_message


def test_one_run_handles_every_ioc_kind_and_labels_each(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    pages = [
        load_fixture("ioc_primary_lookup_ip_hit.json"),
        load_fixture("ioc_primary_lookup_url_hit.json"),
        load_fixture("ioc_primary_lookup_hash_hit.json"),
    ]
    gib.set_updated_pages("ioc/primary", pages)
    entities = [
        create_entity(LOOKUP_IP, EntityType.ADDRESS),
        create_entity(LOOKUP_URL, EntityType.URL),
        create_entity(LOOKUP_HASHES["sha256"].upper(), EntityType.FILEHASH),
        create_entity("Example.COM.", EntityType.HOSTNAME),
        create_entity("jdoe", EntityType.USER),
    ]

    run(enrich_ioc, entities, {"Max records": "1"})

    result = action_output.results.json_output.json_result
    kinds = [(e["entity_type"], e["value"], e["found"], e["score"]) for e in result["entities"]]
    assert kinds == [
        ("ip", LOOKUP_IP, True, 95),
        ("url", LOOKUP_URL, True, 60),
        ("hash", LOOKUP_HASHES["sha256"], True, 100),
        ("domain", "example.com", False, None),
    ]
    assert result["summary"] == {
        "entity_type": "ioc",
        "total": 5,
        "enriched": 4,
        "found": 3,
        "not_looked_up": 0,
        "suspicious": 3,
        "skipped": ["jdoe"],
        "pending": [],
    }
    assert lookups(gib_session, "ioc/primary") == [
        f'"{LOOKUP_IP}"',
        f'"{LOOKUP_URL}"',
        f'"{LOOKUP_HASHES["sha256"]}"',
        '"example.com"',
    ]
    assert not any(r.request.url.path.endswith(("/scoring/ip", "/scoring/domain")) for r in gib_session.request_history)


def test_private_ipv4_and_internal_names_are_not_looked_up_ipv6_is(
    action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    run(
        enrich_ioc,
        [
            create_entity("10.0.0.1", EntityType.ADDRESS),
            create_entity("fileserver.corp.local", EntityType.HOSTNAME),
            create_entity("2001:db8::1", EntityType.ADDRESS),
        ],
    )

    assert (
        action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        and action_output.results.result_value is False
    )
    assert lookups(gib_session, "ioc/primary") == [
        '"2001:db8::1"'
    ]  # not found: one GET (the empty page is the terminal page)
    private, internal, ipv6 = action_output.results.json_output.json_result["entities"]
    assert private["score"] is None and private["classification"] == "Unknown" and "private" in private["score_note"]
    assert private["notes"] == [f"ioc/primary not queried: {private['score_note']}"]
    assert "internal" in internal["score_note"] and internal["notes"] == [
        f"ioc/primary not queried: {internal['score_note']}"
    ]
    assert ipv6["found"] is False and ipv6["score"] is None and ipv6["notes"] == []
    # Insights without a condition - the IPv6 entity was looked up (not found) and gets
    # one;
    # the private and internal values were not looked up and get none.
    assert all(not e.is_suspicious and e.is_enriched for e in platform.updated_entities) and sorted(
        w.lower() for w, _, _ in platform.insights
    ) == ["10.0.0.1", "2001:db8::1", "fileserver.corp.local"]  # the platform upper-cases identifiers
    assert (
        sum(" was not looked up - " in message for _, message, _ in platform.insights) == 2
    )  # the private and internal values, told why
    props = platform.updated_entities[0].additional_properties
    assert "private" in props[PREFIX_IOC + "score_note"] and "not queried" in props[PREFIX_IOC + "notes"]


def test_a_cidr_range_is_skipped_not_looked_up(action_output: MockActionOutput, gib_session: GroupIBTISession) -> None:
    # A range passes `validators.ipv4/ipv6` and fails `ipaddress.ip_address` inside the internal-address check
    # ("not an IP address" carries no "private"); it must not be sent to ioc/primary.
    ranges = ["10.0.0.0/8", "192.168.1.5/32", "fd00::1/128", "198.51.100.0/24"]
    run(enrich_ioc, [create_entity(v, EntityType.ADDRESS) for v in ranges])

    assert (
        action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED and gib_session.request_history == []
    )
    assert action_output.results.json_output.json_result["summary"]["skipped"] == ranges


def test_a_name_idna_cannot_round_trip_is_skipped_not_looked_up(
    action_output: MockActionOutput, gib_session: GroupIBTISession
) -> None:
    # IDNA 2003 maps `ß` -> `ss`, drops a joiner, folds a final sigma -
    # the lookup would attribute another, existing domain's record and score to the entity.
    names = ["straße.example", "a‍b.example", "τελος.example"]
    run(enrich_ioc, [create_entity(v, EntityType.HOSTNAME) for v in names])

    assert (
        action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED and gib_session.request_history == []
    )
    assert action_output.results.json_output.json_result["summary"]["skipped"] == names


def test_a_non_canonical_ipv6_is_looked_up_and_scored_in_its_canonical_form(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    # The feed holds `2001:db8::1`; an expanded / upper-case entity must find it and
    # `_element_score` must match the element - verbatim, the lookup missed the element and no feed score was derived.
    page = load_fixture("ioc_primary_lookup_ip_hit.json")
    for record in page["items"]:
        record["ip"] = [{**element, "ip": "2001:db8::1"} for element in record["ip"]]
    gib.set_updated_pages("ioc/primary", [page])

    run(enrich_ioc, [create_entity("2001:0DB8:0000:0000:0000:0000:0000:0001", EntityType.ADDRESS)])

    assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED, (
        action_output.results.output_message
    )
    item = action_output.results.json_output.json_result["entities"][0]
    assert item["entity"] == "2001:0DB8:0000:0000:0000:0000:0000:0001" and item["value"] == "2001:db8::1"
    assert item["found"] is True and item["score"] == 95 and item["score_source"] == "feed"
    assert lookups(gib_session, "ioc/primary") == ['"2001:db8::1"'] * 2  # the page, then the terminal empty page


def test_an_ipv4_mapped_ipv6_is_looked_up_and_scored_as_the_ipv4(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    # `::ffff:<ipv4>` is how dual-stack servers log an IPv4 client; canonicalised as
    # IPv6 it is hex (`::ffff:cb00:7105`), a value no feed holds, so the known-bad IPv4 read as clean and the earlier
    # `GIB_TI_ioc_*` verdict was replaced. The IPv4 inside is what is looked up and matched.
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])

    run(enrich_ioc, [create_entity(f"::ffff:{LOOKUP_IP}", EntityType.ADDRESS)])

    assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED, (
        action_output.results.output_message
    )
    item = action_output.results.json_output.json_result["entities"][0]
    assert item["entity"] == f"::ffff:{LOOKUP_IP}" and item["value"] == LOOKUP_IP and item["entity_type"] == "ip"
    assert item["found"] is True and item["score"] == 95 and item["score_source"] == "feed"
    assert lookups(gib_session, "ioc/primary") == [f'"{LOOKUP_IP}"'] * 2


def test_internal_ipv6_is_not_looked_up_in_the_feed_either(
    action_output: MockActionOutput, gib_session: GroupIBTISession
) -> None:
    # Loopback, link-local, ULA, unspecified and IPv4-mapped private
    # addresses - as an Address or a URL's host - are internal identifiers and never reach ioc/primary.
    internal = [create_entity(v, EntityType.ADDRESS) for v in ("::1", "fe80::1", "fd00::5", "::", "::ffff:10.0.0.1")]
    internal.append(create_entity("http://[fd00::5]/x", EntityType.URL))
    run(enrich_ioc, internal + [create_entity("2001:db8::1", EntityType.ADDRESS)])

    assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
    assert lookups(gib_session, "ioc/primary") == ['"2001:db8::1"']
    for item in action_output.results.json_output.json_result["entities"][:6]:
        assert (
            item["score"] is None
            and "private" in item["score_note"]
            and item["notes"] == [f"ioc/primary not queried: {item['score_note']}"]
        ), item


def test_a_url_with_a_feed_score_is_flagged_and_an_unknown_url_is_not_found(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_url_hit.json")])

    run(
        enrich_ioc,
        [create_entity(LOOKUP_URL, EntityType.URL), create_entity("https://example.net/login", EntityType.URL)],
    )

    hit, miss = action_output.results.json_output.json_result["entities"]
    assert (hit["score"], hit["score_source"], hit["classification"], hit["is_suspicious"]) == (
        60,
        "feed",
        "High",
        True,
    )
    assert lookups(gib_session, "ioc/primary")[0] == f'"{LOOKUP_URL}"'
    # No host fallback here: scoring is Get Risk Score's job.
    assert miss["found"] is False and (miss["score"], miss["score_source"], miss["classification"]) == (
        None,
        "none",
        "Unknown",
    )
    assert not any(r.request.url.path.endswith("/scoring/domain") for r in gib_session.request_history)


def test_credentials_in_a_url_are_stripped_before_the_lookup(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    # A URL entity with userinfo went to ioc/primary whole, secret included.
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_url_hit.json")])
    with_credentials = LOOKUP_URL.replace("://", "://user:secret@", 1)

    run(enrich_ioc, [create_entity(with_credentials, EntityType.URL)])

    (item,) = action_output.results.json_output.json_result["entities"]
    assert item["entity"] == with_credentials and item["value"] == LOOKUP_URL
    assert item["found"] is True and item["score"] == 60  # the stripped URL is the record's own value
    assert lookups(gib_session, "ioc/primary") == [f'"{LOOKUP_URL}"'] * 2
    assert not any("secret" in str(r.request.url) or "user:" in str(r.request.url) for r in gib_session.request_history)


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256"])
def test_file_record_score_for_any_hash_type(algorithm, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_hash_hit.json")])
    value = LOOKUP_HASHES[algorithm].upper()  # the case the analyst typed must not matter

    run(enrich_ioc, [create_entity(value, EntityType.FILEHASH)])

    item = entity(action_output)
    assert item["value"] == value.lower() and item["entity_type"] == "hash" and item["found"] is True
    assert (item["score"], item["score_source"], item["classification"], item["is_suspicious"]) == (
        100,
        "feed",
        "Malicious",
        True,
    )
    assert item["context"]["malware"] == ["SynthRAT"]


def test_found_without_a_risk_score_is_alert_only(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    page = load_fixture("ioc_primary_lookup_ip_hit.json")
    for element in page["items"][0]["ip"]:
        element.pop("riskScore", None)
    gib.set_updated_pages("ioc/primary", [page])

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    item = entity(action_output)
    assert (
        item["found"] is True
        and item["score"] is None
        and item["score_source"] == "none"
        and item["is_suspicious"] is False
    )
    assert "alert-only" in item["notes"][0] and len(platform.insights) == 1  # Found without a score gets an insight


def test_a_rerun_replaces_its_own_properties_wholesale_and_leaves_other_prefixes(
    action_output: MockActionOutput, platform: PlatformWrites
) -> None:
    e = create_entity("198.51.100.250", EntityType.ADDRESS)
    e.additional_properties.update({
        PREFIX_IOC + "malware": "OldLoader",
        PREFIX_IOC + "score": "95",
        PREFIX_SCORE + "score": "75",
        "OtherTool_score": "kept",
    })
    e.is_suspicious = True  # raised last week - by this integration or by another one

    run(enrich_ioc, [e])  # nothing found this time

    props = platform.updated_entities[0].additional_properties
    assert (
        PREFIX_IOC + "malware" not in props
        and props[PREFIX_IOC + "score"] == ""
        and props[PREFIX_IOC + "found"] == "False"
    )
    assert (
        props[PREFIX_SCORE + "score"] == "75" and props["OtherTool_score"] == "kept"
    )  # another action's verdict is not this one's to erase
    # The platform flag is only ever raised, never cleared (another tool may own it).
    assert platform.updated_entities[0].is_suspicious is True and props[PREFIX_IOC + "is_suspicious"] == "False"


def test_enrich_ioc_then_get_risk_score_keep_each_others_properties(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
    e = create_entity(LOOKUP_IP, EntityType.ADDRESS)

    run(enrich_ioc, [e])
    run(get_risk_score, [e])

    props = e.additional_properties
    assert props[PREFIX_IOC + "score"] == "95" and props[PREFIX_IOC + "malware"] == "SynthLoader"
    assert props[PREFIX_SCORE + "score"] == "75" and props[PREFIX_SCORE + "score_source"] == "api"
    assert len(platform.insights) == 2  # each action writes its own


def test_the_entity_json_carries_the_verdict_but_not_the_records(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    from soar_sdk.ScriptResult import ScriptResult

    captured: list[tuple[str, dict]] = []
    original = ScriptResult.add_entity_json
    monkeypatch.setattr(
        ScriptResult,
        "add_entity_json",
        lambda self, identifier, payload, entity_type=None: (
            captured.append((identifier, payload)),
            original(self, identifier, payload, entity_type),
        ),
    )
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    ((identifier, payload),) = captured
    assert identifier == LOOKUP_IP and "records" not in payload and payload["score"] == 95
    assert entity(action_output)["records"]["ioc/primary"]


def test_wrong_shaped_record_fields_are_ignored_not_crashed(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    page = load_fixture("ioc_primary_lookup_ip_hit.json")
    page["items"][0].update({
        "tags": "not-a-list",
        "dateFirstSeen": 1700000000,
        "dateLastSeen": None,
        "malwareList": [{"name": "SynthLoader"}, "stray"],
    })
    gib.set_updated_pages("ioc/primary", [page])

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
    context = entity(action_output)["context"]
    assert (
        context["tags"] == []
        and context["first_seen"] is None
        and context["last_seen"] is None
        and context["malware"] == ["SynthLoader"]
    )


def test_entities_of_other_kinds_and_malformed_values_are_skipped_not_failed(action_output: MockActionOutput) -> None:
    run(
        enrich_ioc,
        [
            create_entity("jdoe", EntityType.USER),
            create_entity("CVE-2026-0001", EntityType.CVE),
            create_entity("not an ip", EntityType.ADDRESS),
        ],
    )

    assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
    summary = action_output.results.json_output.json_result["summary"]
    assert summary["skipped"] == ["jdoe", "CVE-2026-0001", "not an ip"] and summary["enriched"] == 0
    assert "Skipped 3" in action_output.results.output_message


@pytest.mark.parametrize("value", ["abc", "0", "101"])
def test_a_bad_threshold_fails_with_its_name(value, action_output: MockActionOutput) -> None:
    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Suspicious threshold": value})

    assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
    assert (
        "Suspicious threshold" in action_output.results.output_message
        and "Traceback" not in action_output.results.output_message
    )


def test_threshold_and_insight_parameters_are_honoured(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])

    run(
        enrich_ioc,
        [create_entity(LOOKUP_IP, EntityType.ADDRESS)],
        {"Suspicious threshold": "96", "Create insight": "false"},
    )

    item = entity(action_output)
    assert item["score"] == 95 and item["is_suspicious"] is False
    assert platform.insights == [] and platform.updated_entities[0].is_suspicious is False


def test_a_bool_parameter_a_playbook_left_unresolved_fails_with_its_name(action_output: MockActionOutput) -> None:
    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Create insight": "[Placeholder.Unresolved]"})

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert "Create insight" in results.output_message and "Traceback" not in results.output_message


def test_a_missing_credential_is_named_without_connector_wording(
    caplog: pytest.LogCaptureFixture, action_output: MockActionOutput
) -> None:
    with caplog.at_level("ERROR"):
        set_metadata(
            integration_config={
                "API login": "",
                "API key": "k",
                "API URL": "https://tap.group-ib.com/api/v2/",
                "Verify SSL": True,
            },
            entities=[create_entity(LOOKUP_IP, EntityType.ADDRESS)],
        )(enrich_ioc.main)()

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert "Traceback" in caplog.text  # the stack is in the log for whoever debugs a set-up failure
    assert (
        "API login" in results.output_message
        and "Connector parameters" not in results.output_message
        and "Traceback" not in results.output_message
    )


def test_a_lookup_route_404_ends_failed_with_a_message_not_a_traceback(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("updated", 404, {"code": 5, "message": "not found"})

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert "HTTP 404" in results.output_message and "API URL" in results.output_message
    assert "Traceback" not in results.output_message and LOOKUP_IP not in results.output_message


def test_a_lookup_route_400_ends_failed_without_the_server_text(
    action_output: MockActionOutput, gib: MockGroupIBTI, caplog
) -> None:
    # The feeds' 400 bodies echo part of the query value and ciaops
    # quotes them as "Server said: …" - the status reaches run history and the log, the server's text does not.
    gib.fail(
        "updated", 400, {"code": 1, "message": 'query: parse string: invalid query: 1:8: unexpected token "ZZMARKER"'}
    )

    with caplog.at_level("INFO"):
        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert "HTTP 400" in results.output_message and "Traceback" not in results.output_message
    assert "ZZMARKER" not in results.output_message and "Server said" not in results.output_message
    assert "ZZMARKER" not in caplog.text


def test_a_403_on_the_lookup_route_names_the_missing_grant_as_a_cause(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert (
        "HTTP 403" in results.output_message
        and "not granted" in results.output_message
        and "Ping" in results.output_message
    )


def test_a_lookup_failure_mid_run_writes_the_verdicts_already_obtained_then_fails(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
    gib.fail("updated", 503, after=2)  # IP 1: page + terminal page; IP 2 fails

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("198.51.100.200", EntityType.ADDRESS)])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert (
        "unavailable (HTTP 503)" in results.output_message
        and "Verdicts for 1 of 2 IoC entities were written" in results.output_message
    )
    assert "saved cursor" not in results.output_message and "Traceback" not in results.output_message
    result = results.json_output.json_result
    assert [e["entity"] for e in result["entities"]] == [LOOKUP_IP] and result["summary"]["pending"] == [
        "198.51.100.200"
    ]
    assert (result["entities"][0]["score"], result["entities"][0]["score_source"]) == (95, "feed")
    assert [e.identifier for e in platform.updated_entities] == [LOOKUP_IP] and len(platform.insights) == 1


def test_no_further_entity_starts_once_the_budget_is_spent(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession, platform: PlatformWrites
) -> None:
    # One IoC action now takes every IP, domain, URL and hash on a case: the time budget must hold here too.
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])

    run(
        enrich_ioc,
        [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("198.51.100.200", EntityType.ADDRESS)],
        input_context=EXPIRED_DEADLINE,
    )

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    # The first entity only - and with the budget already spent the drain stops after its first page
    # (no terminal-page request); the second entity is never started.
    assert lookups(gib_session, "ioc/primary") == [f'"{LOOKUP_IP}"']
    result = results.json_output.json_result
    assert [e["entity"] for e in result["entities"]] == [LOOKUP_IP] and result["summary"]["pending"] == [
        "198.51.100.200"
    ]
    assert "time budget" in results.output_message and "run the action again" in results.output_message
    assert [e.identifier for e in platform.updated_entities] == [LOOKUP_IP]


def test_a_lookup_failure_on_the_first_entity_writes_nothing_and_says_so(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    gib.fail("updated", 503)

    run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS), create_entity("198.51.100.200", EntityType.ADDRESS)])

    results = action_output.results
    assert (
        results.execution_state.value == EXECUTION_STATE_FAILED and "No verdicts were written" in results.output_message
    )
    assert (
        results.json_output.json_result["summary"]["pending"] == [LOOKUP_IP, "198.51.100.200"]
        and platform.updated_entities == []
    )


def test_a_programming_error_inside_the_lookup_propagates_as_a_traceback_not_as_a_bad_parameter(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.set_updated_pages("ioc/primary", [load_fixture("ioc_primary_lookup_ip_hit.json")])
    monkeypatch.setattr(
        "group_ib_ti.core.enrichment._ioc_context",
        lambda records: (_ for _ in ()).throw(ValueError("boom in _ioc_context")),
    )

    with pytest.raises(ValueError, match="boom in _ioc_context"):
        run(enrich_ioc, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])


def test_the_action_definitions_declare_the_right_parameters() -> None:
    expected = {
        "enrich_ioc": {"Suspicious threshold", "Create insight", "Max records"},
        "get_risk_score": {"Suspicious threshold", "Create insight"},
        "search_compromised_email": {
            "Suspicious threshold",
            "Create insight",
            "Max records",
            "Mask sensitive data",
            "Collections",
        },
        "search_cve": {
            "Suspicious threshold",
            "Create insight",
            "Max records",
            "Mask sensitive data",
        },  # The switch
    }
    for stem, names in expected.items():
        doc = yaml.safe_load((INTEGRATION_PATH / "actions" / f"{stem}.yaml").read_text(encoding="utf-8"))
        params = {p["name"]: p for p in doc["parameters"]}
        assert set(params) == names, stem
        assert (
            params["Suspicious threshold"]["default_value"] == "60"
            and str(params["Create insight"]["default_value"]).lower() == "true"
        ), stem
        if "Max records" in params:
            assert params["Max records"]["default_value"] == "10", stem
        if "Mask sensitive data" in params:
            # Off by default; the description names what may require it on.
            # Search CVE's switch covers exploit code (Group-IB intelligence), not
            # cards.
            wording = "Group-IB intelligence" if stem == "search_cve" else "PCI DSS"
            assert (
                wording in params["Mask sensitive data"]["description"]
                and str(params["Mask sensitive data"]["default_value"]).lower() == "false"
            ), stem
        assert doc["script_result_name"] == "is_success"
        example = json.loads(result_example(doc))
        assert "entities" in example and "summary" in example, stem
        # The platform offers playbook authors the JSON paths of the example: its summary keys must be
        # exactly what result_json() produces for that action.
        summary_keys = {"entity_type", "total", "suspicious", "skipped", "pending"} | (
            {"scored", "unavailable"} if stem == "get_risk_score" else {"enriched", "found"}
        )
        if stem in ("get_risk_score", "enrich_ioc"):  # the two actions that leave some values unsent
            summary_keys |= {"not_looked_up"}
        assert set(example["summary"]) == summary_keys, stem
        for row in example["entities"]:
            assert set(row) == (SCORE_KEYS if stem == "get_risk_score" else STABLE_KEYS), stem
    for stem in ("enrich_ip", "enrich_domain", "enrich_url", "enrich_hash", "enrich_email", "enrich_cve"):
        assert (
            not (INTEGRATION_PATH / "actions" / f"{stem}.yaml").exists()
            and not (INTEGRATION_PATH / "actions" / f"{stem}.py").exists()
        )


def test_every_readme_sentence_about_the_400_retry_says_first_page() -> None:
    # The rule is "only a first-page 400 is retried, once"; a later-page 400 keeps the pages read and is
    # never retried. Every README mention of the retry must carry the qualifier, or the docs drift again.
    import re

    text = (INTEGRATION_PATH / "README.md").read_text(encoding="utf-8")
    # The reference section holds the full action descriptions, where "retried once" is also said of a PDF download.
    text = text[: text.index("## Action reference - full behaviour")]
    sentences = [s for s in re.split(r"(?<=[.;|])\s", text) if "retried once" in s]
    assert sentences, "the README should describe the 400 retry"
    for sentence in sentences:
        assert "first-page" in sentence, sentence[:160]
    docstring = (INTEGRATION_PATH / "core" / "enrichment.py").read_text(encoding="utf-8").split('"""', 2)[1]
    assert "first-page" in docstring and "later-page 400" in docstring
