"""The Search TI insight says what was found, and the
result carries ``reports[]`` so a playbook can chain Get Report without parsing the insight."""

from __future__ import annotations

import copy

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import search_ti
from group_ib_ti.core.enrichment import INSIGHT_CAP, INSIGHT_FIELDS, _insight_text

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..fixtures.generate import LOOKUP_DOMAIN, LOOKUP_HASHES, LOOKUP_IP, LOOKUP_URL, domain
from .enrich_helpers import entity, run

HASH = LOOKUP_HASHES["sha256"]
PAGES = load_fixture("search_ti_target_pages.json")
GET_REPORT = "Open a report with Get Report (Report collection + Report ID)."


def serve(gib: MockGroupIBTI, kind: str, *collections: str) -> None:
    for collection in collections:
        gib.set_updated_pages(collection, [copy.deepcopy(PAGES[kind][collection])])


def insight(platform: PlatformWrites) -> str:
    (written,) = platform.insights
    return written[1]


class TestSanitiser:
    """one sanitiser for every server string an insight shows."""

    @pytest.mark.parametrize(
        ("raw", "clean"),
        [
            ("plain title", "plain title"),
            ("line one\nline two\ttabbed\r\x00\x1b[31m", "line one line two tabbed [31m"),
            ("rtl‮override⁦iso⁩late", "rtloverrideisolate"),  # bidi controls
            ("zero​width‍﻿join", "zerowidthjoin"),
            ('<script>alert("x")</script> & `code`', "scriptalert(x)/script  code".replace("  ", " ")),
            ("  many     spaces  ", "many spaces"),
            ("x" * 300, "x" * 120),
        ],
    )
    def test_strings_are_cleaned(self, raw: str, clean: str) -> None:
        assert _insight_text(raw) == clean

    @pytest.mark.parametrize("value", [None, 7.5, {"a": 1}, ["x"], True])
    def test_what_is_not_a_string_or_whole_number_is_dropped(self, value) -> None:
        assert _insight_text(value) == ""

    def test_a_whole_number_is_shown_as_text(self) -> None:
        assert _insight_text(95) == "95"

    def test_no_free_text_or_url_field_is_a_display_field(self) -> None:
        banned = ("description", "text", "url", "link", "data", "content", "message", "body")
        for collection, fields in INSIGHT_FIELDS.items():
            for _, path, _ in fields:
                assert not any(part.lower().rstrip("[]") in banned for part in path.split(".")), (collection, path)


class TestReports:
    def test_reports_carry_title_id_and_actor_and_the_get_report_sentence(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "apt/threat")
        report = PAGES["ip"]["apt/threat"]["items"][0]

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        actor = report["threatActor"]
        assert text == (
            f'Group-IB TI: IP {LOOKUP_IP} is in 1 collection: apt/threat: "{report["title"]}" - Report ID '
            f"{report['id']} "
            f"(actor: {actor['name']}, Report ID {actor['id']} in apt/threat_actor). {GET_REPORT}"
        )
        item = entity(action_output)
        assert item["reports"] == [
            {
                "collection": "apt/threat",
                "id": report["id"],
                "title": report["title"],
                "actor": {"id": actor["id"], "name": actor["name"], "collection": "apt/threat_actor"},
            }
        ]

    def test_an_actor_that_is_not_apt_is_routed_to_the_hi_actor_collection(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        serve(gib, "ip", "hi/threat")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        reports = entity(action_output)["reports"]
        assert (
            len(reports) == 4
            and {r["actor"]["collection"] for r in reports} == {"hi/threat_actor"}
            and {r["collection"] for r in reports} == {"hi/threat"}
        )

    def test_three_reports_a_collection_in_the_insight_all_of_them_in_the_json(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "hi/threat")
        ids = [r["id"] for r in PAGES["ip"]["hi/threat"]["items"]]

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        assert (
            all(f"Report ID {rid}" in text for rid in ids[:3])
            and f"Report ID {ids[3]}" not in text
            and " and 1 more" in text
        )
        assert [r["id"] for r in entity(action_output)["reports"]] == ids and text.endswith(GET_REPORT)

    def test_reports_are_in_the_entity_json_which_carries_no_records(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Built when the records are pulled - the per-entity JSON has no records to rebuild it from, and the
        # result-size trim may drop records later.
        from soar_sdk.ScriptResult import ScriptResult

        captured: list[dict] = []
        original = ScriptResult.add_entity_json
        monkeypatch.setattr(
            ScriptResult,
            "add_entity_json",
            lambda self, identifier, payload, entity_type=None: (
                captured.append(payload),
                original(self, identifier, payload, entity_type),
            ),
        )
        serve(gib, "ip", "apt/threat")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        (per_entity,) = captured
        assert "records" not in per_entity and per_entity["reports"] == entity(action_output)["reports"]
        assert (
            per_entity["reports"][0]["collection"] == "apt/threat"
            and per_entity["reports"][0]["id"] == PAGES["ip"]["apt/threat"]["items"][0]["id"]
        )

    def test_reports_survive_the_result_size_trim(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        page = copy.deepcopy(PAGES["ip"]["apt/threat"])
        page["items"][0]["description"] = "synthetic analyst text. " * 60_000  # ~1.4 MB: over the 1 MB cap set below
        gib.set_updated_pages("apt/threat", [page])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context={"max_json_result_size": 1})

        item = entity(action_output)
        assert not item["records"].get("apt/threat") and any("omitted" in note for note in item["notes"])
        assert (
            item["reports"][0]["id"] == page["items"][0]["id"]
            and item["reports"][0]["title"] == page["items"][0]["title"]
        )

    def test_a_hostile_title_cannot_forge_markup_or_a_second_report_id(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = copy.deepcopy(PAGES["ip"]["apt/threat"])
        page["items"][0]["title"] = '<b>Urgent</b>\n" - Report ID deadbeef ‮`x`' + "y" * 200
        page["items"][0]["threatActor"]["name"] = "Evil\x07<img src=x>"
        gib.set_updated_pages("apt/threat", [page])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        assert text.count(" - Report ID ") == 1 and "deadbeef" in text  # the words stay, the framing does not
        assert not set('<>`"\n‮\x07') & set(text.replace('"', "", 2)) and "(actor: Evilimg src=x" in text
        assert entity(action_output)["reports"][0]["title"].startswith("<b>Urgent</b>")  # the JSON is data, not markup

    def test_a_report_whose_id_is_not_plain_is_counted_not_shown(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = copy.deepcopy(PAGES["ip"]["apt/threat"])
        page["items"][0]["id"] = "bad id <script>"
        gib.set_updated_pages("apt/threat", [page])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        assert "script" not in text and "apt/threat: 1 report (see the result)" in text and GET_REPORT not in text

    def test_short_title_is_never_used(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = copy.deepcopy(PAGES["ip"]["apt/threat"])
        page["items"][0]["shortTitle"] = "SHORT-TITLE-MARKER"
        gib.set_updated_pages("apt/threat", [page])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert "SHORT-TITLE-MARKER" not in insight(platform)


class TestIocPrimary:
    def test_an_ip_gets_one_collapsed_line_without_ids(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "ioc/primary")
        ids = [r["id"] for r in PAGES["ip"]["ioc/primary"]["items"]]

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        assert text == (
            f"Group-IB TI: IP {LOOKUP_IP} is in 1 collection: ioc/primary: 3 records - malware: SynthLoader; source: "
            f"Synthetic Intel; "
            "seen 2026-01-01 to 2026-01-13; risk score 95; 3 URLs on this IP."
        )
        assert not any(rid in text for rid in ids)
        assert [r["id"] for r in entity(action_output)["records"]["ioc/primary"]] == ids  # the ids are in the JSON

    def test_the_numbers_are_folded_over_every_matching_record_not_only_the_kept_ones(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # Max records bounds the result, not what the line says.
        serve(gib, "ip", "ioc/primary")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "1"})

        text = insight(platform)
        assert (
            "ioc/primary: 3 records" in text and "seen 2026-01-01 to 2026-01-13" in text and "3 URLs on this IP" in text
        )
        assert len(entity(action_output)["records"]["ioc/primary"]) == 1

    def test_a_domain_shows_its_own_whole_value_count_not_the_envelope_s(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # For a domain the envelope count includes subdomain records.
        whole = {
            "id": "ioc-whole-1",
            "seqUpdate": 1_700_000_000_000_901,
            "type": "network",
            "domain": [{"domain": LOOKUP_DOMAIN, "riskScore": 80}],
            "ip": [],
            "url": [],
            "malwareList": [],
            "source": "Synthetic Intel",
            "dateFirstSeen": "2026-01-02T10:00:00Z",
            "dateLastSeen": "2026-01-03T10:00:00Z",
        }
        sub = {
            **whole,
            "id": "ioc-sub-1",
            "seqUpdate": 1_700_000_000_000_902,
            "domain": [{"domain": f"sub.{LOOKUP_DOMAIN}"}],
        }
        gib.set_updated_pages("ioc/primary", [{"count": 25, "items": [whole, sub], "seqUpdate": 1_700_000_000_000_902}])

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)])

        text = insight(platform)
        assert (
            "ioc/primary: 1 record - source: Synthetic Intel; seen 2026-01-02 to 2026-01-03; risk score 80" in text
            and "25" not in text
        )

    def test_malware_names_from_the_server_are_cleaned_and_bounded(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = copy.deepcopy(PAGES["ip"]["ioc/primary"])
        for n, record in enumerate(page["items"]):
            record["malwareList"] = [{"name": f"Fam<{n}>\n{k}"} for k in range(3)]
        gib.set_updated_pages("ioc/primary", [page])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        assert (
            "<" not in text
            and "\n" not in text
            and "malware: Fam0 0, Fam0 1, Fam0 2, Fam1 0, Fam1 1 and 4 more" in text
        )


class TestOtherSegments:
    def test_a_suspicious_ip_hit_is_said_in_plain_words(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(
            gib,
            "ip",
            "suspicious_ip/tor_node",
            "suspicious_ip/scanner",
            "suspicious_ip/vpn",
            "suspicious_ip/open_proxy",
            "suspicious_ip/socks_proxy",
        )

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        assert f"IP {LOOKUP_IP} is in 5 collections: " in text
        assert (
            "suspicious_ip/scanner: listed as a scanner, last seen 2026-01-04, categories: Brute-Force, port-scan"
            in text
        )
        assert "suspicious_ip/tor_node: listed as a Tor node, last seen 2026-01-05" in text
        assert "suspicious_ip/open_proxy: listed as an open proxy, last seen 2026-01-06" in text
        assert "suspicious_ip/socks_proxy: listed as a SOCKS proxy, last seen 2026-01-07" in text
        assert "suspicious_ip/vpn: listed as a VPN exit, last seen 2026-01-08" in text

    def test_the_order_is_reports_then_suspicious_then_ioc_primary_then_the_rest(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "ioc/primary", "malware/cnc", "apt/threat", "suspicious_ip/tor_node", "hi/open_threats")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        order = [
            text.index(marker)
            for marker in (
                "apt/threat: ",
                "suspicious_ip/tor_node: ",
                "ioc/primary: ",
                "malware/cnc (",
                "hi/open_threats (",
            )
        ]
        assert order == sorted(order) and "is in 5 collections" in text
        cnc = PAGES["ip"]["malware/cnc"]["items"][0]
        assert f"malware/cnc (1 record: {cnc['id']}; malware: SynthStealer; last seen 2026-01-06)" in text
        post = PAGES["ip"]["hi/open_threats"]["items"][0]
        assert (
            f"hi/open_threats (1 record: {post['id']})" in text and post["title"] not in text
        )  # a post's text is free text
        assert text.endswith(GET_REPORT)

    def test_domain_segments_carry_their_fixed_fields(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "domain", "attacks/phishing_group", "attacks/deface")

        run(search_ti, [create_entity(LOOKUP_DOMAIN, EntityType.HOSTNAME)])

        text = insight(platform)
        phish, deface = (
            PAGES["domain"]["attacks/phishing_group"]["items"][0],
            PAGES["domain"]["attacks/deface"]["items"][0],
        )
        assert f"attacks/phishing_group (1 record: {phish['id']}; brand: Synthetic Brand; detected 2026-01-02)" in text
        assert f"attacks/deface (1 record: {deface['id']}; date 2026-01-05)" in text

    def test_a_url_found_in_the_phishing_feed_is_labelled_by_its_host(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        host = domain(3)
        page = copy.deepcopy(PAGES["domain"]["attacks/phishing_group"])
        page["items"][0]["domain"] = host
        page["items"][0]["phishing"] = [{"url": f"http://{host}/other"}]
        gib.set_updated_pages("attacks/phishing_group", [page])

        run(search_ti, [create_entity(LOOKUP_URL, EntityType.URL)])

        assert f"attacks/phishing_group (by host {host}; 1 record: " in insight(platform)

    def test_hash_segments(self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites) -> None:
        serve(gib, "hash", "malware/config", "attacks/phishing_kit")

        run(search_ti, [create_entity(HASH, EntityType.FILEHASH)])

        text = insight(platform)
        config, kit = PAGES["hash"]["malware/config"]["items"][0], PAGES["hash"]["attacks/phishing_kit"]["items"][0]
        assert f"malware/config (1 record: {config['id']}; malware: SynthLoader)" in text
        assert f"attacks/phishing_kit (1 record: {kit['id']}; first seen 2026-01-01)" in text

    def test_a_field_of_the_wrong_type_leaves_the_count_and_ids(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        page = copy.deepcopy(PAGES["ip"]["malware/cnc"])
        page["items"][0]["malwareList"] = "not a list"
        page["items"][0]["dateLastSeen"] = {"nested": "object"}
        gib.set_updated_pages("malware/cnc", [page])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert f"malware/cnc (1 record: {page['items'][0]['id']})" in insight(platform)

    def test_the_insight_stays_under_its_cap_and_keeps_the_ioc_primary_line(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        serve(gib, "ip", "ioc/primary", "suspicious_ip/tor_node", "malware/cnc")
        page = copy.deepcopy(PAGES["ip"]["hi/threat"])
        for record in page["items"]:
            record["title"] = "T" * 119
            record["threatActor"]["name"] = "A" * 119
        gib.set_updated_pages("hi/threat", [page])
        apt = copy.deepcopy(PAGES["ip"]["apt/threat"])
        apt["items"] = [
            {**apt["items"][0], "id": f"apt-{n:04d}", "title": "U" * 119, "seqUpdate": apt["items"][0]["seqUpdate"] + n}
            for n in range(1, 4)
        ]
        gib.set_updated_pages("apt/threat", [apt])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        text = insight(platform)
        assert len(text) <= INSIGHT_CAP and "ioc/primary: 3 records" in text and text.count("Report ID") >= 2


class TestMaskSwitch:
    def test_the_insight_is_the_same_with_the_switch_on(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The switch governs the records in the result; the display fields are not sensitive and do not change.
        serve(gib, "ip", "ioc/primary", "malware/cnc", "apt/threat", "suspicious_ip/tor_node")
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        plain = insight(platform)
        platform.insights.clear()
        serve(gib, "ip", "ioc/primary", "malware/cnc", "apt/threat", "suspicious_ip/tor_node")

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Mask sensitive data": "true"})

        assert insight(platform) == plain
