"""``Get TI Record by ID``: the insight line of a record says what the record is, not only its id.

Each collection without a case title (the IoC, infrastructure, rule and vulnerability feeds) has a fixed list of fields
its line may show: names, dates, scores and the indicator itself, defanged. Only listed fields are shown - never a rule
body, a proof of concept, a description or any other free text of the record - and an empty field is left out.
"""

from __future__ import annotations

import pytest
from integration_testing.platform.script_output import MockActionOutput

from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI, load_fixture
from ..fixtures.generate import sha1
from .enrich_helpers import run
from .test_get_ti_record import _action, _page, params

PAGES = load_fixture("search_ti_target_pages.json")
VULN = load_fixture("osi_vulnerability_lookup_page.json")
FEED_VIEW = {"attacks/ddos", "malware/signature", "malware/yara"}


def _fixture(collection: str) -> dict:
    for pages in PAGES.values():
        page = pages.get(collection)
        items = (page.get("items") if isinstance(page, dict) else page) if page else None
        if items:
            return dict(items[0])
    raise AssertionError(f"no synthetic {collection} record")


def _line(gib: MockGroupIBTI, platform: PlatformWrites, collection: str, record: dict) -> str:
    if collection in FEED_VIEW:
        gib.set_updated_pages(collection, [_page([record])])
    else:
        gib.set_record(collection, record["id"], record)
    run(_action(), [], params(collection, str(record["id"])))
    ((_, content),) = platform.case_insights
    (line,) = content.splitlines()
    return line


SIGNATURE = {
    "id": 4000001,
    "seqUpdate": 17,
    "sid": 2832558,
    "name": "SYNTH TROJAN Observed DNS Query",
    "content": 'alert dns any any -> any any (msg:"synthetic-rule-body";)',
    "class": "trojan-activity",
    "severity": 3,
    "malware": [{"id": sha1("m"), "name": "SynthLoader"}],
    "createdAt": "2026-05-20T07:14:12+02:00",
    "alertHistory": [],
    "alertNum": 0,
    "sourceName": None,
}
YARA = {
    "id": 4000002,
    "seqUpdate": 18,
    "name": "synth_loader_dll",
    "content": 'rule synth_loader_dll { strings: $a = "synthetic-rule-body" condition: $a }',
    "class": "",
    "malware": [{"id": sha1("m"), "name": "SynthLoader"}],
    "sourceName": "synthetic-set",
    "alertNum": 0,
    "createdAt": "2026-03-01T11:03:52+00:00",
}

EXPECTED = {
    "malware/cnc": "C2 hxxp://ioc-00000008[.]example/gate - malware: SynthStealer - resolves to 198[.]51[.]100[.]2 - "
    "country: ZZ - first seen 2026-01-01 - last seen 2026-01-06",
    "ioc/primary": "network indicator - IP 198[.]51[.]100[.]2 - URL hxxp://ioc-00000021[.]example/bin-1 - risk score "
    "95 - malware: SynthLoader - source: Synthetic Intel - "
    "first seen 2026-01-01 - last seen 2026-01-11 - TLP:AMBER",
    "suspicious_ip/scanner": "listed as a scanner - IP 198[.]51[.]100[.]2 - country: ZZ - categories: Brute-Force, "
    "port-scan - first seen 2026-01-01 - last seen 2026-01-04 - TLP:RED - severity green",
    "suspicious_ip/tor_node": "listed as a Tor node - IP 198[.]51[.]100[.]2 - country: ZZ - first seen 2026-01-01 - "
    "last seen 2026-01-05 - TLP:RED - severity green",
    "suspicious_ip/open_proxy": "listed as an open proxy - IP 198[.]51[.]100[.]2 - country: ZZ - port 8080 - type: "
    "http - first seen 2026-01-01 - last seen 2026-01-06 - TLP:RED - severity green",
    "suspicious_ip/socks_proxy": "listed as a SOCKS proxy - IP 198[.]51[.]100[.]2 - country: ZZ - first seen "
    "2026-01-01 - last seen 2026-01-07 - TLP:RED - severity green",
    "suspicious_ip/vpn": "listed as a VPN exit - IP 198[.]51[.]100[.]2 - country: ZZ - VPN: SynthVPN - first seen "
    "2026-01-01 - last seen 2026-01-08 - TLP:RED - severity green",
    "attacks/phishing_group": "phishing domain ioc-00000001[.]example - brand: Synthetic Brand - objective: Login "
    "harvest - phishing pages 1 - detected 2026-01-02",
    "attacks/ddos": "DDoS target 198[.]51[.]100[.]2 - port 53 - protocol: udp - type: synthetic-flood - began "
    "2026-01-04 - ended 2026-01-04",
    "attacks/deface": "defaced hxxp://defaced[.]example/ - domain defaced[.]example - threat actor: synth-defacer - "
    "date 2026-01-05",
    "attacks/phishing_kit": "phishing kit c65b2a359e80fad869bb663882c183d07509da14fb5e19b0f51deca4c26226a9 - first "
    "seen 2026-01-01 - last seen 2026-01-04",
    "malware/config": "malware configuration - malware: SynthLoader - sample "
    "c65b2a359e80fad869bb663882c183d07509da14fb5e19b0f51deca4c26226a9 - first seen 2026-01-02 - last seen "
    "2026-01-09",
}


class TestTheLineSaysWhatTheRecordIs:
    @pytest.mark.parametrize("collection", sorted(EXPECTED))
    def test_the_line_of_a_record(
        self, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = _fixture(collection)

        line = _line(gib, platform, collection, record)

        assert line == f"{record['id']}: {EXPECTED[collection]}"

    def test_a_suricata_rule_shows_its_name_class_and_family_never_the_rule(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        line = _line(gib, platform, "malware/signature", SIGNATURE)

        assert (
            line == "4000001: Suricata rule SYNTH TROJAN Observed DNS Query - SID 2832558 - class: trojan-activity - "
            "severity 3 - malware: SynthLoader - created 2026-05-20"
        )
        assert "synthetic-rule-body" not in line

    def test_a_yara_rule_shows_its_name_source_and_family_never_the_rule(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        line = _line(gib, platform, "malware/yara", YARA)

        assert (
            line
            == "4000002: YARA rule synth_loader_dll - source: synthetic-set - malware: SynthLoader - created 2026-03-01"
        )
        assert "synthetic-rule-body" not in line

    def test_a_vulnerability_shows_its_score_title_and_exploit_state_never_the_proof_of_concept(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = dict((VULN.get("items") if isinstance(VULN, dict) else VULN)[0])

        line = _line(gib, platform, "osi/vulnerability", record)

        assert line == (
            "CVE-2026-0001: CVSS 8.1 - Synthetic vulnerability 1 in Example Server - exploit available (1) - published "
            "2026-01-01 - TLP:GREEN - severity orange"
        )
        assert "synthetic proof of concept" not in line and "Synthetic description" not in line


class TestOnlyWhatIsThere:
    def test_empty_and_missing_fields_are_left_out(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {
            "id": sha1("bare-cnc"),
            "seqUpdate": 1,
            "cnc": "198.51.100.77",
            "domain": None,
            "url": None,
            "ipv4": [],
            "ipv6": [],
            "malwareList": [],
            "threatActor": [{"id": sha1("a"), "name": "SYNTHWAKE"}],
            "platform": "",
            "dateDetected": None,
            "dateFirstSeen": None,
            "dateLastSeen": "2026-02-03T00:00:00Z",
        }

        line = _line(gib, platform, "malware/cnc", record)

        assert line == f"{record['id']}: C2 198[.]51[.]100[.]77 - threat actor: SYNTHWAKE - last seen 2026-02-03"
        assert "None" not in line and "malware:" not in line

    def test_a_record_with_none_of_its_fields_says_found(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {"id": sha1("empty-cnc"), "seqUpdate": 1}

        assert _line(gib, platform, "malware/cnc", record) == f"{record['id']}: found"

    def test_a_field_of_another_type_is_left_out_and_never_fails_the_line(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {
            **_fixture("malware/cnc"),
            "cnc": {"nested": "x"},
            "malwareList": "SynthStealer",
            "ipv4": [7, None],
            "dateFirstSeen": 20260101,
            "threatActor": {"name": ["x"]},
        }

        line = _line(gib, platform, "malware/cnc", record)

        assert line == f"{record['id']}: last seen 2026-01-06"

    def test_server_text_is_cleaned_and_capped(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {
            **_fixture("malware/cnc"),
            "malwareList": [{"name": "Synth‮Loader<b>\n`x`" + "y" * 300}],
            "threatActor": None,
        }

        line = _line(gib, platform, "malware/cnc", record)

        assert "‮" not in line and "<" not in line and "`" not in line and "\n" not in line
        assert "SynthLoaderb x" in line and len(line) < 600

    def test_no_live_link_to_an_indicator_is_ever_written(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        for collection in ("malware/cnc", "ioc/primary", "attacks/deface", "attacks/phishing_group"):
            platform.case_insights.clear()
            line = _line(gib, platform, collection, _fixture(collection))
            assert "http://" not in line and "https://" not in line and ".example" not in line, collection


class TestThePortalLink:
    def test_a_portal_link_on_the_portal_host_is_appended(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {
            **_fixture("suspicious_ip/tor_node"),
            "portalLink": "https://tap.group-ib.com/suspicious/tor?searchValue=id:198.51.100.2",
        }

        line = _line(gib, platform, "suspicious_ip/tor_node", record)

        assert line.endswith(" - Portal: https://tap.group-ib.com/suspicious/tor?searchValue=id:198.51.100.2")

    def test_a_link_to_another_host_is_never_shown(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {**_fixture("suspicious_ip/tor_node"), "portalLink": "https://evil.example/x"}

        line = _line(gib, platform, "suspicious_ip/tor_node", record)

        assert "Portal" not in line and "evil" not in line


OPEN_THREAT = {
    "id": sha1("open-live-shape"),
    "seqUpdate": 5,
    "title": "891236994252230658",
    "text": "synthetic post text - never shown",
    "link": "https://social.example/status/1",
    "source": "social.example",
    "sourceType": "Social Network",
    "author": {"name": "Synthetic Author", "screenName": "synth"},
    "original": "",
    "createdAt": "2026-02-01T10:00:32+00:00",
    "dateDetected": "2026-02-03T00:00:31+00:00",
    "threatActors": [{"id": sha1("ta"), "name": "SYNTHWAKE"}],
    "evaluation": {"admiraltyCode": "B3", "severity": "orange", "tlp": "white", "ttl": 0},
    "data": {
        "ip": [{"ip": "198.51.100.9", "port": "", "tags": []}],
        "domains": [{"value": "a.example", "tags": []}, {"value": "b.example", "tags": []}],
        "hashes": [],
        "cve": [{"id": "CVE-2026-0001"}],
        "files": [],
    },
}


class TestInsightLineEdgeCases:
    def test_an_open_threat_in_the_feed_s_own_shape_shows_source_dates_and_what_it_names(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        line = _line(gib, platform, "hi/open_threats", OPEN_THREAT)

        assert line == (
            f"{OPEN_THREAT['id']}: open-source post - source: social.example - type: Social Network - threat actor: "
            f"SYNTHWAKE - posted 2026-02-01 - "
            "detected 2026-02-03 - IPs 1 - domains 2 - CVE: CVE-2026-0001 - TLP:WHITE - severity orange"
        )
        assert (
            "891236994252230658" not in line.split(": ", 1)[1]
            and "never shown" not in line
            and "Synthetic Author" not in line
        )

    def test_a_config_sample_falls_back_to_the_hash_that_is_there(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {
            **_fixture("malware/config"),
            "file": [
                {"sha1": "8066ea6f06a6a26ba0c27a967cbeb3ebdcb0f1c8", "sha256": None, "md5": None, "name": "sample.bin"}
            ],
        }

        assert "sample 8066ea6f06a6a26ba0c27a967cbeb3ebdcb0f1c8" in _line(gib, platform, "malware/config", record)

    def test_a_phishing_group_with_the_feed_s_own_types_shows_no_opaque_status(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {**_fixture("attacks/phishing_group"), "status": 7, "objective": ["Login harvest", "Card harvest"]}

        line = _line(gib, platform, "attacks/phishing_group", record)

        assert "objective: Login harvest, Card harvest" in line and "status" not in line

    def test_credentials_in_an_indicator_url_are_not_shown(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {**_fixture("malware/cnc"), "cnc": "http://panel-user:synthetic-secret@ioc-00000008.example/gate"}

        line = _line(gib, platform, "malware/cnc", record)

        assert (
            "C2 hxxp://ioc-00000008[.]example/gate" in line
            and "synthetic-secret" not in line
            and "panel-user" not in line
        )

    def test_a_long_line_is_cut_and_ten_records_stay_inside_the_content_cap(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        from group_ib_ti.core.ti_record import CONTENT_CAP, LINE_CAP

        ids = [sha1(f"wide-{n}") for n in range(10)]
        for rid in ids:
            wide = {
                **_fixture("malware/cnc"),
                "id": rid,
                "malwareList": [{"name": f"Family{n}-" + "m" * 110} for n in range(3)],
                "threatActor": [{"name": f"Actor{n}-" + "a" * 110} for n in range(3)],
                "platform": "p" * 300,
                "ipv4": [
                    {
                        "ip": f"198.51.100.{n}",
                        "asn": "AS" + "9" * 100,
                        "provider": "P" * 110 + str(n),
                        "countryCode": "ZZ",
                    }
                    for n in range(3)
                ],
            }
            gib.set_record("malware/cnc", rid, wide)
        run(_action(), [], params("malware/cnc", ",".join(ids)))

        ((_, content),) = platform.case_insights
        lines = content.splitlines()
        assert len(lines) == 10 and all(len(line) <= LINE_CAP for line in lines) and len(content) <= CONTENT_CAP
        assert all(line.endswith("…") for line in lines)

    def test_the_highest_risk_score_of_the_record_is_shown(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {
            **_fixture("ioc/primary"),
            "ip": [{"ip": "198.51.100.2", "riskScore": 40}],
            "url": [{"url": "http://ioc-00000021.example/bin-1", "riskScore": 85}],
        }

        assert " - risk score 85 - " in _line(gib, platform, "ioc/primary", record)

    def test_fixed_words_alone_are_not_a_finding(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        record = {"id": "198.51.100.7", "seqUpdate": 3}

        assert _line(gib, platform, "suspicious_ip/tor_node", record) == "198.51.100.7: found"

    def test_a_schemeless_indicator_loses_its_credentials_too(self) -> None:
        from group_ib_ti.core.ti_record import defang

        assert defang("panel-user:synthetic-secret@ioc-1.example/gate") == "ioc-1[.]example/gate"
        assert defang("198.51.100.7") == "198[.]51[.]100[.]7" and defang("ioc-1.example") == "ioc-1[.]example"

    def test_a_line_with_the_longest_id_still_fits_the_line_cap(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        from group_ib_ti.core.ti_record import LINE_CAP

        rid = "a" * 128
        gib.set_record(
            "malware/cnc",
            rid,
            {
                **_fixture("malware/cnc"),
                "id": rid,
                "platform": "p" * 119,
                "malwareList": [{"name": f"F{n}-" + "m" * 110} for n in range(3)],
                "threatActor": [{"name": f"A{n}-" + "a" * 110} for n in range(3)],
            },
        )
        run(_action(), [], params("malware/cnc", rid))

        ((_, content),) = platform.case_insights
        assert len(content) <= LINE_CAP and content.endswith("…") and content.startswith(rid + ": C2 ")

    def test_the_whole_insight_is_cut_at_the_content_cap(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites, monkeypatch
    ) -> None:
        monkeypatch.setattr("group_ib_ti.core.ti_record.CONTENT_CAP", 700)
        ids = [sha1(f"cap-{n}") for n in range(4)]
        for rid in ids:
            gib.set_record(
                "malware/cnc",
                rid,
                {
                    **_fixture("malware/cnc"),
                    "id": rid,
                    "platform": "p" * 119,
                    "malwareList": [{"name": f"F{n}-" + "m" * 110} for n in range(3)],
                },
            )
        run(_action(), [], params("malware/cnc", ",".join(ids)))

        ((_, content),) = platform.case_insights
        assert len(content) == 700

    def test_a_protocol_relative_indicator_is_defanged(self) -> None:
        from group_ib_ti.core.ti_record import defang

        assert defang("//evil.example/gate.php") == "//evil[.]example/gate.php"
