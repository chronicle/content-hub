"""Version, release note, README, ontology - and the actions' scope that must not change."""

from __future__ import annotations

import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import search_compromised_email
from group_ib_ti.connectors.ti_collection_connector import build_event

from ..common import INTEGRATION_PATH, EntityType, note_is
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession
from ..filter_records import VULN, vuln
from ..fixtures.generate import LOOKUP_EMAIL
from .enrich_helpers import entity, run

BASE = 1_790_000_000_000_000


def _notes() -> list[dict]:
    return yaml.safe_load((INTEGRATION_PATH / "docs/release_notes_full.yaml").read_text(encoding="utf-8"))


class TestVersion:
    def test_the_version_is_current(self) -> None:
        from group_ib_ti.core.config import Config

        assert Config.INTEGRATION_VERSION == "5.0"

    def test_the_filters_note_is_additive_and_names_what_it_adds(self) -> None:
        notes = _notes()
        # The note is looked up by its subject, not taken as notes[0].
        (entry,) = [n for n in notes if note_is(n, "vulnerability-and-filters")]
        # Notes are listed oldest first: the Search TI note and this one are the second and third from the end.
        assert note_is(notes[-2], "search-ti-direct") and note_is(notes[-3], "vulnerability-and-filters")
        assert (
            entry.get("regressive", False) is False
            and entry.get("removed", False) is False
            and "BREAKING" not in entry["description"]
        )
        for phrase in (
            "osi/vulnerability",
            "Vulnerability Only With Exploit",
            "Vulnerability Minimum CVSS",
            "Account Credential Source",
            "Account Probable Corporate Access Only",
            "Breached DB Only With Password",
            "SPD Type",
            "hunting",
            "proof-of-concept",
            "filters_applied",
            "CVE",
            "Start date",
        ):
            assert phrase in entry["description"], phrase


class TestReadme:
    @staticmethod
    def _text() -> str:
        return (INTEGRATION_PATH / "README.md").read_text(encoding="utf-8")

    def test_the_collection_table_and_the_filters(self) -> None:
        text = self._text()
        assert "| `osi/vulnerability` |" in text
        for phrase in (
            "Account Credential Source",
            "Account Probable Corporate Access Only",
            "Breached DB Only With Password",
            "SPD Type",
            "Vulnerability Only With Exploit",
            "Vulnerability Minimum CVSS",
            "apply_hunting_rules=1",
            "apply_has_exploit=0",
        ):
            assert phrase in text, phrase

    def test_the_cvss_0_drop_the_poc_placeholder_volume_and_restart_rules(self) -> None:
        text = self._text()
        assert "drops every advisory without a CVSS score" in text  # the CVSS-0 trap
        assert "[removed: proof-of-concept code, N chars]" in text
        assert "25 a page" in text and "32 MiB" in text  # page weight: the connector's own page size and cap
        assert "narrow" in text and "first-run" in text
        assert (
            "Breached DB Only With Password" in text and "Mask sensitive data" in text
        )  # Paired with the masking advice


class TestOntology:
    ROWS = yaml.safe_load((INTEGRATION_PATH / "ontology_mapping.yaml").read_text(encoding="utf-8"))

    def test_cve_ids_map_to_the_cve_entity_with_the_delimiter_extractor(self) -> None:
        rows = [r for r in self.ROWS if r["event_name"] == VULN]
        assert [
            (r["raw_data_primary_field_match_term"], r["extract_function"], r["extract_function_param"]) for r in rows
        ] == [("cve_ids", "delimiter", ",")]
        assert rows[0]["security_event_file_name"] == "CVE" and rows[0]["is_artifact"] is True

    def test_the_mapped_field_is_in_every_vulnerability_event(self) -> None:
        from group_ib_ti.core.case_feeds import CONNECTOR_COLLECTIONS

        profile = CONNECTOR_COLLECTIONS[VULN]
        events = [
            build_event(profile, r, r["id"], 0) for r in (vuln(1, BASE), vuln(2, BASE, rid="NESSUS:000002", cves=[]))
        ]
        assert [e["cve_ids"] for e in events] == ["CVE-0000-00001", ""]


class TestSearchCompromisedEmailScope:
    def test_a_search_naming_osi_vulnerability_never_pulls_it(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The e-mail action pulls case-shaped collections only.
        hits = [{"apiPath": VULN, "count": 3}, {"apiPath": "compromised/account_group", "count": 1}]
        gib.set_search_result(f"email:{LOOKUP_EMAIL}", hits)
        gib.set_search_result(LOOKUP_EMAIL, hits)
        gib.set_updated_pages(
            "compromised/account_group", [load_fixture("updated_compromised_account_group_page.json")]
        )

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        assert not [r for r in gib_session.request_history if "/osi/vulnerability/" in r.request.url.path]
        assert all(c["collection"] != VULN for c in entity(action_output)["collections"])
