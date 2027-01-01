"""Config constants that must agree with the packaging metadata and the definitions."""

from __future__ import annotations

import pathlib
import tomllib

import yaml

from group_ib_ti.core.config import Config

from ..common import INTEGRATION_PATH, note_is


def _yaml(path: pathlib.Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_integration_version_matches_pyproject() -> None:
    # Both values feed the User-Agent Group-IB support reads during triage; one source of truth.
    pyproject = tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))
    assert Config.INTEGRATION_VERSION == pyproject["project"]["version"]


def test_release_notes_reach_the_pyproject_version() -> None:
    pyproject = tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))
    notes = _yaml(INTEGRATION_PATH / "docs/release_notes_full.yaml")
    versions = {str(n["version"]) for n in notes}
    assert pyproject["project"]["version"] in versions


def test_the_5_0_release_note_declares_the_breaking_action_removals() -> None:
    # Four actions the content hub shipped in 4.0 are removed; the note must say so
    # as a BREAKING block with the migration, under the new major version.
    pyproject = tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))
    notes = _yaml(INTEGRATION_PATH / "docs/release_notes_full.yaml")
    (breaking,) = [n for n in notes if str(n["version"]) == "5.0" and "BREAKING" in n["description"]]
    assert breaking.get("removed", False) is True and breaking.get("regressive", False) is True
    for old, new in (
        ("Get-Graph-Info", "Get WHOIS"),
        ("Get-TI-Search-Info-By-Collection", "Search TI"),
        ("Get-TI-Search-Info", "Search TI"),
        ("Get-Collection-Info-Async", "TI Collection Connector"),
    ):
        assert old in breaking["description"] and new in breaking["description"], old
    assert (
        str(notes[-1]["version"]) == pyproject["project"]["version"] == Config.INTEGRATION_VERSION
    )  # the newest note is the shipped version
    assert pyproject["project"]["version"].split(".")[0] >= "5"  # above the content hub's 4.0


def test_everything_since_the_content_hubs_4_0_is_labelled_above_4_0() -> None:
    # The hub shows a tenant on 4.0 only the notes above 4.0: a 2026 entry labelled 1.0 is invisible to
    # them, so the connector rebuild and the new actions would arrive unannounced.
    # Every 2026 note carries a version above 4.0.
    pyproject = tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))
    notes = _yaml(INTEGRATION_PATH / "docs/release_notes_full.yaml")
    recent = [n for n in notes if str(n["publish_time"]) >= "2026-01-01"]
    assert recent, "the 5.x notes are dated 2026"
    versions = {str(n["version"]) for n in recent}
    assert all(tuple(int(p) for p in v.split(".")) > (4, 0) for v in versions), versions
    assert pyproject["project"]["version"] in versions
    breaking = next(n for n in notes if "BREAKING" in n["description"])["description"]
    # The connector removal is a removal, and every new action and connector is announced in the BREAKING block.
    rebuild = [n for n in notes if "TI IoC IP Connector" in n["description"]]
    assert rebuild and all(n.get("removed", False) is True for n in rebuild)
    for name in (
        "TI IoC IP Connector",
        "TI IoC Hash Connector",
        "TI IoC Connector",
        "TI Collection Connector",
        "Enrich IoC",
        "Get Risk Score",
        "Search Compromised Email",
        "Search CVE",
    ):
        assert name in breaking, name


def test_script_name_constants_name_real_scripts() -> None:
    action_names = {_yaml(p)["name"] for p in (INTEGRATION_PATH / "actions").glob("*.yaml")}
    connector_names = {_yaml(p)["name"] for p in (INTEGRATION_PATH / "connectors").glob("*.yaml")}
    script_constants = {
        name: value for name, value in vars(Config).items() if name.startswith("GC_") and name.endswith("SCRIPT_NAME")
    }
    script_constants["GC_PING"] = Config.GC_PING
    for name, value in script_constants.items():
        assert value in action_names | connector_names, f"{name} = {value!r} names no script"
    # The stale constant for an action that never existed is gone, and so are the retired actions'.
    for name in (
        "GC_ADD_IP_SCRIPT_NAME",
        "GC_COLLECTION_SCRIPT_NAME",
        "GC_GRAPH_SCRIPT_NAME",
        "GC_SEARCH_SCRIPT_NAME",
        "GC_SEARCH_BY_COLLECTION_SCRIPT_NAME",
    ):
        assert not hasattr(Config, name), name
    assert Config.GC_SEARCH_TI_SCRIPT_NAME == "Search TI" and Config.GC_GET_WHOIS_SCRIPT_NAME == "Get WHOIS"


def test_connector_hardening_is_additive() -> None:
    # The connector hardening adds a parameter value and transport guards, removes nothing: not BREAKING.
    notes = _yaml(INTEGRATION_PATH / "docs/release_notes_full.yaml")
    latest = next(n for n in notes if note_is(n, "connector-hardening"))
    assert (
        latest.get("removed", False) is False
        and latest.get("regressive", False) is False
        and "BREAKING" not in latest["description"]
    )
    for phrase in ("IoC type", "all", "32 MiB", "seqUpdate", "Start date", "time budget"):
        assert phrase in latest["description"], phrase


def test_the_start_date_texts_name_the_change_rule() -> None:
    collection = _yaml(INTEGRATION_PATH / "connectors" / "ti_collection_connector.yaml")
    ioc = _yaml(INTEGRATION_PATH / "connectors" / "ti_ioc_connector.yaml")
    text = next(p for p in collection["parameters"] if p["name"] == "Start date")["description"]
    assert "Collection" in text and "Apply hunting rules" in text and "30 days" in text
    ioc_text = next(p for p in ioc["parameters"] if p["name"] == "Start date")["description"]
    assert "IoC type" in ioc_text and "no backfill" in ioc_text


def test_the_unmasked_default_note_leads_with_it() -> None:
    # Masking becomes a switch, default off - the first thing the note says.
    notes = _yaml(INTEGRATION_PATH / "docs/release_notes_full.yaml")
    # The note is found by its subject, not as the latest.
    (latest,) = [n for n in notes if note_is(n, "unmasked-by-default")]
    assert latest["description"].startswith("Data arrives unmasked by default")
    for phrase in (
        "Mask sensitive data",
        "PCI DSS",
        "GDPR",
        "65,536",
        "256 KB",
        "BIN + last 4",
        "compromised/spd",
        "log",
    ):
        assert phrase in latest["description"], phrase
    assert latest.get("removed", False) is False


def test_the_insights_note_leads_with_what_upgraders_must_change() -> None:
    # Insights for every looked-up entity and the WHOIS history drop change what playbooks
    # see - the note says so first, and names the new action and properties.
    notes = _yaml(INTEGRATION_PATH / "docs/release_notes_full.yaml")
    # The note is looked up by its subject, not taken as notes[0].
    latest = next(n for n in notes if note_is(n, "insights"))
    assert Config.INTEGRATION_VERSION == "5.0" and note_is(notes[-1], "client-library")
    assert latest["description"].startswith("Insights are now written for every entity an action looks up")
    for phrase in ("is_suspicious", "history", "Summarize IoC", "data_note", "8 MiB", "looked_up", "threshold"):
        assert phrase in latest["description"], phrase
    assert latest.get("removed", False) is False


def test_the_insights_note_names_what_was_removed_and_flags_the_change() -> None:
    # Get WHOIS lost whois.history from its JSON - "nothing removed" was false. Flagged
    # regressive like the earlier changes that break playbooks; no action was removed, so `removed` stays false.
    # The note is not notes[0] - looked up by its subject.
    latest = next(n for n in _yaml(INTEGRATION_PATH / "docs/release_notes_full.yaml") if note_is(n, "insights"))
    assert "nothing removed" not in latest["description"]
    assert "removed from the Get WHOIS result" in latest["description"]
    assert "is_success" in latest["description"]  # a run where every entity is too large: COMPLETED, is_success false
    assert latest.get("regressive", False) is True and latest.get("removed", False) is False
