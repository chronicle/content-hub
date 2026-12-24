"""The client library is ciaops 3.4.0, and the docs say what changed with it.

The phrases pinned here sit next to the constants they describe, so a later change of the behaviour without the text (or
the other way round) is a red test.
"""

from __future__ import annotations

import tomllib

import pytest
import yaml
from ciaops.collections_meta import TICollections
from ciaops.const import TechnicalConsts

from group_ib_ti.core.config import Config
from group_ib_ti.core.connector_common import START_CURSOR_COMPUTED
from group_ib_ti.core.enrichment import STALLED_WHY

from ..common import INTEGRATION_PATH, note_is


def _text(name: str) -> str:
    return (INTEGRATION_PATH / name).read_text(encoding="utf-8")


def _flat(text: str) -> str:
    return " ".join(text.split())


def _notes() -> list[dict]:
    return yaml.safe_load(_text("docs/release_notes_full.yaml"))


def _readme_section() -> str:
    readme = _text("README.md")
    start = readme.index("## Client library ciaops 3.4.0")
    end = readme.find("\n## ", start + 1)
    return _flat(readme[start : end if end != -1 else len(readme)])


class TestTheVersion:
    def test_the_version_is_the_same_everywhere(self) -> None:
        notes = _notes()
        project = tomllib.loads(_text("pyproject.toml"))["project"]
        assert Config.INTEGRATION_VERSION == project["version"] == str(notes[-1]["version"]) == "5.0"
        assert note_is(notes[-1], "client-library")
        assert (
            note_is(notes[-2], "search-ti-direct") and notes[-2].get("regressive", False) is True
        )  # the earlier note is untouched

    def test_requirements_txt_is_the_runtime_set_the_lock_pins(self) -> None:
        # What ships is what uv.lock pins; requirements.txt repeats it for the audit job. The file stays in this
        # repository (the content hub takes dependencies from pyproject.toml only), so there is nothing to compare
        # where the folder was copied without it.
        if not (INTEGRATION_PATH / "requirements.txt").exists():
            # The contributing guide stays in this repository: where it is, the file has to exist too.
            assert not (INTEGRATION_PATH / "CONTRIBUTING.md").exists(), "requirements.txt is missing"
            pytest.skip("requirements.txt is not part of the folder outside this repository")
        lock = tomllib.loads(_text("uv.lock"))["package"]
        by_name = {package["name"]: package for package in lock}
        project = next(package for package in lock if package.get("source", {}).get("virtual") == ".")
        runtime: dict[str, str] = {}
        queue = [dependency["name"] for dependency in project.get("dependencies", [])]
        while queue:
            name = queue.pop()
            if name not in runtime:
                runtime[name] = by_name[name]["version"]
                queue.extend(dependency["name"] for dependency in by_name[name].get("dependencies", []))
        pins = dict(line.split("==") for line in _text("requirements.txt").split())
        assert pins == runtime

    def test_the_pinned_library_is_the_installed_one(self) -> None:
        project = tomllib.loads(_text("pyproject.toml"))["project"]
        pin = f"ciaops=={TechnicalConsts.library_version}"
        assert pin == "ciaops==3.4.0" and pin in project["dependencies"]
        readme = _text("README.md")
        assert f"`{pin}`" in readme and "ciaops==3.2.1" not in readme


class TestTheReleaseNote:
    def test_its_flags(self) -> None:
        note = _notes()[-1]
        assert note["item_name"] == "Group-IB TI" and note["item_type"] == "Integration"
        # No action, parameter, result key or default coverage is removed or redefined: not
        # regressive.
        assert (
            note.get("new", False) is False
            and note.get("regressive", False) is False
            and note.get("deprecated", False) is False
            and note.get("removed", False) is False
        )

    def test_it_names_what_a_customer_notices(self) -> None:
        text = _flat(_notes()[-1]["description"])
        assert "ciaops 3.4.0" in text and "3.2.1" in text
        # the first-run cursor: where it now starts, and where it still stops
        assert "three hours" in text and "refusing to start a full backfill" in text
        for collection in ("compromised/account_group", "compromised/messenger", "osi/vulnerability"):
            assert collection in text and collection not in TICollections.DATE_CURSOR_SCALE
        # the time budget, the stalled cursor and the page size
        assert "time budget" in text and "120 s" in text
        assert STALLED_WHY in text
        for collection in ("suspicious_ip/tor_node", "suspicious_ip/vpn", "attacks/deface"):
            assert collection in text and TICollections.COLLECTION_PAGE_LIMITS[collection] == 100
        assert "100 records" in text
        # the three legacy names read as their collection
        for alias in ("malware/phishing_kit", "malware/malware_config", "osi/git_leak"):
            assert alias in text and alias in TICollections.SEARCH_ALIASES

    def test_it_does_not_promise_what_was_not_done(self) -> None:
        text = _flat(_notes()[-1]["description"]).lower()
        for phrase in ("masking", "just in case", "we recommend"):
            assert phrase not in text


class TestTheReadme:
    def test_the_57_section_states_the_changes(self) -> None:
        section = _readme_section()
        assert "ciaops 3.4.0" in section and "three hours" in section and STALLED_WHY in section
        assert START_CURSOR_COMPUTED.split("{}")[0].strip() in section
        for collection in (
            "suspicious_ip/tor_node",
            "suspicious_ip/vpn",
            "attacks/deface",
            "compromised/account_group",
            "compromised/messenger",
            "osi/vulnerability",
        ):
            assert collection in section
        assert "What stays the integration's own" in section

    def test_statements_the_library_change_made_false_are_gone(self) -> None:
        readme = _flat(_text("README.md"))
        assert "`0`/`1` (= the start of the feed) is refused." not in readme  # the first-run cursor (Start date row)
        assert "ciaops 3.2.1 `IMCPoller`" not in readme
        assert "ciaops has no per-request timeout" not in readme
        assert "an attempt already started can still run up to ciaops's 120 s" not in readme
        assert "One request may still hang up to ciaops's 120 s read timeout inside a slice" not in readme
        assert "Actions keep ciaops's retries." not in readme


def _connector_collections() -> list[str]:
    from group_ib_ti.core.case_feeds import CONNECTOR_COLLECTIONS

    return ["ioc/primary", *CONNECTOR_COLLECTIONS]


class TestWhereAFirstRunStartsFromAComputedCursor:
    """the two lists in the release note and the README come from the code - the library's unit table
    less the collections whose records carry no ``seqUpdate`` (the read-back can never confirm a computed cursor there:
    ``compromised/breacheddb``)."""

    def _lists(self) -> tuple[list[str], list[str]]:
        from group_ib_ti.core.connector_common import computed_start_possible

        collections = _connector_collections()
        return [c for c in collections if computed_start_possible(c)], [
            c for c in collections if not computed_start_possible(c)
        ]

    def test_breacheddb_is_on_the_still_stops_side(self) -> None:
        starts, stops = self._lists()
        assert "compromised/breacheddb" in stops and "compromised/breacheddb" in TICollections.DATE_CURSOR_SCALE
        assert "ioc/primary" in starts and {"osi/vulnerability", "compromised/account_group"} <= set(stops)

    def test_the_code_really_refuses_it(self, gib) -> None:
        import logging

        import pytest

        from group_ib_ti.core.adapter import GroupIBTIPoller
        from group_ib_ti.core.connector_common import dated_cursor

        class Siemplify:
            LOGGER = logging.getLogger("b13.docs")

        # The feed's records carry no `seqUpdate` (the page's own cursor is there): nothing confirms a computed cursor.
        gib.set_feed(
            "compromised/breacheddb",
            [
                {
                    "count": 1,
                    "seqUpdate": 17_000_000_000_000_000,
                    "items": [{"id": "synthetic-1", "email": "user-1@example.invalid"}],
                }
            ],
            1,
        )
        poller = GroupIBTIPoller(
            username="analyst@example.com", api_key="synthetic-key", api_url="https://tap.group-ib.com/api/v2/"
        )
        with pytest.raises(ValueError, match="refusing to start a full backfill"):
            dated_cursor(Siemplify(), poller, "compromised/breacheddb", "2026-10-18")

    def _sentences(self, text: str) -> tuple[str, str]:
        """(the part that says where a run starts, the part that says where it still stops)."""
        marker = "refusing to start a full backfill"
        cut = text.index(marker)
        return text[:cut], text[cut:]

    def test_the_release_note_lists_each_collection_on_its_side(self) -> None:
        text = _flat(_notes()[-1]["description"])
        text = text[text.index("(1)") : text.index("(2)")]
        starts_text, stops_text = self._sentences(text)
        starts, stops = self._lists()
        for collection in starts:
            assert collection in starts_text and collection not in stops_text, collection
        for collection in stops:
            assert collection in stops_text and collection not in starts_text, collection

    def test_the_readme_lists_each_collection_on_its_side(self) -> None:
        section = _readme_section()
        start = section.index("**First connector run without a dated cursor.**")
        text = section[start : section.index("**", start + 50)]
        starts_text, stops_text = self._sentences(text)
        starts, stops = self._lists()
        for collection in starts:
            assert f"`{collection}`" in starts_text and f"`{collection}`" not in stops_text, collection
        for collection in stops:
            assert f"`{collection}`" in stops_text and f"`{collection}`" not in starts_text, collection


class TestTheCollectionsParameterNamesEveryLegacySlug:
    def test_the_description_lists_the_table(self) -> None:
        from group_ib_ti.core.enrichment import SEARCH_SLUGS

        definition = yaml.safe_load(_text("actions/search_ti.yaml"))
        (parameter,) = [p for p in definition["parameters"] if p["name"] == "Collections"]
        text = parameter["description"]
        start = text.index("Legacy /search slugs (")
        listed = [
            name.strip() for name in text[start + len("Legacy /search slugs (") : text.index(")", start)].split(",")
        ]
        assert sorted(listed) == sorted(SEARCH_SLUGS) and len(listed) == len(set(listed)) == 8
        assert len(text) <= 2000


class TestChangesACustomerNotices:
    def test_the_release_note_and_readme_name_the_future_start_date_and_the_empty_answer(self) -> None:
        note, readme = _flat(_notes()[-1]["description"]), _readme_section()
        for text in (note, readme):
            assert "in the future" in text
            assert "without a body" in text

    def test_the_future_start_date_rule_is_stated_with_its_day_of_slack(self) -> None:
        # Tomorrow in UTC is some operator's local today; the texts state the rule the code applies.
        from group_ib_ti.core import connector_common

        assert connector_common.START_DATE_SLACK_DAYS == 1
        for text in (_flat(_notes()[-1]["description"]), _readme_section()):
            assert "more than one day" in text and "in the future" in text


class TestTheWholeShortPageRuleIsStatedAsTheCodeAppliesIt:
    """the whole-short-page rule has two conditions the texts must state - the page's own ``count`` must not be
    above its rows, and where the library pages tie-safe only the first page can be judged by its length."""

    def test_the_release_note_and_readme_state_both_conditions_and_name_the_tie_safe_collections(self) -> None:
        from ciaops.collections_meta import TICollections

        from group_ib_ti.core.feed import is_tie_safe

        tied = sorted(TICollections.TIED_CURSOR_COLLECTIONS)
        assert tied and all(is_tie_safe(collection) for collection in tied)
        for text in (_flat(_notes()[-1]["description"]), _readme_section()):
            passage = text[text.index("shorter than the page size") :][:1100]
            assert "count" in passage and "only the first page" in passage
            for collection in tied:
                assert collection in passage, collection
