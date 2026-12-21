"""The content hub's build tool (`mp build`) refuses a definition that breaks its limits.

The limits are the tool's own (`packages/mp/src/mp/core/constants.py` in chronicle/content-hub). The tool is not a
test dependency, so the numbers are repeated; a changed limit shows up at the next real build
(`package-build/build.sh`, outside the repository).
"""

from __future__ import annotations

import re
import tomllib

import pytest
import yaml

from ..common import INTEGRATION_PATH, note_is

DESCRIPTION_MAX = 2050
DISPLAY_NAME_MAX = 150
PARAMETERS_MAX = 50
PARAM_NAME_MAX_WORDS = 13
RESULT_NAME_MAX = 100

DEFINITIONS = sorted([
    *(INTEGRATION_PATH / "actions").glob("*.yaml"),
    *(INTEGRATION_PATH / "connectors").glob("*.yaml"),
])


def _load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _notes() -> list[dict]:
    return _load(INTEGRATION_PATH / "release_notes.yaml")


def _pyproject() -> dict:
    return tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))


class TestDefinitionsFitTheBuildTool:
    def test_there_are_definitions_to_check(self):
        assert len(DEFINITIONS) == 17

    @pytest.mark.parametrize("path", DEFINITIONS, ids=lambda p: p.name)
    def test_a_description_is_at_most_2050_characters(self, path):
        assert len(_load(path).get("description") or "") <= DESCRIPTION_MAX

    @pytest.mark.parametrize("path", DEFINITIONS, ids=lambda p: p.name)
    def test_names_and_parameter_counts_are_inside_the_limits(self, path):
        definition = _load(path)
        parameters = definition.get("parameters") or []
        assert len(str(definition["name"])) <= DISPLAY_NAME_MAX
        assert len(parameters) <= PARAMETERS_MAX
        for parameter in parameters:
            name = str(parameter["name"])
            assert len(name) <= DISPLAY_NAME_MAX
            assert len(name.split()) <= PARAM_NAME_MAX_WORDS

    @pytest.mark.parametrize("path", [*DEFINITIONS, INTEGRATION_PATH / "definition.yaml"], ids=lambda p: p.name)
    def test_a_parameter_description_is_at_most_2050_characters(self, path):
        too_long = {
            str(p["name"]): len(p.get("description") or "")
            for p in _load(path).get("parameters") or []
            if len(p.get("description") or "") > DESCRIPTION_MAX
        }
        assert too_long == {}

    def test_the_integration_s_own_parameters_are_inside_the_limits(self):
        parameters = _load(INTEGRATION_PATH / "definition.yaml")["parameters"]
        assert 0 < len(parameters) <= PARAMETERS_MAX
        for parameter in parameters:
            assert (
                len(str(parameter["name"])) <= DISPLAY_NAME_MAX
                and len(str(parameter["name"]).split()) <= PARAM_NAME_MAX_WORDS
            )

    @pytest.mark.parametrize("path", sorted((INTEGRATION_PATH / "actions").glob("*.yaml")), ids=lambda p: p.name)
    def test_the_result_name_is_at_most_100_characters(self, path):
        assert 0 < len(str(_load(path)["script_result_name"])) <= RESULT_NAME_MAX

    def test_the_integration_description_fits(self):
        assert len(_pyproject()["project"]["description"]) <= DESCRIPTION_MAX


class TestReleaseNotesFitTheBuildTool:
    def test_every_note_is_at_most_2050_characters(self):
        too_long = {
            str(note["version"]): len(note["description"])
            for note in _notes()
            if len(note["description"]) > DESCRIPTION_MAX
        }
        assert too_long == {}

    def test_every_version_is_a_number(self):
        # A three-part version such as `5.0.1` is read by YAML as a string, and the tool's model takes a
        # positive float only.
        versions = [note["version"] for note in _notes()]
        assert [v for v in versions if not isinstance(v, (int, float)) or isinstance(v, bool)] == []

    def test_the_published_history_is_kept(self):
        # 1.0 to 4.0 are in the content hub; a release that drops them rewrites public history.
        versions = {float(note["version"]) for note in _notes()}
        assert {1.0, 2.0, 3.0, 4.0} <= versions

    def test_the_newest_note_is_the_project_version(self):
        newest = max(float(note["version"]) for note in _notes())
        assert newest == float(_pyproject()["project"]["version"])


class TestTheFullNotesAndTheShortOnes:
    """`release_notes.yaml` goes to the content hub with one short sentence per component;
    `docs/release_notes_full.yaml` holds the complete text of each change and stays in the development repository."""

    def _full(self) -> list[dict]:
        return _load(INTEGRATION_PATH / "docs" / "release_notes_full.yaml")

    def test_a_version_described_in_full_is_announced_in_the_short_notes(self):
        short = {float(n["version"]) for n in _notes()}
        assert {float(n["version"]) for n in self._full()} <= short

    def test_a_change_the_full_notes_call_regressive_is_announced_as_regressive(self):
        def regressive(notes):
            return {float(n["version"]) for n in notes if n.get("regressive") is True}

        assert regressive(self._full()) <= regressive(_notes())


class TestPyprojectResolvesInsideTheContentHub:
    def test_helper_wheels_follow_the_current_content_hub_layout(self):
        sources = _pyproject()["tool"]["uv"]["sources"]
        for name, folder in (
            ("tipcommon", "packages/tipcommon/whls/"),
            ("integration-testing", "packages/integration_testing_whls/"),
        ):
            path = sources[name]["path"]
            # content/response_integrations/third_party/partner/<integration> is five levels below the root
            assert path.startswith("../../../../../" + folder), path
        # EnvironmentCommon was merged into TIPCommon; the test framework no longer asks for it.
        assert "environmentcommon" not in sources
        assert "environmentcommon" not in " ".join(_pyproject()["dependency-groups"]["dev"]).lower()

    def test_the_test_wheels_do_not_change_what_ships(self):
        # The TIPCommon wheel pins exact versions of its own dependencies, `requests` among them, and one lock
        # serves the shipped packages and the test ones. The override keeps the shipped `requests` where the
        # runtime set was tested; without it the wheel's pin decides.
        import tomllib

        override = dict(entry.split("==") for entry in _pyproject()["tool"]["uv"]["override-dependencies"])
        lock = tomllib.loads((INTEGRATION_PATH / "uv.lock").read_text(encoding="utf-8"))["package"]
        locked = {package["name"]: package["version"] for package in lock}
        assert "requests" in override, "requests ships: the TIPCommon wheel's pin must not decide its release"
        stale = {name: (pin, locked.get(name)) for name, pin in override.items() if locked.get(name) != pin}
        assert stale == {}, (
            "an override in pyproject.toml differs from uv.lock: move the override and run `uv lock` "
            "(CONTRIBUTING.md, Changing a dependency)"
        )

    def test_the_pipeline_installs_the_lock_without_resolving_it_again(self):
        # uv's overrides exist in the lock only. pip, resolving the export once more, meets the TIPCommon
        # wheel's own pins and refuses the install; the export is the whole closure, so nothing is left to resolve.
        script = INTEGRATION_PATH / ".gitlab" / "install_locked.sh"
        if not script.exists():
            pytest.skip("the pipeline's install script is not part of the folder outside this repository")
        assert "pip install --quiet --no-deps -r" in script.read_text(encoding="utf-8")

    def test_a_locally_sourced_wheel_is_a_direct_dependency(self):
        # uv applies [tool.uv.sources] to direct dependencies only: a wheel needed through integration-testing
        # alone is looked up on PyPI, where it does not exist, and `uv lock` has no solution.
        project = _pyproject()
        direct = {
            requirement.split("=")[0].split(">")[0].split("<")[0].strip().lower()
            for requirement in [*project["project"]["dependencies"], *project["dependency-groups"]["dev"]]
        }
        local = {name for name, source in project["tool"]["uv"]["sources"].items() if "path" in source}
        assert local <= direct

    def test_helper_wheels_are_not_shipped_with_the_integration(self):
        runtime = " ".join(_pyproject()["project"]["dependencies"]).lower()
        assert "tipcommon" not in runtime
        assert "environmentcommon" not in runtime

    def test_the_support_address_is_spelled_right(self):
        assert "integartion@" not in _pyproject()["project"]["description"]
        assert "integration@group-ib.com" in _pyproject()["project"]["description"]

    def test_the_licence_list_names_no_dropped_dependency(self):
        licences = (INTEGRATION_PATH / "third_party-components_licenses").read_text(encoding="utf-8").lower()
        assert "pyaml" not in licences

    def test_every_runtime_dependency_is_in_the_licence_list(self):
        listed = {
            line.split("\t")[0].strip().lower()
            for line in (INTEGRATION_PATH / "third_party-components_licenses").read_text(encoding="utf-8").splitlines()
            if "\t" in line
        }
        runtime = {
            re.split(r"[<>=!~ ]", requirement, maxsplit=1)[0].lower()
            for requirement in _pyproject()["project"]["dependencies"]
        }
        assert runtime and runtime <= listed


class TestTheShippedTextsStateTheRules:
    """The package carries the short texts only: the rules a playbook author relies on are pinned on them, not on the
    README's full reference."""

    def _search_ti(self) -> str:
        return " ".join(_load(INTEGRATION_PATH / "actions" / "search_ti.yaml")["description"].split())

    def test_search_ti_says_a_failed_collection_with_nothing_found_is_pending(self):
        text = self._search_ti()
        assert "with nothing found the entity stays in summary.pending, never not found" in text

    def test_search_ti_says_the_entity_being_searched_keeps_nothing_when_the_run_fails(self):
        assert "the entity being searched keeps nothing" in self._search_ti()

    def test_search_ti_says_the_not_found_insight_names_the_collections(self):
        (parameter,) = [
            p
            for p in _load(INTEGRATION_PATH / "actions" / "search_ti.yaml")["parameters"]
            if p["name"] == "Create insight"
        ]
        assert (
            "not found in N collections searched" in " ".join(parameter["description"].split())
            and "by name" in parameter["description"]
        )

    def test_summarize_ioc_names_a_url_on_an_internal_host_among_the_values_not_sent(self):
        text = " ".join(_load(INTEGRATION_PATH / "actions" / "summarize_ioc.yaml")["description"].split())
        assert "an internal host name, a URL on one" in text

    def test_the_full_client_library_note_names_the_customer_visible_changes_of_the_insights_and_the_ontology(self):
        full = _load(INTEGRATION_PATH / "docs" / "release_notes_full.yaml")
        (note,) = [n for n in full if note_is(n, "client-library")]
        text = " ".join(note["description"].split())
        for phrase in ("Summarize IoC says why a value was not looked up", "Ontology:", "DestinationDomain", "CVE"):
            assert phrase in text, phrase

    def test_get_ti_record_says_what_its_insight_line_shows(self):
        (parameter,) = [
            p
            for p in _load(INTEGRATION_PATH / "actions" / "get_ti_record.yaml")["parameters"]
            if p["name"] == "Create insight"
        ]
        text = " ".join(parameter["description"].split())
        for phrase in ("defanged", "never a rule body", "TLP and severity", "portal link"):
            assert phrase in text, phrase
