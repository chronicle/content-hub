"""What chronicle/content-hub checks on a pull request, restated so a break shows up here first.

The rules are those of the content hub's validator (`mp validate`, `packages/mp/src/mp/validate` there). The tool is
not a test dependency, so each rule is repeated; the pipeline's `mp-build` job runs the tool itself.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib

import pytest
import yaml

from ..common import INTEGRATION_PATH

PARAM_NAME = re.compile(r"^[a-zA-Z0-9-'\s]+$")  # the validator's pattern for a parameter's display name
DEFINITIONS = sorted([
    INTEGRATION_PATH / "definition.yaml",
    *(INTEGRATION_PATH / "actions").glob("*.yaml"),
    *(INTEGRATION_PATH / "connectors").glob("*.yaml"),
])
ACTIONS = sorted((INTEGRATION_PATH / "actions").glob("*.yaml"))
# The notes the content hub already holds, as it holds them: a pull request adds notes after these.
PUBLISHED = [(1.0, "Group-IB TI", "2025-09-01"), (2.0, "Group-IB TI", "2026-03-18"),
             (3.0, "Group-IB-TI", "2026-07-17"), (4.0, "Group-IB-TI", "2026-09-08")]  # fmt: skip


def _load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _notes() -> list[dict]:
    return _load(INTEGRATION_PATH / "release_notes.yaml")


@pytest.mark.parametrize("path", DEFINITIONS, ids=lambda p: p.name)
def test_a_parameter_name_holds_only_letters_digits_hyphens_apostrophes_and_spaces(path) -> None:
    refused = [p["name"] for p in _load(path).get("parameters") or [] if not PARAM_NAME.match(p["name"])]
    assert refused == []


def test_ping_says_the_two_sentences_the_validator_looks_for() -> None:
    source = (INTEGRATION_PATH / "actions" / "ping.py").read_text(encoding="utf-8")
    assert "Successfully connected to the" in source and "Failed to connect to the" in source


@pytest.mark.parametrize("path", ACTIONS, ids=lambda p: p.name)
def test_an_actions_json_result_example_is_a_file_under_resources(path) -> None:
    for meta in _load(path).get("dynamic_results_metadata") or []:
        assert "result_example" not in meta, "the example is a file, not text in the definition"
        assert meta["result_example_path"] == "resources/{}_JsonResult_example.json".format(path.stem)
        json.loads((INTEGRATION_PATH / meta["result_example_path"]).read_text(encoding="utf-8"))


class TestReleaseNotes:
    def test_the_published_notes_come_first_and_unchanged(self) -> None:
        head = [(float(n["version"]), n["item_name"], n["publish_time"]) for n in _notes()[: len(PUBLISHED)]]
        assert head == PUBLISHED

    def test_every_note_after_them_is_the_project_version_and_the_last_one_too(self) -> None:
        version = float(
            tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        )
        added = _notes()[len(PUBLISHED) :]
        assert added and {float(n["version"]) for n in added} == {version}

    def test_new_notes_use_the_version_key_and_leave_the_default_flags_out(self) -> None:
        for note in _notes()[len(PUBLISHED) :]:
            assert "integration_version" not in note
            assert [k for k in ("new", "regressive", "deprecated", "removed") if note.get(k) is False] == []

    def test_notes_are_in_the_order_they_were_published(self) -> None:
        dates = [n["publish_time"] for n in _notes()]
        assert dates == sorted(dates)


class TestTheFiltersAreCalledByTheirParameterNames:
    """A filter has one name: the one the connector's settings show. Notes, the README and run-time messages use
    it, so a reader can find the setting they are told about."""

    OLD_SHORT = ("Credential source", "Probable corporate access only", "Only with password", "SPD type",
                 "Only with exploit", "Minimum CVSS")  # fmt: skip

    def _names(self) -> list[str]:
        from group_ib_ti.core.connector_filters import FILTERS

        return [f.param for f in FILTERS]

    def test_the_full_release_note_on_the_filters_names_each_of_them(self) -> None:
        notes = _load(INTEGRATION_PATH / "docs" / "release_notes_full.yaml")
        (note,) = [n for n in notes if "Six optional connector parameters" in n["description"]]
        text = " ".join(note["description"].split())
        assert [name for name in self._names() if name not in text] == []

    def test_the_readme_uses_no_other_name_for_a_filter(self) -> None:
        readme = " ".join((INTEGRATION_PATH / "README.md").read_text(encoding="utf-8").split())
        upgrade = readme.index("## Upgrading from a pre-release build")
        body = readme[:upgrade] + readme[readme.index(" ## ", upgrade + 5) :]  # the upgrade table lists the old names
        assert [old for old in self.OLD_SHORT if "`{}`".format(old) in body or "`{} (".format(old) in body] == []
        assert [name for name in self._names() if "`{}`".format(name) not in body] == []

    def test_a_message_about_a_filter_names_the_parameter(self) -> None:
        from group_ib_ti.core import connector_filters as cf

        names = self._names()
        for f in cf.FILTERS:
            assert f.name == f.param
        assert cf.CVSS_RANGE.startswith("Vulnerability Minimum CVSS ") and "Vulnerability Minimum CVSS" in names
        with pytest.raises(ValueError, match="^SPD Type must be empty or one of"):
            cf.parse_spd_type("no such type")
        with pytest.raises(ValueError, match="^Account Credential Source must be one of"):
            cf.parse_credential_source("no such source")


def test_the_published_notes_are_the_content_hubs_own_text_byte_for_byte() -> None:
    published = (INTEGRATION_PATH / "tests/fixtures/content_hub_release_notes_4_0.yaml").read_bytes()
    assert (INTEGRATION_PATH / "release_notes.yaml").read_bytes().startswith(published)


def test_the_ping_example_has_the_keys_ping_writes_and_agrees_with_itself() -> None:
    example = json.loads((INTEGRATION_PATH / "resources/ping_JsonResult_example.json").read_text(encoding="utf-8"))
    assert set(example) == {"supported_collections", "mapped_but_not_granted", "granted_collections"}
    granted = {entry["collection"] for entry in example["granted_collections"]}
    assert set(example["supported_collections"]) <= granted
    assert not set(example["mapped_but_not_granted"]) & granted


@pytest.mark.parametrize("path", sorted((INTEGRATION_PATH / "connectors").glob("*.yaml")), ids=lambda p: p.name)
def test_a_connector_links_to_the_documentation_on_the_group_ib_portal(path) -> None:
    link = _load(path).get("documentation_link")
    assert isinstance(link, str) and link.startswith("https://tap.group-ib.com/hc/api?") and " " not in link


INTEGER_PARAMETERS = {
    "ti_collection_connector.yaml": {"Max records per run"},
    "ti_ioc_connector.yaml": {"Max records per run"},
    "ti_imc_incidents_connector.yaml": {"Max incidents per run", "First Run Window Days", "Full re-sync every N runs"},
}


@pytest.mark.parametrize("name", sorted(INTEGER_PARAMETERS))
def test_a_parameter_the_code_reads_as_a_number_is_declared_as_one(name: str) -> None:
    params = {p["name"]: p for p in _load(INTEGRATION_PATH / "connectors" / name)["parameters"]}
    for parameter in INTEGER_PARAMETERS[name]:
        assert params[parameter]["type"] == "integer", parameter
        int(params[parameter]["default_value"])


def test_the_code_reads_no_private_member_of_the_client_object() -> None:
    # The API URL comes from the integration's own settings (GIBConnector.api_url), not from an attribute the
    # client library keeps for itself.
    shipped = [*(INTEGRATION_PATH / "core").glob("*.py"), *(INTEGRATION_PATH / "actions").glob("*.py")]
    reads = re.compile(r"""poller\._api_url|getattr\(\s*poller\s*,\s*["']_""")
    assert [p.name for p in shipped if reads.search(p.read_text(encoding="utf-8"))] == []


def test_the_code_names_every_package_it_imports_as_a_dependency() -> None:
    import ast

    declared = {
        re.split(r"[<>=!~ ]", requirement, maxsplit=1)[0].lower()
        for requirement in tomllib.loads((INTEGRATION_PATH / "pyproject.toml").read_text(encoding="utf-8"))["project"][
            "dependencies"
        ]
    }
    provided = {"soar_sdk"}  # the platform's own SDK: a dev dependency, as the content hub asks
    imported = set()
    for folder in ("actions", "connectors", "core"):
        for path in (INTEGRATION_PATH / folder).glob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    imported |= {alias.name.split(".")[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    imported.add(node.module.split(".")[0])
    third_party = {name for name in imported if name not in sys.stdlib_module_names} - provided
    assert {name.lower() for name in third_party} <= declared


REMOVED = {  # what the content hub's 4.0 had and this version does not: display name -> component type
    "Get-Graph-Info": "Action",
    "Get-TI-Search-Info": "Action",
    "Get-TI-Search-Info-By-Collection": "Action",
    "Get-Collection-Info-Async": "Action",
    "TI IoC IP Connector": "Connector",
    "TI IoC Hash Connector": "Connector",
}
KEPT = {"Ping"}  # the one component 4.0 already had


class TestTheNotesOfThisVersionAreWrittenForACustomer:
    """The notes sent to the content hub say, per component, what a customer notices - one short sentence each,
    without API paths, key names or parameters of requests. The full text of each change stays in
    ``docs/release_notes_full.yaml``, which is kept in this repository."""

    def _added(self) -> list[dict]:
        return _notes()[len(PUBLISHED) :]

    def test_a_note_is_short_and_holds_no_code_identifier(self) -> None:
        for note in self._added():
            text = note["description"]
            assert len(text) <= 300, text
            assert not re.search(r"[`_=/{}\\[\]]|\w\.\w", text), text

    def test_every_new_component_has_its_own_note(self) -> None:
        components = {
            _load(path)["name"]: kind
            for kind, folder in (("Action", "actions"), ("Connector", "connectors"))
            for path in (INTEGRATION_PATH / folder).glob("*.yaml")
        }
        announced = {(n["item_name"], n["item_type"]) for n in self._added() if n.get("new") is True}
        assert announced == {(name, kind) for name, kind in components.items() if name not in KEPT}

    def test_every_removed_component_has_a_note_that_says_so(self) -> None:
        removed = {
            (n["item_name"], n["item_type"])
            for n in self._added()
            if n.get("removed") is True and n.get("regressive") is True
        }
        assert removed == set(REMOVED.items())

    def test_the_integration_note_says_the_change_is_regressive(self) -> None:
        integration = [n for n in self._added() if n["item_type"] == "Integration"]
        assert integration and all(n["item_name"] == "Group-IB-TI" for n in integration)
        assert any(n.get("regressive") is True for n in integration)
        assert not any(n.get("new") or n.get("removed") for n in integration)

    def test_a_changed_result_of_a_kept_action_is_said(self) -> None:
        (note,) = [n for n in self._added() if n["item_name"] == "Ping"]
        assert note["item_type"] == "Action" and note.get("regressive") is True and "JSON result" in note["description"]


def test_a_test_states_the_encoding_of_every_file_it_reads() -> None:
    # The content hub runs the suite on Windows too, where a file read without an encoding is read as cp1252: the
    # README and the fixture index hold characters outside it.
    offenders = [
        "{}:{}".format(path.relative_to(INTEGRATION_PATH), number)
        for path in sorted((INTEGRATION_PATH / "tests").rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(r"\.read_text\(\s*\)|\.write_text\([^)]*\)$", line) and "encoding" not in line
    ]
    assert offenders == []


def _shipped_trees():
    import ast

    for folder in ("actions", "connectors", "core"):
        for path in sorted((INTEGRATION_PATH / folder).glob("*.py")):
            yield path, ast.parse(path.read_text(encoding="utf-8"))


def test_every_shipped_function_states_the_type_of_each_parameter_and_of_its_result() -> None:
    import ast

    missing = []
    for path, tree in _shipped_trees():
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                every = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
                bare = [a.arg for a in every if a.arg not in ("self", "cls") and a.annotation is None]
                if bare or node.returns is None:
                    missing.append("{}:{} {}".format(path.name, node.lineno, node.name))
    assert missing == []


def test_no_shipped_annotation_is_a_bare_container() -> None:
    import ast

    containers = {"dict", "list", "set", "tuple", "frozenset"}
    found = []
    for path, tree in _shipped_trees():
        annotations = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                every = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
                annotations += [a.annotation for a in every if a.annotation is not None]
                annotations += [node.returns] if node.returns is not None else []
            elif isinstance(node, ast.AnnAssign):
                annotations.append(node.annotation)
        for annotation in annotations:
            subscripted = {id(n.value) for n in ast.walk(annotation) if isinstance(n, ast.Subscript)}
            for name in ast.walk(annotation):
                if isinstance(name, ast.Name) and name.id in containers and id(name) not in subscripted:
                    found.append("{}:{} {}".format(path.name, name.lineno, name.id))
    assert found == []
