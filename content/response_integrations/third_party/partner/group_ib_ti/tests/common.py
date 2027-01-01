import contextlib
import json
import logging
import pathlib
import re

INTEGRATION_PATH: pathlib.Path = pathlib.Path(__file__).parent.parent
CONFIG_PATH: pathlib.Path = INTEGRATION_PATH / "tests" / "config.json"


from enum import Enum  # noqa: E402

from soar_sdk.SiemplifyDataModel import EntityTypes  # noqa: E402


class EntityType(Enum):
    """SDK entity-type strings in the enum shape integration_testing.create_entity() expects."""

    ADDRESS = EntityTypes.ADDRESS
    HOSTNAME = EntityTypes.HOSTNAME
    FILEHASH = EntityTypes.FILEHASH
    USER = EntityTypes.USER
    DOMAIN = EntityTypes.DOMAIN
    URL = EntityTypes.URL
    CVE = EntityTypes.CVE


FULL_REFERENCE_HEADING = "## Action reference - full behaviour"


def full_description(action_name: str) -> str:
    """The complete description of an action, from the README's reference section.

    The content hub's build caps `actions/*.yaml` descriptions at 2,050 characters, so the yaml carries the short
    form and the README the whole text; a rule a test pins as documented is looked up here.
    """
    readme = (INTEGRATION_PATH / "README.md").read_text(encoding="utf-8")
    reference = readme[readme.index(FULL_REFERENCE_HEADING) :]
    start = reference.index(f"### {action_name}\n")
    end = reference.find("\n### ", start + 1)
    return reference[start : end if end != -1 else len(reference)]


# Every note of one release carries the same version, so a test finds a note by its subject: the words its
# description starts with, in release_notes.yaml and in docs/release_notes_full.yaml alike.
NOTE_SUBJECTS: dict[str, tuple[str, ...]] = {
    "client-library": ("Client library ciaops",),
    "search-ti-direct": ("Search TI asks its collections directly",),
    "vulnerability-and-filters": ("osi/vulnerability in the TI Collection Connector",),
    "fixes": ("Fixes",),
    "insights": ("Insights ",),
    "unmasked-by-default": ("Data arrives unmasked by default",),
    "connector-hardening": ("Connector hardening",),
    "imc": ("New: Group-IB Incident Management Center", "Added (IMC"),
    "breaking": ("BREAKING",),
    "enrichment": ("Enrichment actions",),
    "connectors-rebuilt": ("Connectors rebuilt",),
}


def note_is(note: dict, subject: str) -> bool:
    """Is ``note`` the release note on ``subject`` (a key of ``NOTE_SUBJECTS``)?"""
    return str(note["description"]).startswith(NOTE_SUBJECTS[subject])


class FailedRun:
    """What a scheduled connector run that failed left behind: the one ERROR row, split into the failure's class
    name and its text, the alerts of its package and every log row the package carried."""

    def __init__(self) -> None:
        self.row = self.name = self.text = self.debug_output = ""
        self.alerts: list = []
        self.log_rows: list[str] = []

    def __str__(self) -> str:
        return self.text

    def is_a(self, cls: type) -> bool:
        return cls is Exception or self.name in _class_names(cls)


def _class_names(cls: type) -> set[str]:
    return {cls.__name__} | {name for sub in cls.__subclasses__() for name in _class_names(sub)}


class _ErrorRows(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.ERROR)
        self.rows: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        # The script's own rows only (the platform logger); the client library logs to a logger of its own.
        if record.name.startswith("integration_testing"):
            self.rows.append(record.getMessage())


@contextlib.contextmanager
def failed_run(connector_output, cls: type = Exception, match: str | None = None, *, errors: int = 1):
    """The body is a scheduled connector run that must fail the way a failed run is reported: no exception leaves
    the script, the package it returns holds no alert, and the log holds ``errors`` ERROR row(s), the last of which
    is ``<class name>: <text>`` - of class ``cls`` (or a subclass), its text matching ``match``. The same row is in
    the package's log rows (what the platform shows), and neither the rows nor the debug output hold a traceback."""
    out = connector_output.get_out_io()
    before = len(out.getvalue())
    handler = _ErrorRows()
    root = logging.getLogger()
    root.addHandler(handler)
    failure = FailedRun()
    try:
        yield failure
    finally:
        root.removeHandler(handler)
    written = out.getvalue()[before:]
    assert written, "the failed run returned no package: its log rows never reach the platform"
    package = json.loads(written)
    result = json.loads(package["ResultObjectJson"])
    failure.alerts, failure.log_rows = result["cases"], [str(row) for row in result["log_rows"]]
    failure.debug_output = package.get("DebugOutput") or ""
    assert failure.alerts == [], "a failed run delivers no alert"
    assert len(handler.rows) == errors, handler.rows
    failure.row = handler.rows[-1]
    found = re.fullmatch(r"(\w+): (.*)", failure.row, flags=re.DOTALL)
    assert found, failure.row
    failure.name, failure.text = found.group(1), found.group(2)
    assert failure.is_a(cls), "{} is not a {}".format(failure.name, cls.__name__)
    if match is not None:
        assert re.search(match, failure.text), failure.text
    assert failure.row in failure.log_rows, "the ERROR row is not among the rows the package carries"
    assert "Traceback" not in "\n".join(failure.log_rows) and "Traceback" not in failure.debug_output


def synthetic_records(collection: str) -> list[dict]:
    """The synthetic records of a connector collection: its generated ``/updated`` page, or - for the collection
    that has no page file - the records the filter tests build."""
    if collection == "osi/vulnerability":
        from .filter_records import vuln

        return [vuln(1, 101), vuln(2, 102, cvss=0.0, exploit=False)]
    from .core.product import load_fixture

    page = load_fixture("updated_{}_page.json".format(collection.replace("/", "_")))
    return page["items"] if isinstance(page, dict) else page


def result_example(definition: dict) -> str:
    """The JSON result example of an action definition, as text: the file its ``result_example_path`` names."""
    path = definition["dynamic_results_metadata"][0]["result_example_path"]
    return (INTEGRATION_PATH / path).read_text(encoding="utf-8")
