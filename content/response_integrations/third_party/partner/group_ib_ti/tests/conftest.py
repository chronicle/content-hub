"""Shared fixtures for the Group-IB TI integration tests.

Run from the integration folder with ``.venv/bin/python -m pytest tests`` (what ``mp test``
does), see tests/README.md for the one-off environment setup.
"""

from __future__ import annotations

import importlib
import importlib.util
import pathlib
import sys
import time

import pytest

# `mp test` puts <venv>/site-packages/soar_sdk on PYTHONPATH so that integration_testing (and
# the SDK itself) can import the SDK modules by their flat names (SiemplifyAction, ...).
# Importing the package does the same thing, so plain pytest works too.
import soar_sdk  # noqa: F401, I001

INTEGRATION_PACKAGE = "group_ib_ti"  # the folder name in chronicle/content-hub
INTEGRATION_PATH = pathlib.Path(__file__).resolve().parents[1]


def _ensure_integration_package() -> None:
    """Make the integration importable as ``group_ib_ti`` whatever the checkout folder is called.

    In content-hub the folder is ``group_ib_ti`` and pytest resolves the package itself. This
    git repo is checked out as ``google-secops-ti-soar``, which is not a Python identifier, so
    pytest stops package resolution at ``tests/``; alias the repo root under the canonical name
    so tests can write ``from group_ib_ti.actions import ping`` in both layouts.
    """
    if INTEGRATION_PACKAGE in sys.modules:
        return
    try:
        importlib.import_module(INTEGRATION_PACKAGE)
        return
    except ImportError:
        pass
    spec = importlib.util.spec_from_file_location(
        INTEGRATION_PACKAGE,
        INTEGRATION_PATH / "__init__.py",
        submodule_search_locations=[str(INTEGRATION_PATH)],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[INTEGRATION_PACKAGE] = module
    # The framework's default import test imports `<folder name>.<package>.<module>`, so the
    # folder name must resolve too.
    sys.modules.setdefault(INTEGRATION_PATH.name, module)
    spec.loader.exec_module(module)


_ensure_integration_package()

from .core.product import MockGroupIBTI  # noqa: E402
from .core.session import GroupIBTISession  # noqa: E402

pytest_plugins = ("integration_testing.conftest",)

# Files kept in the development repository and left out of the folder that goes to the content hub. A test that
# reads one of them checks this repository's own documents, so it is skipped where the file is absent - and fails
# as usual in the development repository (marked by its contributing guide), where the file has to exist.
REPOSITORY_ONLY = ("docs/release_notes_full.yaml",)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):  # noqa: ANN001, ANN201 - pytest's hook signature
    outcome = yield
    error = outcome.excinfo[1] if outcome.excinfo else None
    if (
        isinstance(error, FileNotFoundError)
        and str(error.filename or "").replace("\\", "/").endswith(REPOSITORY_ONLY)
        and not (INTEGRATION_PATH / "CONTRIBUTING.md").exists()
    ):
        outcome.force_exception(pytest.skip.Exception("needs a file kept in the development repository only"))


@pytest.fixture
def gib() -> MockGroupIBTI:
    """The mocked Group-IB TI API state for this test."""
    return MockGroupIBTI()


@pytest.fixture(autouse=True)
def gib_session(monkeypatch: pytest.MonkeyPatch, gib: MockGroupIBTI) -> GroupIBTISession:
    """Hand the Group-IB SDK poller the mock session instead of a real requests.Session.

    ciaops builds its session in ``Poller.__init__`` via ``requests.Session()``; patching the
    name it resolves keeps the SDK code path otherwise untouched.
    """
    session = GroupIBTISession(gib)
    monkeypatch.setattr("ciaops.pollers.base.requests.Session", lambda: session)
    return session


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scripts sleep 1 s between API calls; tests should not."""
    monkeypatch.setattr(time, "sleep", lambda *_: None)


class PlatformWrites:
    """What an action sent to the platform: entity updates and insights."""

    def __init__(self) -> None:
        self.updated_entities: list = []
        self.insights: list[tuple[str, str, str | None]] = []  # (entity identifier, message, triggered_by)
        self.case_insights: list[tuple[str, str]] = []  # (title, content) - Get Report
        self.attachments: list[
            tuple[str, str, int, str]
        ] = []  # (title, filename, decoded size, sha256 of the decoded bytes) - Attach Report PDF
        self.attachment_payloads: list[dict] = []  # what the case-attachment call was given
        self.attachment_error: Exception | None = None  # set it to make the platform refuse the attachment
        self.result_attachments: list = []  # must stay empty: the PDF never travels in the result object


@pytest.fixture(autouse=True)
def platform(monkeypatch: pytest.MonkeyPatch) -> PlatformWrites:
    """Capture ``update_entities`` and ``add_entity_insight`` instead of posting to a platform.

    The framework mocks the SDK's inputs (context, configuration, entities) but not these two
    outbound calls; without this they would try to reach a SOAR server.
    """
    writes = PlatformWrites()
    monkeypatch.setattr(
        "soar_sdk.SiemplifyAction.SiemplifyAction.update_entities",
        lambda self, entities: writes.updated_entities.extend(entities),
    )
    monkeypatch.setattr(
        "soar_sdk.SiemplifyAction.SiemplifyAction.add_entity_insight",
        lambda self, entity, message, triggered_by=None, original_requesting_user=None: (
            writes.insights.append((entity.identifier, message, triggered_by)) or True
        ),
    )
    monkeypatch.setattr(
        "soar_sdk.SiemplifyAction.SiemplifyAction.create_case_insight",
        lambda self, triggered_by, title, content, entity_identifier, severity, insight_type, *args, **kwargs: (
            writes.case_insights.append((title, content)) or True
        ),
    )
    # Attach Report PDF adds the file to the case (the platform's case-attachment call), never to the action's result:
    # a result attachment is stored as base64 inside the result JSON, where no analyst can open it. The call itself is
    # one function (`core.report.post_case_attachment`); the tests read what it was given and can make it refuse.
    import base64
    import hashlib

    from soar_sdk.ScriptResult import ScriptResult

    def post_case_attachment(siemplify, payload: dict) -> None:
        if writes.attachment_error is not None:
            raise writes.attachment_error
        decoded = base64.b64decode(payload["base64_blob"])
        writes.attachment_payloads.append(payload)
        writes.attachments.append((
            payload["description"],
            payload["name"] + payload["type"],
            len(decoded),
            hashlib.sha256(decoded).hexdigest(),
        ))

    monkeypatch.setattr("group_ib_ti.core.report.post_case_attachment", post_case_attachment)
    monkeypatch.setattr(
        ScriptResult, "add_attachment", lambda self, *args, **kwargs: writes.result_attachments.append(args)
    )
    return writes
