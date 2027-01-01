"""The integration's modules under test: the source tree, or a built package.

With ``VEGA_PACKAGE_DIR`` set to an unpacked integration ZIP, the scenario
tests run the scripts exactly as SecOps loads them: flat modules from
``Managers`` and the connector and job scripts from their folders.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    import pytest

PACKAGE_DIR = os.environ.get("VEGA_PACKAGE_DIR", "")


def _script(folder: str, name: str) -> object:
    path = Path(PACKAGE_DIR) / folder / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name.replace(" ", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if PACKAGE_DIR:
    sys.path.insert(0, str(Path(PACKAGE_DIR) / "Managers"))
    constants = importlib.import_module("constants")
    manager_module = importlib.import_module("VegaManager")
    session_module = importlib.import_module("session_cache")
    rate_limit_module = importlib.import_module("rate_limit")
    pipeline_module = importlib.import_module("IngestionPipeline")
    checkpoint_module = importlib.import_module("checkpoint")
    feed_module = importlib.import_module("feed")
    secops_cases_module = importlib.import_module("secops_cases")
    connector_module = _script("ConnectorsScripts", "Vega Alerts and Incidents Connector")
    job_module = _script("JobsScrips", "Sync Cases")
    _core = ""
else:
    constants = importlib.import_module("vega.core.constants")
    manager_module = importlib.import_module("vega.core.VegaManager")
    session_module = importlib.import_module("vega.core.session_cache")
    rate_limit_module = importlib.import_module("vega.core.rate_limit")
    pipeline_module = importlib.import_module("vega.core.IngestionPipeline")
    checkpoint_module = importlib.import_module("vega.core.checkpoint")
    feed_module = importlib.import_module("vega.core.feed")
    secops_cases_module = importlib.import_module("vega.core.secops_cases")
    connector_module = importlib.import_module("vega.connectors.Vega Alerts and Incidents Connector")
    job_module = importlib.import_module("vega.jobs.Sync Cases")
    _core = "vega.core."

JOB_STEPS = ("run", "setup", "discovery", "case", "merges", "content", "signals", "priority", "two_way")
job_step_modules = {name: importlib.import_module(f"{_core}job_{name}") for name in JOB_STEPS}
run_module = job_step_modules["run"]
# The job script and the modules its steps live in: a SecOps call is replaced in each one that makes it.
job_modules = (job_module, *job_step_modules.values())


def job_name(name: str) -> object:
    """What the job's modules call by this name."""
    return next(getattr(module, name) for module in job_modules if hasattr(module, name))


def patch_job(monkeypatch: pytest.MonkeyPatch, name: str, value: Callable[..., object]) -> None:
    """Replace a name in every module of the job that uses it."""
    for module in job_modules:
        if hasattr(module, name):
            monkeypatch.setattr(module, name, value)


ConnectorState = checkpoint_module.ConnectorState
FeedPosition = feed_module.FeedPosition
read_changes = feed_module.read_changes
