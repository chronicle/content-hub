# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import mp.core.config
import mp.core.constants
import mp.telemetry.core
from mp.core.config import RuntimeParams
from mp.core.logger import setup as logger_setup

from .cli_fakes import FakeUpdateChecker

if TYPE_CHECKING:
    from collections.abc import Iterator

    import typer

MOCK_CONTENT_HUB_DIR_NAME: str = "mock_content_hub"
INTEGRATION_NAME: str = "mock_integration"
BUILT_INTEGRATION_DIR_NAME: str = "mock_built_integration"
NON_BUILT_PLAYBOOK: str = "third_party/community/mock_non_built_playbook"
MOCK_NON_BUILT_BLOCK: str = "third_party/community/mock_non_built_block"
BUILT_PLAYBOOK: str = "mock_built_playbook/mock_built_playbook.json"
BUILT_BLOCK: str = "mock_built_block/mock_built_block.json"


_temp_dir: tempfile.TemporaryDirectory | None = None


def pytest_configure(config: pytest.Config) -> None:
    """pytest configuration hook."""
    global _temp_dir  # ruff:ignore[global-statement]
    _temp_dir = tempfile.TemporaryDirectory()
    temp_config_path = Path(_temp_dir.name) / ".mp_config"

    # Overwrite CONFIG_PATH globally to avoid using autouse monkeypatch
    mp.core.config.CONFIG_PATH = temp_config_path

    params = RuntimeParams(quiet=True, verbose=False)
    params.set_in_config()


def pytest_unconfigure(config: pytest.Config) -> None:
    """pytest cleanup hook."""
    global _temp_dir  # ruff:ignore[global-statement]
    if _temp_dir:
        _temp_dir.cleanup()
        _temp_dir = None


@pytest.fixture
def mock_get_marketplace_path() -> str:
    """Mock the import path of the `mp.core.config.get_marketplace_path()` function."""
    return "mp.core.config.get_marketplace_path"


@pytest.fixture
def mock_content_hub() -> Path:
    """Path of a mocked marketplace."""
    return Path(__file__).parent / MOCK_CONTENT_HUB_DIR_NAME


@pytest.fixture
def mock_response_integrations(mock_content_hub: Path) -> Path:
    """Path to the mocked response integrations."""
    return mock_content_hub / mp.core.constants.INTEGRATIONS_DIR_NAME


@pytest.fixture
def mock_community(mock_response_integrations: Path) -> Path:
    """Path of mocked third_party community integrations."""
    return mock_response_integrations / mp.core.constants.THIRD_PARTY_REPO_NAME


@pytest.fixture
def mock_commercial(mock_response_integrations: Path) -> Path:
    """Path of mocked commercial integrations."""
    return mock_response_integrations / mp.core.constants.COMMERCIAL_REPO_NAME


@pytest.fixture
def built_integration(mock_response_integrations: Path) -> Path:
    """Path of a mocked built integration."""
    return mock_response_integrations / BUILT_INTEGRATION_DIR_NAME / INTEGRATION_NAME


@pytest.fixture
def half_built_integration(mock_commercial: Path) -> Path:
    """Path of a mocked half-built integration."""
    return mock_commercial / INTEGRATION_NAME


@pytest.fixture
def non_built_integration(mock_community: Path) -> Path:
    """Path of a mocked non-built integration."""
    return mock_community / INTEGRATION_NAME


@pytest.fixture
def full_details(built_integration: Path) -> Path:
    """Path to a mock `full-details` file."""
    return built_integration / mp.core.constants.INTEGRATION_FULL_DETAILS_FILE.format(
        INTEGRATION_NAME,
    )


@pytest.fixture
def marketplace_json(mock_response_integrations: Path) -> Path:
    """Path to a mock `marketplace.json` file."""
    return mock_response_integrations / BUILT_INTEGRATION_DIR_NAME / mp.core.constants.MARKETPLACE_JSON_NAME


@pytest.fixture
def mock_playbook_path(mock_content_hub: Path) -> Path:
    """Path to the mocked playbook folder."""
    return mock_content_hub / mp.core.constants.PLAYBOOKS_DIR_NAME


@pytest.fixture
def non_built_playbook_path(mock_playbook_path: Path) -> Path:
    """Path to mocked non-built playbook."""
    return mock_playbook_path / NON_BUILT_PLAYBOOK


@pytest.fixture
def non_built_block_path(mock_playbook_path: Path) -> Path:
    """Path to mocked non-built block."""
    return mock_playbook_path / MOCK_NON_BUILT_BLOCK


@pytest.fixture
def built_playbook_path(mock_playbook_path: Path) -> Path:
    """Path to the mocked built playbook"""
    return mock_playbook_path / BUILT_PLAYBOOK


@pytest.fixture
def built_block_path(mock_playbook_path: Path) -> Path:
    """Path to the mocked built block"""
    return mock_playbook_path / BUILT_BLOCK


@pytest.fixture
def playbooks_json_path(mock_playbook_path: Path) -> Path:
    """Path to the mocked playbooks.json file"""
    return mock_playbook_path / mp.core.constants.PLAYBOOKS_JSON_NAME


_NOISY_LOGGER_NAMES: tuple[str, ...] = ("google", "google_genai", "urllib3", "httpx")


@pytest.fixture
def restore_logging_and_config() -> Iterator[None]:
    """Restore root logging handlers, logger levels, and runtime config after a test."""
    root: logging.Logger = logging.getLogger()
    handlers: list[logging.Handler] = list(root.handlers)
    level: int = root.level
    noisy_levels: dict[str, int] = {name: logging.getLogger(name).level for name in _NOISY_LOGGER_NAMES}

    yield

    root.handlers[:] = handlers
    root.setLevel(level)
    for name, noisy_level in noisy_levels.items():
        logging.getLogger(name).setLevel(noisy_level)

    RuntimeParams(quiet=True, verbose=False).set_in_config()
    mp.core.config.clear_custom_src()
    mp.core.config.clear_custom_dst()


@pytest.fixture
def no_telemetry(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Disable telemetry reporting and capture any payload that would have been sent."""
    sent: list[Any] = []
    config_yaml: dict[str, Any] = {"install_id": "test", "uuid4": "test", "report": True}
    monkeypatch.setattr(mp.telemetry.core, "get_or_create_config_yaml", lambda: config_yaml)
    monkeypatch.setattr(mp.telemetry.core, "fix_missing_keys_and_save_if_fixed", lambda config: config)
    monkeypatch.setattr(mp.telemetry.core, "is_ci_cd", lambda: False)
    monkeypatch.setattr(mp.telemetry.core, "send_telemetry_report", sent.append)
    return sent


@pytest.fixture
def isolated_root_app(
    monkeypatch: pytest.MonkeyPatch,
    restore_logging_and_config: None,
    no_telemetry: list[Any],
) -> typer.Typer:
    """Return the root `mp` app with every subcommand mounted and no network or thread side effects.

    Logging is configured synchronously (no `QueueListener` thread), so records
    land on the `CliRunner` streams before `invoke` returns.
    """
    import rich  # ruff:ignore[import-outside-top-level]
    import typer.rich_utils  # ruff:ignore[import-outside-top-level]

    import mp.main  # ruff:ignore[import-outside-top-level]

    FakeUpdateChecker.outdated = False
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.delenv("CLICOLOR_FORCE", raising=False)
    monkeypatch.setattr(rich, "_console", None)
    monkeypatch.setattr(typer.rich_utils, "FORCE_TERMINAL", False)
    monkeypatch.setattr(typer.rich_utils, "MAX_WIDTH", 120)
    monkeypatch.setattr(mp.main, "UpdateChecker", FakeUpdateChecker)
    monkeypatch.setattr(mp.main.atexit, "register", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(logger_setup, "_configure_queue_logging", lambda _root: None)
    mp.main._register_subcommands(mp.main.app)  # ruff:ignore[private-member-access]
    return mp.main.app
