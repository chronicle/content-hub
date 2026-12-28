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

import sys
import unittest.mock
from typing import TYPE_CHECKING

import pytest

import mp.core.constants
import mp.core.unix

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path
    from unittest.mock import MagicMock

DEV_DEPENDENCY_NAME: str = "beautifulsoup4"
REQUIREMENT_LINE: str = "black>=24.10.0"

TOML_TEMPLATE: str = f"""
[project]
name = "mock"
version = "1.0.0"
description = "Add your description here"
readme = "README.md"
authors = [
    {{ "name" = "me", "email" = "me@google.com" }}
]
requires-python = ">={sys.version_info.major}.{sys.version_info.minor}"
"""

TOML_CONTENT_WITH_DEV_DEPENDENCIES: str = (
    TOML_TEMPLATE
    + f"""
dependencies = ["{REQUIREMENT_LINE}"]

[dependency-groups]
dev = ["{DEV_DEPENDENCY_NAME}>=4.13.3"]
"""
)

TOML_CONTENT_WITHOUT_DEV_DEPENDENCIES: str = (
    TOML_TEMPLATE
    + f"""
dependencies = ["{REQUIREMENT_LINE}"]
"""
)


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (
            {"f": True, "name": "TIPCommon", "files": ["1", "2"]},
            ["-f", "--name", "TIPCommon", "--files", "1", "2"],
        ),
        (
            {"a": True, "b": True},
            ["-a", "-b"],
        ),
        (
            {"verbose": True},
            ["--verbose"],
        ),
        (
            {"recursive": True, "dry_run": True},
            ["--recursive", "--dry-run"],
        ),
        (
            {},
            [],
        ),
        (
            {"flag": "value"},
            ["--flag", "value"],
        ),
        (
            {"r": True},
            ["-r"],
        ),
        (
            {"r": False},
            [],
        ),
        (
            {"recursive": False},
            [],
        ),
        (
            {"dryrun": True},
            ["--dryrun"],
        ),
    ],
)
def test_get_flags_to_command(flags: Mapping[str, str | bool], expected: list[str]) -> None:
    assert mp.core.unix.get_flags_to_command(**flags) == expected


def test_compile_integration_dependencies(tmp_path: Path) -> None:
    pyproject_toml_path: Path = tmp_path / mp.core.constants.PROJECT_FILE
    pyproject_toml_path.write_text(TOML_CONTENT_WITH_DEV_DEPENDENCIES, encoding="utf-8")
    requirements_path: Path = tmp_path / mp.core.constants.REQUIREMENTS_FILE
    assert not requirements_path.exists()

    mp.core.unix.compile_core_integration_dependencies(
        pyproject_toml_path.parent,
        requirements_path,
    )
    requirements: str = requirements_path.read_text(encoding="utf-8")

    assert requirements
    assert DEV_DEPENDENCY_NAME not in requirements


def test_compile_core_integration_dependencies_with_no_dev_does_not_fail(
    tmp_path: Path,
) -> None:
    pyproject_path: Path = tmp_path / mp.core.constants.PROJECT_FILE
    pyproject_path.write_text(
        TOML_CONTENT_WITHOUT_DEV_DEPENDENCIES,
        encoding="utf-8",
    )
    requirements_path: Path = tmp_path / mp.core.constants.REQUIREMENTS_FILE
    assert not requirements_path.exists()

    mp.core.unix.compile_core_integration_dependencies(
        pyproject_path.parent,
        requirements_path,
    )
    requirements: str = requirements_path.read_text(encoding="utf-8")

    assert requirements
    assert DEV_DEPENDENCY_NAME not in requirements


def test_download_wheels_from_requirements(tmp_path: Path) -> None:
    pyproject_toml: Path = tmp_path / mp.core.constants.PROJECT_FILE
    pyproject_toml.write_text(TOML_CONTENT_WITH_DEV_DEPENDENCIES, encoding="utf-8")

    requirements: Path = tmp_path / mp.core.constants.REQUIREMENTS_FILE
    mp.core.unix.compile_core_integration_dependencies(
        pyproject_toml.parent,
        requirements,
    )

    dependencies: Path = tmp_path / "dependencies"
    dependencies.mkdir()
    assert not list(dependencies.iterdir())

    mp.core.unix.download_wheels_from_requirements(tmp_path, requirements, dependencies)
    wheels: list[str] = [str(p) for p in dependencies.iterdir()]

    assert wheels
    assert DEV_DEPENDENCY_NAME not in wheels


def test_init_python_project(tmp_path: Path) -> None:
    pyproject_toml: Path = tmp_path / mp.core.constants.PROJECT_FILE
    assert not pyproject_toml.exists()

    mp.core.unix.init_python_project(tmp_path)
    assert pyproject_toml.exists()

    with pytest.raises(mp.core.unix.FatalCommandError):
        mp.core.unix.init_python_project(tmp_path)


def test_init_python_project_if_not_exists(
    mock_get_marketplace_path: str,
    tmp_path: Path,
) -> None:
    with unittest.mock.patch(mock_get_marketplace_path, return_value=tmp_path):
        pyproject_toml: Path = tmp_path / mp.core.constants.PROJECT_FILE
        assert not pyproject_toml.exists()

        mp.core.unix.init_python_project_if_not_exists(tmp_path)
        assert pyproject_toml.exists()

        mp.core.unix.init_python_project_if_not_exists(tmp_path)
        assert pyproject_toml.exists()


def test_add_dependencies_to_toml_empty(mock_subprocess_run: MagicMock, tmp_path: Path) -> None:
    """Test add_dependencies_to_toml with empty dependency lists."""
    mp.core.unix.add_dependencies_to_toml(tmp_path, [], [])
    assert mock_subprocess_run.call_count == 1
    call_args = mock_subprocess_run.call_args[0][0]

    assert "--group" in call_args
    assert "dev" in call_args
    assert set(mp.core.unix._get_base_dev_dependencies()).issubset(call_args)  # ruff:ignore[private-member-access]


def test_add_dependencies_to_toml_with_deps(mock_subprocess_run: MagicMock, tmp_path: Path) -> None:
    """Test add_dependencies_to_toml with non-empty dependency lists."""
    deps_to_add = ["requests==2.25.1"]
    dev_deps_to_add = ["black"]
    mp.core.unix.add_dependencies_to_toml(tmp_path, deps_to_add, dev_deps_to_add)
    assert mock_subprocess_run.call_count == 2

    # Check regular dependencies call
    reg_call_args = mock_subprocess_run.call_args_list[0][0][0]
    assert "add" in reg_call_args
    assert deps_to_add[0] in reg_call_args
    assert "https://pypi.org/simple" in reg_call_args

    # Check dev dependencies call
    dev_call_args = mock_subprocess_run.call_args_list[1][0][0]
    assert "--group" in dev_call_args
    assert "dev" in dev_call_args
    assert "black" in dev_call_args
    assert set(mp.core.unix._get_base_dev_dependencies()).issubset(dev_call_args)  # ruff:ignore[private-member-access]


def test_download_wheels_always_targets_linux_manylinux_even_on_windows(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    req_file: Path = tmp_path / "requirements.txt"
    req_file.write_text("requests==2.32.4\n", encoding="utf-8")
    dst_dir: Path = tmp_path / "deps"
    dst_dir.mkdir()

    captured: list[list[str]] = []

    def fake_run_pip(command: list[str], cwd: Path) -> None:
        _ = cwd
        captured.append(command)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(mp.core.unix, "run_pip_command", fake_run_pip)

    mp.core.unix.download_wheels_from_requirements(tmp_path, req_file, dst_dir)

    assert len(captured) == 1
    cmd: list[str] = captured[0]
    assert "--no-deps" in cmd
    assert "--only-binary=:all:" in cmd
    assert "win_amd64" not in cmd
    for tag in ("none-any", *mp.core.unix.TARGET_LINUX_WHEEL_PLATFORMS):
        assert tag in cmd


def test_filter_requirements_for_target_linux_env_filters_and_strips_markers(tmp_path: Path) -> None:
    req_file: Path = tmp_path / "requirements.txt"
    sdist_url: str = (
        "antlr4-python3-runtime @ https://files.pythonhosted.org/packages/antlr4-python3-runtime-4.9.3.tar.gz"
    )
    uvloop_line: str = (
        "uvloop==0.22.1 ; platform_python_implementation != 'PyPy' "
        "and sys_platform != 'cygwin' and sys_platform != 'win32'"
    )
    req_content: str = (
        "# Autogenerated header\n"
        "../../../../packages/tipcommon/whls/TIPCommon-2.3.1-py3-none-any.whl\n"
        "    # via my-integration\n"
        "sspilib==0.5.0 ; sys_platform == 'win32'\n"
        "    # via pyspnego\n"
        "colorama==0.4.6 ; sys_platform == 'win32'\n"
        "    # via\n"
        "    #   click\n"
        "    #   typer\n"
        "python-magic-bin==0.4.14 ; sys_platform == 'win32'\n"
        "    # via pycti\n"
        "brotlicffi==1.2.1.0 ; platform_python_implementation == 'PyPy'\n"
        "    # via py7zr\n"
        "python-magic==0.4.27 ; sys_platform != 'win32'\n"
        "    # via pycti\n"
        f"{uvloop_line}\n"
        "    # via uvicorn\n"
        "cffi==2.0.0 ; platform_python_implementation != 'PyPy'\n"
        "    # via cryptography\n"
        f"{sdist_url}\n"
        "../../../../packages/local-win.whl ; sys_platform == 'win32'\n"
        "../../../../packages/local-linux.whl ; sys_platform == 'linux'\n"
        "../../../../packages/dir;v1/semi-linux.whl ; sys_platform == 'linux'\n"
        "../../../../packages/dir;v1/semi-win.whl ; sys_platform == 'win32'\n"
        "requests==2.32.4\n"
    )
    req_file.write_text(req_content, encoding="utf-8")

    mp.core.unix._filter_requirements_for_target_linux_env(req_file, "3.11.9")  # ruff:ignore[private-member-access]
    lines: list[str] = req_file.read_text(encoding="utf-8").splitlines()

    assert "# Autogenerated header" in lines
    assert "../../../../packages/tipcommon/whls/TIPCommon-2.3.1-py3-none-any.whl" in lines
    assert "python-magic==0.4.27" in lines
    assert "uvloop==0.22.1" in lines
    assert "cffi==2.0.0" in lines
    assert sdist_url in lines
    assert "../../../../packages/local-linux.whl" in lines
    assert "../../../../packages/dir;v1/semi-linux.whl" in lines
    assert "requests==2.32.4" in lines

    text: str = "\n".join(lines)
    assert "sspilib" not in text
    assert "colorama" not in text
    assert "python-magic-bin" not in text
    assert "brotlicffi" not in text
    assert "local-win.whl" not in text
    assert "semi-win.whl" not in text
    assert "pyspnego" not in text
    assert "sys_platform" not in text
