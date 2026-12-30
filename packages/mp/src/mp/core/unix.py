"""Module for interacting with the operating system and executing shell commands."""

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
import pathlib
import re
import subprocess as sp  # ruff:ignore[suspicious-subprocess-import]
import sys
from typing import IO, TYPE_CHECKING

from packaging.markers import InvalidMarker, Marker
from packaging.requirements import InvalidRequirement, Requirement

from mp.core.exceptions import FatalValidationError, NonFatalValidationError

from . import config, constants, file_utils

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from pathlib import Path

COMMAND_ERR_MSG: str = "Error happened while executing a command: {0}"
TARGET_LINUX_WHEEL_PLATFORMS: tuple[str, ...] = (
    "manylinux1_x86_64",
    "manylinux_2_17_x86_64",
    "manylinux_2_28_x86_64",
)
_MAJOR_MINOR_PARTS: int = 2


logger: logging.Logger = logging.getLogger(__name__)


class FatalCommandError(FatalValidationError):
    """Fatal error that happens during commands."""


class NonFatalCommandError(NonFatalValidationError):
    """Non-fatal error that happens during shell commands."""


def compile_core_integration_dependencies(project_path: Path, requirements_path: Path) -> None:
    """Compile/Export all project dependencies into a requirements' file.

    Args:
        project_path: the path to the project folder - one that contains a
            `pyproject.toml` file
        requirements_path: the path to the requirements' file to write the contents into

    Raises:
        FatalCommandError: if a project is already initialized

    """
    python_version: str = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    command: list[str] = [
        sys.executable,
        "-m",
        "uv",
        "export",
        "--project",
        str(project_path),
        "--output-file",
        str(requirements_path),
        "--no-hashes",
        "--no-dev",
        "--python",
        python_version,
        "--default-index",
        "https://pypi.org/simple",
    ]
    runtime_config: list[str] = _get_runtime_config()
    command.extend(runtime_config)
    logger.debug("Compiling dependencies for project %s to %s", project_path, requirements_path)
    logger.debug("Running command: %s", command)

    try:
        result = sp.run(command, cwd=project_path, check=True, text=True, capture_output=True)  # ruff:ignore[subprocess-without-shell-equals-true]
        _log_subprocess_result(result)
        _remove_safe_to_ignore_packages_from_requirements(requirements_path)
        _filter_requirements_for_target_linux_env(requirements_path, python_version)
    except sp.CalledProcessError as e:
        _log_subprocess_result(e)
        raise FatalCommandError(COMMAND_ERR_MSG.format(e)) from e


def _remove_safe_to_ignore_packages_from_requirements(requirements_path: Path) -> None:
    if not requirements_path.is_file():
        return
    with requirements_path.open(encoding="utf-8") as f:
        lines = f.readlines()

    filtered_lines = [
        line
        for line in lines
        if not any(
            re.match(rf"^\s*{re.escape(pkg)}(?:==|>=|<=|~=|;|\s|$)", line, re.IGNORECASE)
            for pkg in constants.SAFE_TO_IGNORE_PACKAGES
        )
    ]

    with requirements_path.open("w", encoding="utf-8") as f:
        f.writelines(filtered_lines)


def _filter_requirements_for_target_linux_env(requirements_path: Path, python_version: str) -> None:
    """Evaluate PEP 508 markers against SOAR's Linux x86_64 CPython target environment.

    Drops requirements targeting other operating systems (such as Windows-only packages)
    and strips markers from satisfied Linux requirements so ``pip download`` on non-Linux
    hosts does not re-evaluate them against the host OS.
    """
    if not requirements_path.is_file():
        return

    target_env: dict[str, str] = _get_target_linux_marker_environment(python_version)
    lines: list[str] = requirements_path.read_text(encoding="utf-8").splitlines(keepends=True)
    filtered: list[str] = []
    skip_continuation_comments: bool = False

    for line in lines:
        if skip_continuation_comments:
            if line.startswith((" ", "\t")) and line.lstrip().startswith("#"):
                continue
            skip_continuation_comments = False

        evaluated: str | None = _evaluate_requirement_line_for_linux(line, target_env)
        if evaluated is None:
            skip_continuation_comments = True
            continue
        filtered.append(evaluated)

    requirements_path.write_text("".join(filtered), encoding="utf-8")


def _get_target_linux_marker_environment(python_version: str) -> dict[str, str]:
    parts: list[str] = python_version.split(".")
    short_version: str = ".".join(parts[:_MAJOR_MINOR_PARTS]) if len(parts) >= _MAJOR_MINOR_PARTS else python_version
    return {
        "os_name": "posix",
        "sys_platform": "linux",
        "platform_machine": "x86_64",
        "platform_python_implementation": "CPython",
        "platform_release": "",
        "platform_system": "Linux",
        "platform_version": "",
        "python_version": short_version,
        "python_full_version": python_version,
        "implementation_name": "cpython",
        "implementation_version": python_version,
    }


def _evaluate_requirement_line_for_linux(line: str, target_env: dict[str, str]) -> str | None:
    stripped: str = line.strip()
    if not stripped or stripped.startswith(("#", "-")) or ";" not in stripped:
        return line

    req_text: str = re.split(r"\s+#", stripped, maxsplit=1)[0].strip()
    if ";" not in req_text:
        return line

    try:
        req: Requirement = Requirement(req_text)
    except InvalidRequirement:
        return _evaluate_path_requirement_marker(line, req_text, target_env)

    if req.marker is None:
        return line
    if not req.marker.evaluate(target_env):
        return None
    req.marker = None
    return f"{req}\n"


def _evaluate_path_requirement_marker(line: str, req_text: str, target_env: dict[str, str]) -> str | None:
    spec_part, marker_part = req_text.rsplit(";", 1)
    try:
        marker: Marker = Marker(marker_part.strip())
    except InvalidMarker:
        return line
    if not marker.evaluate(target_env):
        return None
    return f"{spec_part.strip()}\n"


def run_pip_command(command: list[str], cwd: Path) -> None:
    """Run a pip command and ignore safe-to-ignore errors.

    Raises:
        FatalCommandError: if a pip command fails.

    """
    logger.debug("Running pip command: %s in %s", command, cwd)
    try:
        result = sp.run(command, cwd=cwd, capture_output=True, text=True, check=True)  # ruff:ignore[subprocess-without-shell-equals-true]
        _log_subprocess_result(result)
    except sp.CalledProcessError as e:
        _log_subprocess_result(e)
        _handle_pip_no_matching_distribution_error(e)
        raise FatalCommandError from e


def _handle_pip_no_matching_distribution_error(e: sp.CalledProcessError) -> None:
    """Handle pip/uv errors for missing binary wheels.

    This is a targeted error handler for when pip/uv fails to find a binary wheel
    and a source distribution is the only option.

    Raises:
        FatalCommandError: If a "No matching distribution found" error is detected.

    """
    if "No matching distribution found for" in e.stderr:
        match = re.search(r"No matching distribution found for (.*?)$", e.stderr, re.MULTILINE)
        package_info = match.group(1) if match else "unknown package"
        package_name = package_info.split("==")[0]
        error_message = (
            f"Failed to download a binary wheel for '{package_info}'. "
            f"This is likely because the package is only available as a source "
            f"distribution.\n"
            f"To fix this, find the source distribution URL on PyPI "
            f'and run:\n  uv add "{package_name} @ <URL>"'
        )
        raise FatalCommandError(error_message) from e


def download_wheels_from_requirements(
    project_path: Path,
    requirements_path: Path,
    dst_path: Path,
) -> None:
    """Download `.whl` files from a requirements' file.

    Args:
        project_path: the path of the project repository
        requirements_path: the path of the 'requirements.txt' file
        dst_path: the path to install the `.whl` files into

    Raises:
        FatalCommandError: if a project is already initialized

    """
    python_version: str = _get_python_version()
    command: list[str] = [
        sys.executable,
        "-m",
        "pip",
        "download",
        "-r",
        str(requirements_path),
        "-d",
        str(dst_path),
        "--no-deps",
        "--only-binary=:all:",
        "--python-version",
        python_version,
        "--implementation",
        "cp",
        "--platform",
        "none-any",
        "--index-url",
        "https://pypi.org/simple",
    ]
    for platform_tag in TARGET_LINUX_WHEEL_PLATFORMS:
        command.extend(["--platform", platform_tag])
    runtime_config: list[str] = _get_runtime_config()
    command.extend(runtime_config)
    logger.debug("Downloading wheels from %s to %s", requirements_path, dst_path)
    logger.debug("Running command: %s", command)

    try:
        run_pip_command(command, cwd=project_path)
    except sp.CalledProcessError as e:
        raise FatalCommandError(COMMAND_ERR_MSG.format(e)) from e


def add_dependencies_to_toml(
    project_path: Path,
    deps_to_add: list[str],
    dev_deps_to_add: list[str],
) -> None:
    """Add dependencies to a python project's TOML file.

    This function distinguishes between remote dependencies (fetched from PyPI)
    and local dependencies (found in the path specified in the config).

    Args:
        project_path: the path to the project.
        deps_to_add: A list of dependency specifiers for `uv add`.
        dev_deps_to_add: A list of dev dependency specifiers for `uv add`.

    """
    python_version: str = _get_python_version()
    base_command: list[str] = [
        sys.executable,
        "-m",
        "uv",
        "add",
        "--python",
        python_version,
        "--default-index",
        "https://pypi.org/simple",
    ]
    runtime_config: list[str] = _get_runtime_config()
    base_command.extend(runtime_config)
    _add_regular_dependencies_to_toml(deps_to_add, base_command, project_path)
    _add_dev_dependencies_to_toml(dev_deps_to_add, base_command, project_path)


def _add_regular_dependencies_to_toml(deps_to_add: list[str], base_command: list[str], project_path: Path) -> None:
    """Add regular dependencies to the pyproject.toml file using pypi index.

    Raises:
        FatalCommandError: if uv add fails.

    """
    if not deps_to_add:
        return
    deps_command: list[str] = base_command.copy()
    deps_command.extend(deps_to_add)
    try:
        result = sp.run(deps_command, cwd=project_path, check=True, text=True, capture_output=True)  # ruff:ignore[subprocess-without-shell-equals-true]
        _log_subprocess_result(result)
    except sp.CalledProcessError as e:
        _log_subprocess_result(e)
        raise FatalCommandError(COMMAND_ERR_MSG.format(e)) from e


def _add_dev_dependencies_to_toml(dev_deps_to_add: list[str], base_command: list[str], project_path: Path) -> None:
    """Add development dependencies to the pyproject.toml file.

    Raises:
        FatalCommandError: if uv add fails.

    """
    dev_base_command = base_command.copy()
    dev_base_command.extend(["--group", "dev"])

    dev_base_command.extend(_get_base_dev_dependencies())
    dev_base_command.extend(dev_deps_to_add)
    try:
        result = sp.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            dev_base_command, cwd=project_path, check=True, text=True, capture_output=True
        )
        _log_subprocess_result(result)
    except sp.CalledProcessError as e:
        _log_subprocess_result(e)
        raise FatalCommandError(COMMAND_ERR_MSG.format(e)) from e


def _get_base_dev_dependencies() -> list[str]:
    return [
        "git+https://github.com/chronicle/soar-sdk.git",
        "pytest",
        "pytest-json-report",
    ]


def init_python_project_if_not_exists(project_path: Path) -> None:
    """Initialize a python project in a folder.

    If a project is already initialized in there, nothing will happen.

    Args:
        project_path: the path to initialize the project

    """
    pyproject: Path = project_path / constants.PROJECT_FILE
    if pyproject.exists():
        return

    initials: set[Path] = set(project_path.iterdir())
    keep: set[Path] = {
        project_path / constants.PROJECT_FILE,
        project_path / constants.LOCK_FILE,
    }

    init_python_project(project_path)

    paths: set[Path] = set(project_path.iterdir())
    paths_to_remove: set[Path] = paths.difference(initials).difference(keep)
    file_utils.remove_paths_if_exists(*paths_to_remove)


def init_python_project(project_path: Path) -> None:
    """Initialize a python project in a folder.

    Args:
        project_path: the path to initialize the project

    Raises:
        FatalCommandError: if a project is already initialized

    """
    python_version: str = _get_python_version()
    command: list[str] = [
        sys.executable,
        "-m",
        "uv",
        "init",
        "--no-readme",
        "--no-workspace",
        "--no-package",
        "--python",
        python_version,
    ]

    runtime_config: list[str] = _get_runtime_config()
    command.extend(runtime_config)
    logger.debug("Initializing python project in %s", project_path)
    logger.debug("Running command: %s", command)

    try:
        result = sp.run(command, cwd=project_path, check=True, text=True, capture_output=True)  # ruff:ignore[subprocess-without-shell-equals-true]
        _log_subprocess_result(result)
    except sp.CalledProcessError as e:
        _log_subprocess_result(e)
        raise FatalCommandError(COMMAND_ERR_MSG.format(e)) from e


def ruff_check(paths: Iterable[Path], /, **flags: bool | str) -> int:
    """Run `ruff check` on the provided paths.

    Returns:
        The status code

    """
    command: list[str] = [sys.executable, "-m", "ruff", "check"]
    return execute_command_and_get_output(command, paths, check=False, **flags)


def ruff_format(paths: Iterable[Path], /, **flags: bool | str) -> int:
    """Run `ruff format` on the provided paths.

    Returns:
        The status code

    """
    command: list[str] = [sys.executable, "-m", "ruff", "format"]
    return execute_command_and_get_output(command, paths, check=False, **flags)


def ty_check(paths: Iterable[Path], /, **flags: bool | str) -> int:
    """Run `ty check` on the provided paths.

    Returns:
        The status code

    """
    command: list[str] = [sys.executable, "-m", "ty", "check"]
    return execute_command_and_get_output(command, paths, check=False, **flags)


def run_script_on_paths(script_path: Path, *test_paths: Path) -> int:
    """Run a custom script on the provided paths.

    Returns:
        The status code of the output

    """
    script_full_path: str = f"{script_path.resolve().absolute()}"

    if not sys.platform.startswith("win"):
        chmod_command: list[str] = ["chmod", "+x", script_full_path]
        sp.run(chmod_command, check=True)  # ruff:ignore[subprocess-without-shell-equals-true]

    command: list[str] = [script_full_path] + [str(p) for p in test_paths]
    logger.debug("Running script on paths: %s", command)

    result = sp.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        command,
        capture_output=True,
        text=True,
        check=False,
    )

    return result.returncode


def execute_command_and_get_output(command: list[str], paths: Iterable[Path], **flags: bool | str) -> int:
    """Execute a command and capture its output and status code.

    Args:
        command: the command values to execute
        paths: path values for the command
        **flags: any command flags as keyword arguments.
            Use `check=False` to disable raising `FatalCommandError` on non-zero exit code.

    Returns:
        The status code of the process

    Raises:
        FatalCommandError: if the command fails and `check` is True.

    """
    c: list[str] = list(command)
    c.extend(str(path) for path in paths)

    flags_: list[str] = get_flags_to_command(**flags)
    c.extend(flags_)

    runtime_config: list[str] = _get_runtime_config()
    c.extend(runtime_config)
    logger.debug("Executing command and capturing output: %s", c)

    try:
        with sp.Popen(c, stdout=sp.PIPE, stderr=sp.STDOUT) as process:  # ruff:ignore[subprocess-without-shell-equals-true]
            for line in _stream_process_output(process):
                logger.info("%s", line.decode(errors="replace").rstrip())

            return process.wait()

    except sp.CalledProcessError as e:
        raise FatalCommandError(COMMAND_ERR_MSG.format(e)) from e


def _stream_process_output(process: sp.Popen[bytes]) -> Iterator[bytes]:
    buffer: IO[bytes] | None = process.stdout
    if process.stdout is None:
        buffer = process.stderr

    if buffer is None:
        return

    line: bytes = buffer.readline()
    while line:
        yield line
        line = buffer.readline()


def get_changed_files() -> list[str]:
    """Get a list of file names that were changed since the last commit.

    Returns:
        A list of file names that were changed since the last commit.

    Raises:
        FatalCommandError: The command failed to be executed

    """
    command: list[str] = [
        "git",
        "diff",
        "HEAD^",
        "HEAD",
        "--name-only",
        "--diff-filter=ACMRTUXB",
    ]
    try:
        result: sp.CompletedProcess[str] = sp.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            command,
            check=True,
            text=True,
            capture_output=True,
        )
        return result.stdout.split()

    except sp.CalledProcessError as e:
        raise FatalCommandError(COMMAND_ERR_MSG.format(e)) from e


def _get_runtime_config() -> list[str]:
    result: list[str] = []
    if config.is_quiet():
        result.append("--quiet")

    if config.is_verbose():
        result.append("--verbose")

    return result


def get_flags_to_command(**flags: bool | str | list[str]) -> list[str]:
    """Get all the kwarg flags as a string with the appropriate `-` or `--`.

    Examples:
        >>> get_flags_to_command(f=True, name="TIPCommon", files=["1", "2"])
        >>> "-f --name TIPCommon --files 1 2"

    Keyword Args:
        **flags: The flags to parse

    Returns:
        A string containing the flags for a command.

    """
    if not flags:
        return []

    all_flags: list[str] = []
    for flag, value in flags.items():
        f: str = flag.replace("_", "-")
        f = f"-{f}" if len(f) == 1 else f"--{f}"
        all_flags.append(f)
        if isinstance(value, bool):
            if value is False:
                all_flags.pop()

        elif isinstance(value, list):
            all_flags.extend(value)

        else:
            all_flags.append(value)

    return all_flags


def check_lock_file(project_path: Path) -> None:
    """Check if the 'uv.lock' file is consistent with 'pyproject.toml' file.

    Args:
        project_path: The integration path to the project directory
                      that contains 'pyproject.toml' and 'uv.lock' files.

    Raises:
        NonFatalCommandError: If the 'uv lock --check' command indicates that the
                      'uv.lock' file is out of sync or if another error
                      occurs during the check.

    """
    python_version: str = _get_python_version()

    command: list[str] = [
        sys.executable,
        "-m",
        "uv",
        "lock",
        "--check",
        "--project",
        str(project_path),
        "--python",
        python_version,
        "--default-index",
        "https://pypi.org/simple",
    ]

    runtime_config: list[str] = _get_runtime_config()
    command.extend(runtime_config)
    logger.debug("Checking lock file consistency: %s", command)

    try:
        result = sp.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            command, cwd=project_path, check=True, text=True, capture_output=True
        )
        _log_subprocess_result(result)

    except sp.CalledProcessError as e:
        _log_subprocess_result(e)
        error_output = e.stderr.strip()
        error_output = f"{COMMAND_ERR_MSG.format('uv lock --check')}: {error_output}"
        raise NonFatalCommandError(error_output) from e


def get_files_unmerged_to_main_branch(
    base: str,
    head_sha: str,
    integration_path: Path,
) -> list[Path]:
    """Return a list of file names changed in a pull request compared to the main branch.

    Args:
        base: The base branch of the PR.
        head_sha: The head commit SHA of the PR.
        integration_path: The path to the integration directory.

    Returns:
        A list of changed file paths.

    Raises:
        NonFatalCommandError: If the git command fails.

    """
    command: list[str] = [
        "git",
        "diff",
        f"origin/{base}...{head_sha}",
        "--name-only",
        "--diff-filter=ACMRTUXB",
        str(integration_path),
    ]
    try:
        results: sp.CompletedProcess[str] = sp.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            command, check=True, text=True, capture_output=True
        )
        return [p for path in results.stdout.strip().splitlines() if path and (p := pathlib.Path(path)).exists()]

    except sp.CalledProcessError as error:
        error_output: str = f"{COMMAND_ERR_MSG.format('git diff')}: {error.stderr.strip()}"
        raise NonFatalCommandError(error_output) from error


def get_file_content_from_main_branch(file_path: Path) -> str:
    """Return the content of a specific file from the 'main' branch.

    Args:
        file_path: The path to the file.

    Returns:
        The content of the file as a string.

    Raises:
        NonFatalCommandError: If the git command fails (e.g., file not found on main).

    """
    # git show requires a repo-root-relative path; convert absolute paths.
    try:
        rev_parse_command: list[str] = ["git", "rev-parse", "--show-toplevel"]
        repo_root_result = sp.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            rev_parse_command,
            check=True,
            text=True,
            capture_output=True,
        )
        relative_path: pathlib.Path = file_path.relative_to(repo_root_result.stdout.strip())
    except (sp.CalledProcessError, ValueError):
        relative_path = file_path

    git_path_arg: str = f"origin/main:{relative_path.as_posix()}"
    command: list[str] = ["git", "show", git_path_arg]

    try:
        results: sp.CompletedProcess[str] = sp.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            command, check=True, text=True, capture_output=True
        )

    except sp.CalledProcessError as error:
        error_output: str = f"Failed to get content of '{file_path}' from main branch: {error.stderr.strip()}"
        raise NonFatalCommandError(error_output) from error

    else:
        return results.stdout


def _get_python_version() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


def _log_subprocess_result(result: sp.CompletedProcess[str] | sp.CalledProcessError) -> None:
    """Log the output of a subprocess command.

    Args:
        result: The result of the subprocess command.

    """
    for line in (result.stdout or "").splitlines():
        logger.debug(line)
    for line in (result.stderr or "").splitlines():
        logger.debug(line)
