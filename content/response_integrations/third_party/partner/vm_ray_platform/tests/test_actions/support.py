# Copyright 2026 VMRay GmbH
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

"""Shared helpers for the VMRay action tests (raw-body shim, config reset, SDK call recorders)."""

from __future__ import annotations

import importlib
import io
import sys
import types
import zipfile
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any

import requests

from ...core.conf import VMRayConfig

if TYPE_CHECKING:
    from collections.abc import Callable

    import pytest


class RawBody:
    """Stand-in for a urllib3 response body: exposes the downloaded bytes as ``.data``."""

    def __init__(self, data: bytes) -> None:
        """Keep the downloaded bytes."""
        self.data = data


class Recorder:
    """Callable that records every call (and optionally the content of a file argument)."""

    def __init__(self, return_value: Any = None, read_file: bool = False) -> None:
        """Create an empty recorder."""
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.file_contents: list[bytes] = []
        self.return_value = return_value
        self.side_effect: Exception | None = None
        self.read_file = read_file

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        """Record the call and return the configured value."""
        self.calls.append((args, kwargs))
        if self.side_effect is not None:
            raise self.side_effect
        if self.read_file:
            with open(args[0], "rb") as file_object:
                self.file_contents.append(file_object.read())
        return self.return_value


def install_raw_data_shim(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give ``raw_data=True`` responses a urllib3-like ``.data`` attribute (the mock serves a BytesIO)."""
    original_get = requests.get

    def get(*args: Any, **kwargs: Any) -> Any:
        response = original_get(*args, **kwargs)
        if isinstance(getattr(response, "raw", None), io.BytesIO):
            response.raw = RawBody(response.raw.getvalue())
        return response

    monkeypatch.setattr(requests, "get", get)


def reset_vmray_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Restore the class-level VMRayConfig defaults that actions mutate, after each test."""
    for name in ("SELECTED_IOC_VERDICTS", "SELECTED_IOC_TYPES", "SELECTED_VERDICTS"):
        monkeypatch.setattr(VMRayConfig, name, list(getattr(VMRayConfig, name)))
    monkeypatch.setattr(VMRayConfig, "MIN_VTI_SCORE", VMRayConfig.MIN_VTI_SCORE)


def record_siemplify_calls(
    monkeypatch: pytest.MonkeyPatch,
    read_attachment_files: bool = False,
) -> types.SimpleNamespace:
    """Replace the SDK methods that would hit the platform with recorders."""
    recorders = types.SimpleNamespace(
        create_case_insight=Recorder(),
        add_attachment=Recorder(return_value=1, read_file=read_attachment_files),
        result_add_attachment=Recorder(),
        result_add_link=Recorder(),
    )
    # The SDK ships each module twice (``soar_sdk.X`` and the flat ``X`` it imports internally): patch both.
    for module_prefix in ("soar_sdk.", ""):
        action_cls = importlib.import_module(f"{module_prefix}SiemplifyAction").SiemplifyAction
        result_cls = importlib.import_module(f"{module_prefix}ScriptResult").ScriptResult
        monkeypatch.setattr(action_cls, "create_case_insight", recorders.create_case_insight)
        monkeypatch.setattr(action_cls, "add_attachment", recorders.add_attachment)
        monkeypatch.setattr(result_cls, "add_attachment", recorders.result_add_attachment)
        monkeypatch.setattr(result_cls, "add_link", recorders.result_add_link)
    return recorders


def zip_bytes(files: dict[str, bytes]) -> bytes:
    """Build an in-memory zip archive from a name -> content mapping."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class _HtmlValues(HTMLParser):
    """Collect every text node and every attribute value of an HTML document."""

    def __init__(self) -> None:
        super().__init__()
        self.values: set[str] = set()

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.values.add(data.strip())

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.values.update(value for _name, value in attrs if value)


def html_values(content: str) -> set[str]:
    """Return the exact text nodes and attribute values (such as link targets) of an HTML string.

    Asserting membership in this set checks a whole value, unlike a substring check on the raw HTML, which would
    also match the value anywhere inside a longer URL or text.
    """
    parser = _HtmlValues()
    parser.feed(content)
    return parser.values


def _run_with_argv(main: Callable[[], None], first_run: bool) -> None:
    """Run an action's ``main`` with the argv the platform passes (``argv[2]`` is the first-run flag)."""
    original_argv = sys.argv
    sys.argv = ["action.py", "main", str(first_run)]
    try:
        main()
    finally:
        sys.argv = original_argv


def run_as_first_run(main: Callable[[], None]) -> None:
    """Run an action's ``main`` as the first (submit) run of an async action."""
    _run_with_argv(main, first_run=True)


def run_as_continuation(main: Callable[[], None]) -> None:
    """Run an action's ``main`` as an async continuation (poll) run."""
    _run_with_argv(main, first_run=False)
