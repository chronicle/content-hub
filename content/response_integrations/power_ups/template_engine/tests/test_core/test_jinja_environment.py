# Copyright 2026 Google LLC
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
import types
from inspect import getmembers

import pytest
from jinja2.exceptions import SecurityError, UndefinedError
from jinja2.sandbox import SandboxedEnvironment

from ...core import JinjaFilters, jinja_environment
from ...core.jinja_environment import CUSTOM_FILTERS_MODULE, build_jinja_environment

UNSAFE_TEMPLATES: tuple[str, ...] = (
    "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
    "{{ ''.__class__.__mro__[1].__subclasses__() }}",
    "{{ namespace.__init__.__globals__ }}",
    "{{ joiner.__init__.__globals__ }}",
)
UNSAFE_LEAF_TEMPLATES: tuple[str, ...] = (
    "{{ self._TemplateReference__context }}",
    "{{ '{0.__class__}'.format(1) }}",
    "{{ cycler.__init__ }}",
    "{{ '{0.__class__}'|attr('format')(1) }}",
    "{{ '{x.__class__}'|attr('format_map')({'x': 1}) }}",
)
UNSAFE_ATTR_FORMAT_TEMPLATES: tuple[str, ...] = (
    "{{ '{0.__init__.__globals__}'|attr('format')(cycler) }}",
    "{{ '{x.__init__.__globals__}'|attr('format_map')({'x': cycler}) }}",
)
UNSAFE_FILTER_JSON_TEMPLATES: tuple[str, ...] = (
    "{{ {'s': self} | filter_json('s._TemplateReference__context') }}",
    "{{ {'s': self} | filter_json('s._TemplateReference__context.environment') }}",
    "{{ {'c': cycler} | filter_json('c.__init__') }}",
    "{{ {'j': joiner} | filter_json('j.sep') }}",
)


def _build_custom_filters_module() -> types.ModuleType:
    """Build a fake custom filters module with public, private and imported functions.

    Returns:
        A module that defines a public `shout` filter, a private helper and
        re-exports a function imported from another module.
    """
    module = types.ModuleType(CUSTOM_FILTERS_MODULE)

    def shout(value: str) -> str:
        return f"{value}!"

    def _helper(value: str) -> str:
        return value

    for func in (shout, _helper):
        func.__module__ = CUSTOM_FILTERS_MODULE
        setattr(module, func.__name__, func)

    vars(module)["getmembers"] = getmembers
    return module


class FakeLogger:
    """Logger double that records the info and exception messages."""

    def __init__(self) -> None:
        self.messages: list[str] = []
        self.exceptions: list[Exception] = []

    def info(self, message: str) -> None:
        """Record an info message.

        Args:
            message: The logged message.
        """
        self.messages.append(message)

    def exception(self, message: Exception) -> None:
        """Record an exception message.

        Args:
            message: The logged exception.
        """
        self.exceptions.append(message)


@pytest.fixture(name="logger")
def fixture_logger() -> FakeLogger:
    """Provide a fresh logger double.

    Returns:
        A logger double without recorded messages.
    """
    return FakeLogger()


@pytest.fixture(name="no_custom_filters")
def fixture_no_custom_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the custom filters module unavailable."""
    monkeypatch.setitem(sys.modules, CUSTOM_FILTERS_MODULE, None)


@pytest.mark.usefixtures("no_custom_filters")
def test_build_returns_sandboxed_environment(logger: FakeLogger) -> None:
    """The factory returns a sandboxed environment."""
    environment = build_jinja_environment(logger)

    assert isinstance(environment, SandboxedEnvironment)


@pytest.mark.usefixtures("no_custom_filters")
@pytest.mark.parametrize("source", UNSAFE_TEMPLATES)
def test_unsafe_templates_are_blocked(logger: FakeLogger, source: str) -> None:
    """Templates that reach Python internals raise a security error."""
    template = build_jinja_environment(logger).from_string(source)

    with pytest.raises(SecurityError):
        template.render()


@pytest.mark.usefixtures("no_custom_filters")
def test_lipsum_global_is_removed(logger: FakeLogger) -> None:
    """The lipsum global is removed, so its sandbox escape gadget is undefined."""
    environment = build_jinja_environment(logger)
    template = environment.from_string(
        "{{ lipsum.__globals__['os'].popen('id').read() }}",
    )

    assert "lipsum" not in environment.globals
    with pytest.raises(UndefinedError):
        template.render()


@pytest.mark.usefixtures("no_custom_filters")
@pytest.mark.parametrize("source", UNSAFE_LEAF_TEMPLATES)
def test_unsafe_attributes_render_empty(logger: FakeLogger, source: str) -> None:
    """Unsafe attributes at the end of an expression render as empty text."""
    template = build_jinja_environment(logger).from_string(source)

    assert template.render() == ""


@pytest.mark.usefixtures("no_custom_filters")
def test_do_and_loop_controls_extensions_work(logger: FakeLogger) -> None:
    """The do and loop controls extensions keep working in the sandbox."""
    source = (
        "{% set items = [] %}"
        "{% for value in values %}"
        "{% if value > 2 %}{% break %}{% endif %}"
        "{% do items.append(value) %}"
        "{% endfor %}"
        "{{ items | join(',') }}"
    )
    template = build_jinja_environment(logger).from_string(source)

    assert template.render(values=[1, 2, 3, 4]) == "1,2"


@pytest.mark.usefixtures("no_custom_filters")
def test_builtin_filters_are_registered(logger: FakeLogger) -> None:
    """The integration filters are available in templates."""
    template = build_jinja_environment(logger).from_string(
        "{{ value | regex_replace('[0-9]+', 'N') }}",
    )

    assert template.render(value="host-42") == "host-N"


@pytest.mark.usefixtures("no_custom_filters")
def test_input_values_are_autoescaped(logger: FakeLogger) -> None:
    """HTML in the input values is escaped."""
    template = build_jinja_environment(logger).from_string("{{ value }}")

    assert template.render(value="<b>") == "&lt;b&gt;"


def test_custom_filters_are_registered(
    logger: FakeLogger,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Functions from the custom filters module are registered as filters."""
    module = _build_custom_filters_module()
    monkeypatch.setitem(sys.modules, CUSTOM_FILTERS_MODULE, module)

    template = build_jinja_environment(logger).from_string("{{ 'hi' | shout }}")

    assert template.render() == "hi!"
    assert not logger.messages


@pytest.mark.usefixtures("no_custom_filters")
def test_missing_custom_filters_are_logged(logger: FakeLogger) -> None:
    """A missing custom filters module is logged and ignored."""
    build_jinja_environment(logger)

    assert logger.messages[0].startswith("Unable to load CustomFilters: ")
    assert not logger.exceptions


@pytest.mark.parametrize(
    "error",
    [ModuleNotFoundError("missing", name="requests"), SyntaxError("bad")],
)
def test_broken_custom_filters_are_logged_with_traceback(
    logger: FakeLogger,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
) -> None:
    """Errors inside the custom filters module are logged as exceptions."""

    def raise_error(_name: str) -> None:
        raise error

    monkeypatch.setattr(jinja_environment.importlib, "import_module", raise_error)

    environment = build_jinja_environment(logger)

    assert logger.exceptions == [error]
    assert not logger.messages
    assert "regex_replace" in environment.filters


def test_filter_json_keeps_requested_keys() -> None:
    """The filter_json filter keeps only the requested key paths."""
    data = {"a": {"b": 1, "c": 2}, "d": 3}

    assert JinjaFilters.filter_json(data, "a.b,d") == {"a": {"b": 1}, "d": 3}


def test_set_creates_nested_fields() -> None:
    """Setting a nested key path creates and stores the intermediate fields."""
    result = JinjaFilters.DotAccessibleDict().set("a.b.c", 1).set("a.d", 2)

    assert result.to_dict() == {"a": {"b": {"c": 1}, "d": 2}}


@pytest.mark.parametrize(
    "key_path",
    ["get", "get.__globals__", "__init__.__globals__", "filter.__func__"],
)
def test_filter_json_rejects_non_data_paths(key_path: str) -> None:
    """Key paths that point to methods or internals are rejected."""
    with pytest.raises(AttributeError):
        JinjaFilters.filter_json({"a": 1}, key_path)


@pytest.mark.usefixtures("no_custom_filters")
def test_filter_json_in_template_cannot_reach_globals(logger: FakeLogger) -> None:
    """The filter_json filter cannot be used to escape the sandbox."""
    template = build_jinja_environment(logger).from_string(
        "{{ data | filter_json('get.__globals__') }}",
    )

    with pytest.raises(AttributeError):
        template.render(data={"a": 1})


@pytest.mark.usefixtures("no_custom_filters")
@pytest.mark.parametrize("source", UNSAFE_ATTR_FORMAT_TEMPLATES)
def test_attr_format_bypass_is_blocked(logger: FakeLogger, source: str) -> None:
    """The attr filter cannot reach str.format internals (CVE-2025-27516)."""
    template = build_jinja_environment(logger).from_string(source)

    with pytest.raises(SecurityError):
        template.render()


@pytest.mark.usefixtures("no_custom_filters")
@pytest.mark.parametrize("source", UNSAFE_FILTER_JSON_TEMPLATES)
def test_filter_json_cannot_traverse_non_dict_objects(
    logger: FakeLogger,
    source: str,
) -> None:
    """The filter_json filter cannot read attributes of non-dict objects."""
    template = build_jinja_environment(logger).from_string(source)

    with pytest.raises(AttributeError):
        template.render()


def test_filter_json_reads_plain_nested_dicts() -> None:
    """Plain dict values stored in a DotAccessibleDict are readable by key."""
    data = JinjaFilters.DotAccessibleDict().set("a", {"b": {"c": 1}})

    assert data.get("a.b.c") == 1


def test_set_replaces_non_dict_value_with_nested_fields() -> None:
    """Setting a nested key path over a plain value replaces it."""
    result = JinjaFilters.DotAccessibleDict().set("a", 1).set("a.b", 2)

    assert result.to_dict() == {"a": {"b": 2}}


@pytest.mark.usefixtures("no_custom_filters")
def test_only_public_module_functions_are_registered(logger: FakeLogger) -> None:
    """Private helpers and imported functions are not registered as filters."""
    environment = build_jinja_environment(logger)

    assert "regex_replace" in environment.filters
    assert "_get_regex_flags" not in environment.filters
    assert "_get_field" not in environment.filters
    assert "convert" not in environment.filters


def test_custom_filters_skip_private_and_imported_functions(
    logger: FakeLogger,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only public functions defined in the custom filters module are registered."""
    monkeypatch.setitem(
        sys.modules,
        CUSTOM_FILTERS_MODULE,
        _build_custom_filters_module(),
    )

    environment = build_jinja_environment(logger)

    assert "shout" in environment.filters
    assert "_helper" not in environment.filters
    assert "getmembers" not in environment.filters
