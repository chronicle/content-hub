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

"""Factory for the Jinja environment used by the TemplateEngine actions."""

from __future__ import annotations

import importlib
from inspect import getmembers, isfunction
from typing import TYPE_CHECKING

from jinja2.sandbox import SandboxedEnvironment

from . import JinjaFilters

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType

    from soar_sdk.SiemplifyLogger import SiemplifyLogger


CUSTOM_FILTERS_MODULE: str = "CustomFilters"
JINJA_EXTENSIONS: tuple[str, ...] = (
    "jinja2.ext.do",
    "jinja2.ext.loopcontrols",
)
DISALLOWED_GLOBALS: tuple[str, ...] = ("lipsum",)


def build_jinja_environment(logger: SiemplifyLogger) -> SandboxedEnvironment:
    """Build a sandboxed Jinja environment with the integration filters.

    The sandbox blocks access to private and dunder attributes and to unsafe
    callables, so templates supplied by users cannot execute arbitrary code.

    Args:
        logger: The logger used to report custom filter loading issues.

    Returns:
        A sandboxed environment with the built-in and custom filters.
    """
    environment = SandboxedEnvironment(
        autoescape=True,
        extensions=list(JINJA_EXTENSIONS),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    for global_name in DISALLOWED_GLOBALS:
        environment.globals.pop(global_name, None)

    environment.filters.update(_get_module_functions(JinjaFilters))
    environment.filters.update(_load_custom_filters(logger))

    return environment


def _load_custom_filters(logger: SiemplifyLogger) -> dict[str, Callable[..., object]]:
    """Load the optional user-defined filters module.

    Args:
        logger: The logger used to report a missing or broken module.

    Returns:
        A mapping of custom filter names to functions, or an empty mapping
        when the module cannot be imported.
    """
    try:
        module = importlib.import_module(CUSTOM_FILTERS_MODULE)

    except Exception as e:
        if _is_custom_filters_missing(e):
            logger.info(f"Unable to load {CUSTOM_FILTERS_MODULE}: {e}")
        else:
            logger.exception(e)
        return {}

    return _get_module_functions(module)


def _is_custom_filters_missing(error: Exception) -> bool:
    """Check whether an import error means the custom filters module is absent.

    Args:
        error: The error raised while importing the custom filters module.

    Returns:
        True if the module itself was not found, False for any other error,
        such as a syntax error or a missing dependency inside the module.
    """
    if not isinstance(error, ModuleNotFoundError):
        return False

    return error.name == CUSTOM_FILTERS_MODULE


def _get_module_functions(module: ModuleType) -> dict[str, Callable[..., object]]:
    """Collect public functions defined in a module, keyed by name.

    Private helpers and functions imported from other modules are skipped,
    so they are not exposed to templates as filters.

    Args:
        module: The module to collect the functions from.

    Returns:
        A mapping of function names to function objects.
    """
    return {
        name: func
        for name, func in getmembers(module, isfunction)
        if not name.startswith("_") and func.__module__ == module.__name__
    }
