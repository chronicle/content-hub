"""Main entry point for the `mp` CLI tool.

This script initializes and runs the Typer application, exposing various
commands for building, checking, configuring, and formatting integration
projects within the marketplace. It imports the sub-applications from
the `build_project`, `check`, `config`, and `format` modules and mounts
them onto the main Typer instance.
"""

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

import atexit
import logging
import sys
from typing import Annotated

import typer

import mp.core.config

from . import describe
from .build_project.typer_app import build_app
from .check.typer_app import check_app
from .config.typer_app import config_app
from .core.logger.setup import setup_logging
from .core.update_checker import UpdateChecker, get_mp_version, print_mp_version
from .describe.regression_test import app as describe_regression_test_app
from .describe.regression_test.accept_typer_app import app as describe_accept_app
from .dev_env.typer_app import dev_env_app, duplicate_app, login_app, pull_app, push_app
from .format.typer_app import format_app
from .pack.typer_app import pack_app
from .run_pre_build_tests.typer_app import test_app
from .self_update.typer_app import self_app
from .validate.typer_app import validate_app

app: typer.Typer = typer.Typer()
logger: logging.Logger = logging.getLogger(__name__)


def main() -> None:
    """Entry point for the `mp` CLI tool, initializing all sub-applications."""
    app.add_typer(build_app, name="build")
    app.add_typer(check_app)
    app.add_typer(config_app, name="config")
    app.add_typer(format_app)
    app.add_typer(test_app)
    app.add_typer(pull_app)
    app.add_typer(push_app)
    app.add_typer(duplicate_app)
    app.add_typer(login_app)
    app.add_typer(validate_app, name="validate")
    app.add_typer(describe.app, name="describe")
    app.add_typer(describe_regression_test_app, name="describe-regression-test")
    app.add_typer(describe_accept_app, name="describe-accept")
    app.add_typer(describe_accept_app, name="accept")
    app.add_typer(pack_app, name="pack")
    app.add_typer(self_app, name="self")
    app.add_typer(dev_env_app, name="dev-env")

    try:
        app()
    except Exception as e:
        if isinstance(e, (typer.Exit, typer.Abort)):
            raise

        try:
            is_verbose: bool = mp.core.config.is_verbose()
        except ValueError:
            is_verbose = False

        if is_verbose:
            logger.exception("An unexpected error occurred.")
        else:
            logger.error("An error occurred: %s", e)  # ruff:ignore[error-instead-of-exception]
            logger.error("Run with --verbose (-v) for a full stack trace.")  # ruff:ignore[error-instead-of-exception]

        sys.exit(1)


@app.callback(invoke_without_command=True)
def global_options(
    *,
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=print_mp_version,
            is_eager=True,
            help="Show the version of the mp tool.",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-v",
            help="Enable verbose output.",
        ),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            "-q",
            help="Disable all output except errors.",
        ),
    ] = False,
) -> None:
    """Set up mp tool and initialize background tasks."""
    mp.core.config.RuntimeParams(quiet=quiet, verbose=verbose).set_in_config()
    setup_logging(verbose=verbose, quiet=quiet)

    checker: UpdateChecker = UpdateChecker()
    checker.start_background_check(get_mp_version())

    atexit.register(checker.print_warning_if_needed)


if __name__ == "__main__":
    main()
