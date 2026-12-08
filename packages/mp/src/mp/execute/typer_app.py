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

import typer

from .sub_commands.action import execute_action
from .sub_commands.inspect import execute_inspect
from .sub_commands.ping import execute_ping
from .sub_commands.suite import execute_suite

execute_app: typer.Typer = typer.Typer(
    name="execute",
    help="Run integration actions and connectivity tests in the SecOps platform (Staging by default).",
)
execute_app.command(
    name="action",
    help=(
        "Run an action of an integration already deployed in Staging (default) or Production against a test "
        "case; nothing is built or uploaded (deploy first with mp push integration). Use --list-cases to see "
        "open test cases and --json for one JSON document on stdout. "
        "Exit codes: 0 success, 1 error, 2 usage error, 3 guardrail or confirmation block, 130 interrupted."
    ),
)(execute_action)
execute_app.command(
    name="ping",
    help=(
        "Run the connectivity test (Ping) of an integration already deployed in Staging (default) or Production "
        "on a configured instance; nothing is built or uploaded. "
        "Exit codes: 0 success, 1 error or failed test, 2 usage error, 3 guardrail or confirmation block, "
        "130 interrupted."
    ),
)(execute_ping)
execute_app.command(
    name="inspect",
    help=(
        "Inspect configured instances, deployed actions, and action parameter schemas (types, defaults, "
        "mandatory flags, DDL options) of an integration deployed in Staging (default) or Production. "
        "Read-only; executes nothing."
    ),
)(execute_inspect)
execute_app.command(
    name="suite",
    help=(
        "Run one or more YAML test/suite files or directories of deployed action and ping tests with "
        "declarative assertions (status, output, debug_output, JSONPath on result_json, no_secret_leaks), "
        "optional filtering, bounded parallelism (--workers 1-5), --fail-fast, and --output-dir artifacts. "
        "Exit codes: 0 all passed, 1 failure, 2 usage error, 3 guardrail block, 130 interrupted."
    ),
)(execute_suite)
