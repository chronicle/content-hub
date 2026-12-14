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

import pytest
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.requests.response import MockResponse
from integration_testing.set_meta import set_metadata
from soar_sdk.SiemplifyDataModel import DomainEntityInfo, EntityTypes
from TIPCommon.base.action import ExecutionState

from splunk.actions import GetHostEvents
from splunk.tests.common import create_error_content, create_notable_event
from splunk.tests.const import CONFIG_PATH
from splunk.tests.core.product import Splunk
from splunk.tests.core.session import SplunkSession

BENIGN_HOST: str = "workstation-01"
TARGET_HOST: str = "target-host"
WINDOWS_DOMAIN_HOST: str = r"CORP\workstation-01"
DEFAULT_LIMIT: str = "5"
DEFAULT_FROM: str = "-24h"
DEFAULT_TO: str = "now"
DEFAULT_HOST_KEY: str = "host"


def _make_entity(
    identifier: str, entity_type: str = EntityTypes.HOSTNAME
) -> DomainEntityInfo:
    return DomainEntityInfo(
        identifier=identifier.upper(),
        creation_time=0,
        modification_time=0,
        case_identifier="1",
        alert_identifier="ALERT_1",
        entity_type=entity_type,
        is_internal=False,
        is_suspicious=False,
        is_artifact=False,
        is_enriched=False,
        is_vulnerable=False,
        is_pivot=False,
        additional_properties={"OriginalIdentifier": identifier},
    )


@pytest.mark.parametrize(
    ("hostname", "index_param", "expected_search"),
    [
        (
            BENIGN_HOST,
            "",
            f'search host="{BENIGN_HOST}" | head {DEFAULT_LIMIT}',
        ),
        (
            BENIGN_HOST,
            "main",
            f'search index="main" | where host="{BENIGN_HOST}" | head {DEFAULT_LIMIT}',
        ),
        (
            f'nonexistent_poc" OR host="{TARGET_HOST}',
            "",
            f'search host="nonexistent_poc\\" OR host=\\"{TARGET_HOST}" | head {DEFAULT_LIMIT}',
        ),
        (
            f'nonexistent_poc" OR host="{TARGET_HOST}',
            "main",
            f'search index="main" | where host="nonexistent_poc\\" OR host=\\"{TARGET_HOST}" | head {DEFAULT_LIMIT}',
        ),
        (
            f'nonexistent_poc\\" OR host=\\"{TARGET_HOST}',
            "main",
            'search index="main" | where '
            f'host="nonexistent_poc\\\\\\" OR host=\\\\\\"{TARGET_HOST}" '
            f"| head {DEFAULT_LIMIT}",
        ),
        (
            "trailing-slash\\",
            "main",
            f'search index="main" | where host="trailing-slash\\\\" | head {DEFAULT_LIMIT}',
        ),
        (
            'x" | makeresults | eval _raw="injected" | eval y="',
            "",
            'search host="x\\" | makeresults | eval _raw=\\"injected\\" | eval y=\\"" '
            f"| head {DEFAULT_LIMIT}",
        ),
        (
            f'x" [| makeresults | eval host="{TARGET_HOST}" | fields host] OR host="y',
            "",
            'search host="x\\" [| makeresults | '
            f'eval host=\\"{TARGET_HOST}\\" | fields host] OR host=\\"y" '
            f"| head {DEFAULT_LIMIT}",
        ),
        (
            'host1\n| makeresults | eval _raw="injected"',
            "main",
            'search index="main" | where '
            'host="host1\\n| makeresults | eval _raw=\\"injected\\"" '
            f"| head {DEFAULT_LIMIT}",
        ),
        (
            BENIGN_HOST,
            "sec_*",
            f'search index="sec_*" | where host="{BENIGN_HOST}" | head {DEFAULT_LIMIT}',
        ),
        (
            BENIGN_HOST,
            'main" OR index="_internal',
            'search index="main\\" OR index=\\"_internal" '
            f'| where host="{BENIGN_HOST}" | head {DEFAULT_LIMIT}',
        ),
        (
            BENIGN_HOST,
            'main\\" | makeresults | eval a="',
            'search index="main\\\\\\" | makeresults | eval a=\\"" '
            f'| where host="{BENIGN_HOST}" | head {DEFAULT_LIMIT}',
        ),
    ],
)
def test_get_host_events_escapes_hostname_entity_in_spl(
    script_session: SplunkSession,
    action_output: MockActionOutput,
    hostname: str,
    index_param: str,
    expected_search: str,
) -> None:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_make_entity(hostname)],
        parameters={
            "Event Per Host Limit": DEFAULT_LIMIT,
            "Results From": DEFAULT_FROM,
            "Results To": DEFAULT_TO,
            "Index": index_param,
            "Host Key": DEFAULT_HOST_KEY,
        },
    )
    def _run() -> None:
        GetHostEvents.main()

    _run()

    assert len(script_session.request_history) == 2
    host_query_data = script_session.request_history[1].request.kwargs["data"]
    assert host_query_data["search"] == expected_search
    assert action_output.results.execution_state == ExecutionState.COMPLETED


def test_get_host_events_preserves_original_identifier_in_json_result(
    splunk: Splunk,
    script_session: SplunkSession,
    action_output: MockActionOutput,
) -> None:
    splunk.add_notable_event(create_notable_event("evt-1"))

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_make_entity(WINDOWS_DOMAIN_HOST)],
        parameters={
            "Event Per Host Limit": DEFAULT_LIMIT,
            "Results From": DEFAULT_FROM,
            "Results To": DEFAULT_TO,
            "Index": "main",
            "Host Key": DEFAULT_HOST_KEY,
        },
    )
    def _run() -> None:
        GetHostEvents.main()

    _run()

    host_query_data = script_session.request_history[1].request.kwargs["data"]
    assert (
        host_query_data["search"]
        == f'search index="main" | where host="CORP\\\\workstation-01" | head {DEFAULT_LIMIT}'
    )
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output is not None
    assert action_output.results.json_output.json_result is not None
    assert (
        action_output.results.json_output.json_result[0]["Entity"]
        == WINDOWS_DOMAIN_HOST
    )


def test_get_host_events_ignores_non_hostname_entities(
    script_session: SplunkSession,
    action_output: MockActionOutput,
) -> None:
    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_make_entity("192.0.2.10", entity_type=EntityTypes.ADDRESS)],
        parameters={
            "Event Per Host Limit": DEFAULT_LIMIT,
            "Results From": DEFAULT_FROM,
            "Results To": DEFAULT_TO,
            "Host Key": DEFAULT_HOST_KEY,
        },
    )
    def _run() -> None:
        GetHostEvents.main()

    _run()

    # Only connectivity check runs; no host event query is issued for non-HOSTNAME entities.
    assert len(script_session.request_history) == 1
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is False


def test_get_host_events_fails_gracefully_on_splunk_bad_request(
    monkeypatch: pytest.MonkeyPatch,
    script_session: SplunkSession,
    action_output: MockActionOutput,
) -> None:
    call_count = 0

    def _post_with_bad_request_on_search(
        url: str, *args: object, **kwargs: object
    ) -> MockResponse:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return MockResponse(content="", status_code=200)
        return MockResponse(
            content=create_error_content("Invalid SPL query syntax"),
            status_code=400,
        )

    monkeypatch.setattr(script_session, "post", _post_with_bad_request_on_search)

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        entities=[_make_entity(BENIGN_HOST)],
        parameters={
            "Event Per Host Limit": DEFAULT_LIMIT,
            "Results From": DEFAULT_FROM,
            "Results To": DEFAULT_TO,
            "Index": "main",
            "Host Key": DEFAULT_HOST_KEY,
        },
    )
    def _run() -> None:
        GetHostEvents.main()

    _run()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert action_output.results.result_value is False
    assert "Error executing action" in action_output.results.output_message
