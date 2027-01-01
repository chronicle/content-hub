from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from automatio.actions import capture_web_page, read_web_page, search_web
from automatio.tests.common import CONFIG_PATH
from automatio.tests.core.product import IMAGE, IMAGE_URL

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput

    from automatio.tests.core.product import Automatio
    from automatio.tests.core.session import AutomatioSession

ROWS = [
    {
        "title": "Reserved Domains",
        "url": "https://www.iana.org/domains/reserved",
        "description": "A, b",
        "content": "",
    },
    {
        "title": "Example Domains",
        "url": "https://www.iana.org/help/example-domains",
        "date": "Sep 27, 2026",
    },
]


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={
        "Query": " example domains ",
        "Country": "US",
        "Max Results To Return": "1",
    },
)
def test_search_returns_as_many_rows_as_asked(
    action_output: MockActionOutput,
    automatio: Automatio,
    script_session: AutomatioSession,
) -> None:
    automatio.search_results = ROWS

    search_web.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert action_output.results.json_output.json_result == {
        "query": "example domains",
        "results": [
            {
                "title": "Reserved Domains",
                "url": "https://www.iana.org/domains/reserved",
                "description": "A, b",
                "date": None,
            }
        ],
    }
    assert script_session.bodies("/api/v1/tools/web_search") == [{"query": "example domains", "country": "US"}]


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"Query": "nothing", "Max Results To Return": "10"},
)
def test_search_without_results(action_output: MockActionOutput) -> None:
    search_web.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert 'No web results were found for "nothing".' in action_output.results.output_message


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"Query": "x", "Max Results To Return": "0"},
)
def test_search_refuses_a_limit_of_zero(action_output: MockActionOutput, script_session: AutomatioSession) -> None:
    search_web.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert not script_session.request_history


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"URL": "hxxps://example[.]com/a"},
)
def test_read_accepts_a_defanged_address(
    action_output: MockActionOutput,
    automatio: Automatio,
    script_session: AutomatioSession,
) -> None:
    automatio.page = {
        "url": "https://example.com/a",
        "title": "Example",
        "content": "Text <b>of</b> the page",
    }

    read_web_page.main()

    assert action_output.results.result_value is True
    assert action_output.results.json_output.json_result["content"] == "Text <b>of</b> the page"
    assert "Text" not in action_output.results.output_message
    assert script_session.bodies("/api/v1/tools/web_read_url") == [{"url": "https://example.com/a"}]


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"URL": "file:///etc/passwd"})
def test_read_refuses_other_addresses(action_output: MockActionOutput, script_session: AutomatioSession) -> None:
    read_web_page.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "is not a web address" in action_output.results.output_message
    assert not script_session.request_history


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"URL": "https://example.com"})
def test_read_shows_the_reason_of_a_failure(action_output: MockActionOutput, automatio: Automatio) -> None:
    automatio.tool_error = {"message": "The page did not load."}

    read_web_page.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "The page did not load." in action_output.results.output_message


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"URL": "https://example.com", "Device": "mobile", "Full Page": "true"},
)
def test_capture_attaches_the_picture(
    action_output: MockActionOutput,
    automatio: Automatio,
    script_session: AutomatioSession,
    image_requests: list[dict[str, Any]],
) -> None:
    automatio.page = {"url": "https://example.com/", "title": "Example"}

    capture_web_page.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert script_session.bodies("/api/v1/tools/web_screenshot") == [
        {"url": "https://example.com", "device": "mobile", "fullPage": True}
    ]
    [request] = image_requests
    assert request["url"] == IMAGE_URL
    assert "Authorization" not in request["headers"]
    assert action_output.results.json_output.json_result["screenshot_url"] == IMAGE_URL
    assert base64.b64encode(IMAGE).decode() in action_output.get_out_io().getvalue()


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"URL": "https://example.com", "Device": "watch"},
)
def test_capture_refuses_an_unknown_device(action_output: MockActionOutput, script_session: AutomatioSession) -> None:
    capture_web_page.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert not script_session.request_history
