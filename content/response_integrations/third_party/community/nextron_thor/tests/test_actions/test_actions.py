from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing.platform.script_output import MockActionOutput
from integration_testing.request import MockRequest
from TIPCommon.base.action import ExecutionState

from ...actions import search_scans
from ..core.product import NextronThor
from ..core.session import NextronThorSession

if TYPE_CHECKING:
    from collections.abc import Callable

PARAMETERS = {"Hours Back": "87600", "Max Results To Return": "50"}


def _requests(session: NextronThorSession) -> list[MockRequest]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_scans_retries_and_reads_all_pages(
    run: Callable[..., None], script_session: NextronThorSession, action_output: MockActionOutput, product: NextronThor
) -> None:
    product.add_answer({}, status=429)
    product.add_answer({
        "data": [
            {
                "id": "9bd91102-398c-4a19-986a-e664411d5ba1",
                "campaign_id": "2b054111-bad7-4bac-a14e-8fa8a88f1111",
                "last_launcher_update": 1796119200,
                "status": "successful",
                "hostname": "host1.example.com",
                "os": "linux",
                "os_version": "Ubuntu 22.04.5 LTS",
                "log_levels": {"alerts": 2, "warnings": 1, "notices": 47, "infos": 708, "errors": 0},
                "runtime": 592,
                "thor_version": "10.7.24",
            }
        ]
    })
    run(search_scans, PARAMETERS)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.output_message.startswith("Found 1 scans")
    assert len(action_output.results.json_output.json_result) == 1
    requests = _requests(script_session)
    assert len(requests) == 2
    assert all(r.url.path == "/v1/scan/search" for r in requests)


def test_search_scans_refuses_a_wrong_period(run: Callable[..., None], action_output: MockActionOutput) -> None:
    run(search_scans, PARAMETERS | {"Hours Back": "0"})
    assert action_output.results.execution_state == ExecutionState.FAILED
