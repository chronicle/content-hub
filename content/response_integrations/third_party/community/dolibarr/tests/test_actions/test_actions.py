from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from dolibarr.actions.search_events import SearchEvents

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from dolibarr.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "87600", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_events_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        [
            {
                "id": "3",
                "entity": "1",
                "code": "AC_COMPANY_RIB_CREATE",
                "label": "Record created",
                "note_private": "Record created",
                "datec": 1796119260,
                "authorid": "1",
                "socid": "1",
                "elementid": "1",
                "elementtype": "societe_rib",
                "ip": None,
            }
        ]
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchEvents, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 events")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/index.php/agendaevents" for r in requests)


def test_search_events_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchEvents, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
