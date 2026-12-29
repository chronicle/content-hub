from __future__ import annotations

from typing import TYPE_CHECKING, Any

from TIPCommon.base.action import ExecutionState

from erpnext.actions.search_data_access import SearchDataAccess
from erpnext.actions.search_document_changes import SearchDocumentChanges
from erpnext.actions.search_sign_ins import SearchSignIns

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.base.action import Action

    from erpnext.tests.conftest import ProductSession

PARAMETERS = {"Hours Back": "24", "Max Results To Return": "50"}


def _gets(session: ProductSession) -> list[Any]:
    return [r.request for r in session.request_history if r.request.method.value == "GET"]


def test_search_sign_ins_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "data": [
                {
                    "name": "aubaivmrds",
                    "owner": "Guest",
                    "creation": "2026-12-01 11:01:21.920180",
                    "subject": "Invalid login credentials",
                    "operation": "Login",
                    "status": "Failed",
                    "user": "jane@example.com",
                    "ip_address": "198.51.100.7",
                }
            ]
        },
        {"data": []},
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchSignIns, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 sign-in entries")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/resource/Activity%20Log" for r in requests)


def test_search_sign_ins_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchSignIns, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_document_changes_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "data": [
                {
                    "name": "au8b3sblm1",
                    "owner": "Administrator",
                    "creation": "2026-12-01 11:00:21.600965",
                    "ref_doctype": "Supplier",
                    "docname": "Example Supplies",
                    "data": "{}",
                }
            ]
        },
        {"data": []},
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchDocumentChanges, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 document changes")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/resource/Version" for r in requests)


def test_search_document_changes_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchDocumentChanges, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED


def test_search_data_access_retries_and_reads_all_pages(
    run: Callable[..., Action], session: ProductSession, answers: list[Any]
) -> None:
    pages = [
        {
            "data": [
                {
                    "name": "auklasimnh",
                    "owner": "Administrator",
                    "creation": "2026-12-01 11:00:22.806972",
                    "user": "Administrator",
                    "export_from": "Supplier",
                    "file_type": "CSV",
                }
            ]
        },
        {"data": []},
    ]
    answers.extend([(429, {}), *((200, page) for page in pages)])
    action = run(SearchDataAccess, PARAMETERS)
    assert action.execution_state == ExecutionState.COMPLETED
    assert action.output_message.startswith("Found 1 data access entries")
    assert len(action.json_results) == 1
    requests = _gets(session)
    assert len(requests) == len(pages) + 1
    assert all(r.url.path == "/api/resource/Access%20Log" for r in requests)


def test_search_data_access_refuses_a_wrong_period(run: Callable[..., Action]) -> None:
    action = run(SearchDataAccess, {"Hours Back": "0", "Max Results To Return": "50"})
    assert action.execution_state == ExecutionState.FAILED
