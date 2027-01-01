"""Helpers that turn parameters into requests and API answers into results."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from .constants import RESULT_WITHHELD, STOPPED_EARLY, STOPPED_EARLY_OTHER
from .exceptions import AutomatioParameterError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

ENDED_STATUSES = ("completed", "failed", "cancelled")


def web_url(value: str | None) -> str:
    """Return a full address. A defanged one (hxxp, [.]) is accepted, because suspicious ones often arrive that way."""
    url = (value or "").strip()
    url = re.sub(r"^hxxp", "http", url, flags=re.IGNORECASE)
    url = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", url, flags=re.IGNORECASE).replace("[://]", "://").replace("[:]", ":")
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        hostname = parsed.hostname
    except ValueError:
        hostname = None
    if hostname is None or "." not in hostname or parsed.scheme not in {"http", "https"}:
        msg = f"{value or 'An empty value'} is not a web address, such as https://example.com."
        raise AutomatioParameterError(msg)
    return parsed.geturl()


def search_result(query: str, data: SingleJson, limit: int) -> SingleJson:
    """Return the JSON result of a web search."""
    rows = [row for row in data.get("results") or [] if isinstance(row, dict)]
    return {
        "query": query,
        "results": [{key: row.get(key) for key in ("title", "url", "description", "date")} for row in rows[:limit]],
    }


def task_result(task: SingleJson) -> SingleJson:
    """Return the JSON result of an agent task, whatever its state."""
    return {
        "task_id": task.get("jobId"),
        "status": task.get("status"),
        "answer": task.get("result"),
        "stopped_early": task.get("stoppedEarly"),
        "credits_spent": task.get("creditsSpent"),
        "model": task.get("model"),
    }


def is_waiting(task: SingleJson) -> bool:
    """Tell whether it makes sense to ask again later.

    A question of the agent ends the wait too: nobody can answer it from a playbook, and the task would stand still.
    """
    return task.get("status") not in {*ENDED_STATUSES, "awaiting_input"}


def task_message(task: SingleJson) -> str:
    """Say in words how a task stands."""
    task_id = task.get("jobId")
    status = task.get("status")
    if status == "awaiting_input":
        return (
            f"The agent has a question or needs an approval in task {task_id}. Open the task in Automatio to answer it."
        )
    if status == "completed":
        message = f"Automatio finished task {task_id}."
        if task.get("stoppedEarly"):
            message += f" {STOPPED_EARLY.get(task['stoppedEarly'], STOPPED_EARLY_OTHER)}"
        if task.get("resultWithheld"):
            message += f" {RESULT_WITHHELD}"
        if task.get("result"):
            message += f"\nAnswer:\n{task['result']}"
        return message
    if status == "failed":
        return f"Automatio task {task_id} failed."
    if status == "cancelled":
        return f"Automatio task {task_id} was cancelled."
    return f"Automatio is working on task {task_id}."
