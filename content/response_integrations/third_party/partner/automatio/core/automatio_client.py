"""Client for the Automatio API."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import requests
from TIPCommon.base.utils import CreateSession

from .constants import (
    MAX_IMAGE_BYTES,
    REQUEST_TIMEOUT_SECONDS,
    TOOL_TIMEOUT_SECONDS,
    USER_AGENT,
)
from .exceptions import AutomatioAuthError, AutomatioError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

HTTP_UNAUTHORIZED = 401


class AutomatioClient:
    """Calls the Automatio API with the key in a header."""

    def __init__(self, api_root: str, api_key: str, *, verify_ssl: bool = True) -> None:
        self._api_url = f"{api_root.strip().rstrip('/')}/api/v1"
        self._verify_ssl = verify_ssl
        self._session: requests.Session = CreateSession.create_session()
        self._session.verify = verify_ssl
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }

    def test_connectivity(self) -> None:
        """Read the key's own record. It costs no credits."""
        self._call("GET", "me")

    def search_web(self, query: str, country: str | None = None, language: str | None = None) -> SingleJson:
        """Search the web and return the result list."""
        return self._tool("web_search", {"query": query, "country": country, "language": language})

    def read_page(self, url: str) -> SingleJson:
        """Load a page on Automatio's servers and return its text."""
        return self._tool("web_read_url", {"url": url})

    def capture_page(self, url: str, device: str, *, full_page: bool) -> SingleJson:
        """Load a page on Automatio's servers and return the address of its picture."""
        return self._tool("web_screenshot", {"url": url, "device": device, "fullPage": full_page})

    def download_image(self, url: str) -> bytes:
        """Fetch a picture from public storage. The request goes out without the API key."""
        image = bytearray()
        try:
            with requests.get(
                url,
                headers={"User-Agent": USER_AGENT},
                timeout=REQUEST_TIMEOUT_SECONDS,
                verify=self._verify_ssl,
                stream=True,
            ) as response:
                response.raise_for_status()
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    image.extend(chunk)
                    if len(image) > MAX_IMAGE_BYTES:
                        msg = f"The screenshot is larger than {MAX_IMAGE_BYTES // 1024 // 1024} MB."
                        raise AutomatioError(msg)
        except requests.RequestException as e:
            msg = "The screenshot was made but could not be downloaded."
            raise AutomatioError(msg) from e
        return bytes(image)

    def start_task(self, goal: str, model: str | None = None, conversation_id: str | None = None) -> SingleJson:
        """Start an agent task and return its first state."""
        body = {
            "goal": goal,
            "model": model,
            "conversationId": conversation_id,
            # Automatio starts one task per key, however often the network repeats the request.
            "idempotencyKey": str(uuid.uuid4()),
        }
        return _checked_task(self._call("POST", "agent", body))

    def get_task(self, task_id: str) -> SingleJson:
        """Read the state of a task and, once it has ended, its answer."""
        return _checked_task(self._call("GET", f"agent/{task_id}"))

    def _tool(self, name: str, body: SingleJson) -> SingleJson:
        answer = self._call("POST", f"tools/{name}", body, timeout=TOOL_TIMEOUT_SECONDS)
        data = answer.get("data")
        if answer.get("success") is not True or not isinstance(data, dict):
            msg = f"Automatio could not finish the request: {_error_text(answer) or 'no reason was given'}"
            raise AutomatioError(msg)
        return data

    def _call(
        self,
        method: str,
        path: str,
        body: SingleJson | None = None,
        timeout: int = REQUEST_TIMEOUT_SECONDS,
    ) -> SingleJson:
        json_body = {key: value for key, value in body.items() if value is not None} if body is not None else None
        try:
            response = self._session.request(
                method, f"{self._api_url}/{path}", json=json_body, headers=self._headers, timeout=timeout
            )
        except requests.Timeout as e:
            msg = f"Automatio did not answer within {timeout} seconds."
            raise AutomatioError(msg) from e
        except requests.RequestException as e:
            msg = f"Automatio could not be reached: {type(e).__name__}"
            raise AutomatioError(msg) from e
        return _read_answer(response)


def _checked_task(task: SingleJson) -> SingleJson:
    """Refuse a task record without the two fields every action relies on."""
    missing = [key for key in ("jobId", "status") if not task.get(key)]
    if missing:
        msg = f"Automatio returned a task without {' and '.join(missing)}."
        raise AutomatioError(msg)
    return task


def _read_answer(response: requests.Response) -> SingleJson:
    try:
        answer = response.json()
    except ValueError:
        answer = None
    status = response.status_code
    if status == HTTP_UNAUTHORIZED:
        msg = "Automatio rejected the API key. Check the key in the integration's configuration."
        raise AutomatioAuthError(msg)
    if status >= requests.codes.bad_request:
        msg = f"Automatio API error {status}: {_error_text(answer) or 'no reason was given'}"
        raise AutomatioError(msg)
    if not isinstance(answer, dict):
        msg = "The Automatio API returned a response that is not a JSON object."
        raise AutomatioError(msg)
    return answer


def _error_text(body: object) -> str:
    """Return the API's own reason and, where it names one, what fixes it."""
    if not isinstance(body, dict):
        return ""
    error = body.get("error")
    if isinstance(error, dict):
        error = error.get("message")
    remedy = body.get("remedy")
    action = remedy.get("action") if isinstance(remedy, dict) else None
    return " ".join(dict.fromkeys(str(part) for part in (error, action) if part))
