"""What may leave the integration: the access key only to the API Root, and no personal data into the logs."""

from __future__ import annotations

import importlib
import logging
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING

import pytest
from soar_sdk import SiemplifyUtils

from vega.core.exceptions import VegaConnectionException, VegaException
from vega.core.utils import format_user_facing_error
from vega.core.VegaManager import VegaClientConfig, VegaManager

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World


class _Server:
    """A local web server that answers every request the same way and remembers what it was sent."""

    def __init__(self, status: int, headers: SingleJson | None = None) -> None:
        self.requests = received = []

        class Handler(BaseHTTPRequestHandler):
            def _answer(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                received.append((dict(self.headers), body))
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = _answer

            def log_message(self, *_args: object) -> None:
                return

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def server() -> Iterator[Callable[..., _Server]]:
    started = []

    def start(status: int, headers: SingleJson | None = None) -> _Server:
        started.append(_Server(status, headers))
        return started[-1]

    yield start
    for item in started:
        item.close()


def _manager(url: str) -> VegaManager:
    manager = VegaManager(VegaClientConfig("https://api.vega.io", "key-id", "the-secret", requests_per_minute=0))
    # The API Root must be HTTPS; the local servers of this test are not.
    manager.api_root = url
    return manager


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_takes_neither_the_access_key_nor_the_session_to_another_address(
    server: Callable[..., _Server], status: int
) -> None:
    elsewhere = server(200)
    api = server(status, {"Location": f"{elsewhere.url}/collect"})
    login = _manager(api.url)
    with pytest.raises(VegaConnectionException, match="redirect"):
        login.login()
    query = _manager(api.url)
    query._jwt = "session-token"
    with pytest.raises(VegaConnectionException, match="redirect"):
        query.graphql("query { getAlerts { total } }")
    assert len(api.requests) == 2
    assert elsewhere.requests == []


def test_an_error_of_vega_that_repeats_an_email_address_is_shown_without_it() -> None:
    error = VegaException("USER_NOT_FOUND: dana.lee@example.com cannot be assigned")
    assert str(error) == "USER_NOT_FOUND: d***@example.com cannot be assigned"
    assert "dana.lee" not in format_user_facing_error(error)


class _Soar:
    def __init__(self, parameters: SingleJson) -> None:
        self.parameters = parameters
        self.LOGGER = logging.getLogger("vega-action-parameters")

    def extract_action_param(self, param_name: object, **kwargs: object) -> object:
        return SiemplifyUtils.extract_script_param(self, self.parameters, param_name, **kwargs)


@pytest.mark.parametrize(
    ("module", "name", "private", "useful"),
    [
        (
            "Update Incident",
            "UpdateIncident",
            {"Comment": "note-text", "Verdict Reasoning": "reason-text", "Assignee Emails": "dana@example.com"},
            {"Incident IDs": "INC-AB12C", "Verdict": "BENIGN"},
        ),
        (
            "Update Alert",
            "UpdateAlert",
            {"Comment": "note-text", "Verdict Reasoning": "reason-text", "Assignees": "dana@example.com"},
            {"Alert IDs": "signal-1", "Verdict": "BENIGN"},
        ),
        ("Add Case Comment", "AddCaseComment", {"Comment": "note-text"}, {}),
    ],
)
def test_an_action_logs_what_it_works_on_and_not_what_people_wrote(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    module: str,
    name: str,
    private: SingleJson,
    useful: SingleJson,
) -> None:
    action_class = getattr(importlib.import_module(f"vega.actions.{module}"), name)
    action = action_class.__new__(action_class)
    soar = _Soar({**private, **useful})
    monkeypatch.setattr(action_class, "soar_action", property(lambda _self: soar), raising=False)
    with caplog.at_level(logging.INFO):
        action._extract_action_parameters()
    logged = caplog.text
    assert not [value for value in private.values() if value in logged]
    assert not [value for value in useful.values() if value not in logged]


def test_the_job_logs_no_names_titles_or_texts(world: World) -> None:
    incident = world.vega.add_incident("Payroll takeover of Dana", signals=2)
    world.settle()
    case = world.secops.case_of(incident.id)
    world.secops.analyst_assign(case, "u-omar")
    world.secops.analyst_comment(case, "The user confirmed the trip")
    world.cycle(3)
    world.vega.edit(incident, assignees=["dana@example.com"])
    world.cycle(3)
    world.secops.analyst_close(case, "NotMalicious", "Legit action", "Travel approved by HR")
    world.settle()
    logged = "\n".join(text for level in ("info", "warn", "error") for text in world.logger.messages(level))
    assert f"Case {case.id}" in logged
    private = ("Payroll", "omar", "dana", "@example.com", "confirmed the trip", "Travel approved")
    assert not [text for text in private if text.casefold() in logged.casefold()]
