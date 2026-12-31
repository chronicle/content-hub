from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from automatio.core.automatio_client import AutomatioClient
from automatio.core.exceptions import AutomatioError, AutomatioParameterError
from automatio.core.utils import web_url

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from automatio.tests.core.product import Automatio


@pytest.mark.parametrize(
    ("refusal", "message"),
    [
        (
            (
                402,
                {
                    "error": {"message": "Not enough credits."},
                    "remedy": {"action": "Add credits."},
                },
            ),
            "Automatio API error 402: Not enough credits. Add credits.",
        ),
        (
            (429, {"error": "Too many requests."}),
            "Automatio API error 429: Too many requests.",
        ),
        (
            (502, "<html>Bad gateway</html>"),
            "Automatio API error 502: no reason was given",
        ),
        ((200, "<html>Sign in</html>"), "not a JSON object"),
    ],
)
def test_errors_carry_the_reason(automatio: Automatio, refusal: tuple[int, SingleJson | str], message: str) -> None:
    automatio.refusal = refusal

    with pytest.raises(AutomatioError, match=message.replace(".", r"\.")):
        AutomatioClient("https://automatio.ai/", "made-up").test_connectivity()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com/a?b=1", "https://example.com/a?b=1"),
        ("hxxp://example[.]com", "http://example.com"),
        ("https[://]example[.]com", "https://example.com"),
    ],
)
def test_web_url(value: str, expected: str) -> None:
    assert web_url(value) == expected


@pytest.mark.parametrize("value", ["", None, "localhost", "ftp://example.com", "https://[broken", "data:,x"])
def test_web_url_refuses(value: str | None) -> None:
    with pytest.raises(AutomatioParameterError):
        web_url(value)


def test_a_picture_that_is_too_large_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("automatio.core.automatio_client.MAX_IMAGE_BYTES", 4)

    with pytest.raises(AutomatioError, match="larger than"):
        AutomatioClient("https://automatio.ai", "made-up").download_image("https://storage.example.com/1.png")


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"status": "running"}, "without jobId"),
        ({"jobId": "task-1"}, "without status"),
        ({}, "without jobId and status"),
    ],
)
def test_a_task_record_with_a_gap_is_refused(automatio: Automatio, answer: SingleJson, message: str) -> None:
    automatio.refusal = (200, answer)
    client = AutomatioClient("https://automatio.ai", "made-up")

    with pytest.raises(AutomatioError, match=message):
        client.start_task("Find it.")
    with pytest.raises(AutomatioError, match=message):
        client.get_task("task-1")
