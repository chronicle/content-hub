# Copyright 2025 Google LLC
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

import dataclasses

import pytest

from ..core.constants import SORT_BY_CREATION_TIME, SORT_BY_DETECTION_TIME
from ..core.ToolsCommon import sort_alerts, validate_sort_by


@dataclasses.dataclass(slots=True)
class _FakeAlert:
    identifier: str
    creation_time: int | None
    detected_time: int | None


def test_validate_sort_by_accepts_valid_and_default_values() -> None:
    assert validate_sort_by(None) == SORT_BY_CREATION_TIME
    assert validate_sort_by("") == SORT_BY_CREATION_TIME
    assert validate_sort_by("   ") == SORT_BY_CREATION_TIME
    assert validate_sort_by("Creation Time") == SORT_BY_CREATION_TIME
    assert validate_sort_by("creation time") == SORT_BY_CREATION_TIME
    assert validate_sort_by("Detection Time") == SORT_BY_DETECTION_TIME
    assert validate_sort_by("  detection time  ") == SORT_BY_DETECTION_TIME


def test_validate_sort_by_rejects_unknown_value() -> None:
    with pytest.raises(ValueError, match="Invalid 'Sort By' value"):
        validate_sort_by("Modification Time")


def test_sort_alerts_by_creation_time_with_secondary_and_identifier_tie_breakers() -> None:
    alert_a = _FakeAlert("alert_a", creation_time=100, detected_time=200)
    alert_b = _FakeAlert("alert_b", creation_time=100, detected_time=100)
    alert_c = _FakeAlert("alert_c", creation_time=100, detected_time=100)
    alert_d = _FakeAlert("alert_d", creation_time=200, detected_time=50)

    original = [alert_d, alert_c, alert_a, alert_b]
    result = sort_alerts(original, sort_by=SORT_BY_CREATION_TIME)

    assert [a.identifier for a in result] == [
        "alert_b",
        "alert_c",
        "alert_a",
        "alert_d",
    ]
    # Verify input list is not mutated
    assert [a.identifier for a in original] == [
        "alert_d",
        "alert_c",
        "alert_a",
        "alert_b",
    ]


def test_sort_alerts_by_detection_time_with_secondary_and_identifier_tie_breakers() -> None:
    alert_a = _FakeAlert("alert_a", creation_time=200, detected_time=100)
    alert_b = _FakeAlert("alert_b", creation_time=100, detected_time=100)
    alert_c = _FakeAlert("alert_c", creation_time=100, detected_time=100)
    alert_d = _FakeAlert("alert_d", creation_time=50, detected_time=200)

    result_forward = sort_alerts([alert_d, alert_c, alert_a, alert_b], sort_by=SORT_BY_DETECTION_TIME)
    result_reverse = sort_alerts([alert_b, alert_a, alert_c, alert_d], sort_by=SORT_BY_DETECTION_TIME)

    expected = ["alert_b", "alert_c", "alert_a", "alert_d"]
    assert [a.identifier for a in result_forward] == expected
    assert [a.identifier for a in result_reverse] == expected


def test_sort_alerts_handles_missing_and_zero_timestamps_safely() -> None:
    alert_zero = _FakeAlert("alert_zero", creation_time=0, detected_time=0)
    alert_valid = _FakeAlert("alert_valid", creation_time=100, detected_time=100)
    alert_missing = _FakeAlert("alert_missing", creation_time=None, detected_time=50)

    result = sort_alerts([alert_missing, alert_valid, alert_zero], sort_by=SORT_BY_CREATION_TIME)
    assert [a.identifier for a in result] == [
        "alert_zero",
        "alert_valid",
        "alert_missing",
    ]
