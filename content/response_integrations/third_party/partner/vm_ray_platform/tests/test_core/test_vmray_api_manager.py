# Copyright 2026 VMRay GmbH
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

"""Tests for the child-sample walk of the VMRay manager (depth and cap, not reachable from the action)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest
from vmray.rest_api import VMRayRESTAPIError

from ...core.vmray_api_manager import ChildLimits, VMRay

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


def _relation(child_id: int) -> SingleJson:
    """Build a VMRay sample-to-child relation record."""
    return {
        "relation_child_sample_id": child_id,
        "relation_child_sample_verdict": "malicious",
        "relation_type": "extracted_file",
    }


def _sample(sample_id: int, children: list[int]) -> SingleJson:
    """Build a raw VMRay sample record with the given child relations."""
    return {
        "sample_id": sample_id,
        "sample_filename": f"f{sample_id}",
        "sample_type": "exe",
        "sample_sha256hash": f"h{sample_id}",
        "sample_webif_url": f"https://w/{sample_id}",
        "sample_child_relations": [_relation(child) for child in children],
    }


class _Log:
    """Minimal logger double that records the warnings."""

    def __init__(self) -> None:
        self.warnings: list[str] = []

    def info(self, *_: object) -> None:
        """Ignore info messages."""

    def error(self, *_: object) -> None:
        """Ignore error messages."""

    def warn(self, message: str) -> None:
        """Remember warnings."""
        self.warnings.append(message)


def _manager(samples: dict[int, SingleJson]) -> tuple[VMRay, _Log]:
    """Build a VMRay manager whose sample lookups come from the given records."""
    log = _Log()
    manager = VMRay.__new__(VMRay)
    manager.log = log
    manager.api = SimpleNamespace(call=lambda _method, path: samples[int(path.rsplit("/", 1)[1])])
    manager.get_sample = lambda child_id, sample_id=False: samples.get(int(child_id))  # noqa: ARG005
    return manager, log


TREE = {
    1: _sample(1, [2, 3]),
    2: _sample(2, [4]),
    3: _sample(3, []),
    4: _sample(4, [1, 5]),  # points back at the root: must not be reported again
    5: _sample(5, []),
}


def test_default_limits_return_direct_children_only() -> None:
    """Without limits only depth 1 is walked."""
    manager, _ = _manager(TREE)
    result = manager.get_child_samples("1")
    assert [(c["sample_id"], c["depth"], c["parent_sample_id"]) for c in result] == [(2, 1, 1), (3, 1, 1)]


def test_max_depth_two_follows_nested_children_and_never_reports_the_parent() -> None:
    """A deeper walk adds grandchildren with their parent id and skips cycles back to the root."""
    manager, _ = _manager(TREE)
    result = manager.get_child_samples(1, limits=ChildLimits(max_depth=3))
    assert [(c["sample_id"], c["depth"], c["parent_sample_id"]) for c in result] == [
        (2, 1, 1),
        (3, 1, 1),
        (4, 2, 2),
        (5, 3, 4),
    ]


def test_max_children_caps_the_result_and_logs_a_warning() -> None:
    """The walk stops at the cap and says so."""
    manager, log = _manager(TREE)
    result = manager.get_child_samples(1, limits=ChildLimits(max_depth=3, max_children=2))
    assert [c["sample_id"] for c in result] == [2, 3]
    assert log.warnings
    assert "limit (2)" in log.warnings[0]


def test_without_details_children_carry_only_relation_data() -> None:
    """include_details=False skips the per-child lookup and the detail fields."""
    manager, _ = _manager(TREE)
    result = manager.get_child_samples(1, include_details=False)
    assert all("filename" not in child for child in result)


def test_lookup_failure_returns_none() -> None:
    """An unknown parent makes the walk fail and get_child_samples returns None."""
    manager, _ = _manager({})
    assert manager.get_child_samples(99) is None


def _failing_manager(error: Exception) -> VMRay:
    """Build a VMRay manager whose every API call raises the given error."""
    manager, _log = _manager({})

    def call(*_args: object, **_kwargs: object) -> None:
        """Raise the configured error."""
        raise error

    manager.api = SimpleNamespace(call=call)
    return manager


LOOKUPS = ("get_sample_vtis", "get_sample_mitre_techniques", "get_sample_report")


@pytest.mark.parametrize("lookup", LOOKUPS)
def test_lookup_returns_none_only_when_vmray_answers_not_found(lookup: str) -> None:
    """An HTTP 404 means VMRay has nothing for the sample: the lookup returns None."""
    manager = _failing_manager(VMRayRESTAPIError("Not found", status_code=404))

    assert getattr(manager, lookup)(77) is None


@pytest.mark.parametrize("status_code", [400, 401, 403, 429, 500, 503])
@pytest.mark.parametrize("lookup", LOOKUPS)
def test_lookup_raises_on_any_other_http_error(lookup: str, status_code: int) -> None:
    """Auth, rate-limit and server errors must not look like 'not found': they propagate with VMRay's message."""
    manager = _failing_manager(VMRayRESTAPIError("boom 123", status_code=status_code))

    with pytest.raises(VMRayRESTAPIError, match="boom 123"):
        getattr(manager, lookup)(77)


@pytest.mark.parametrize("lookup", LOOKUPS)
def test_lookup_raises_on_network_errors(lookup: str) -> None:
    """A timeout or connection failure propagates instead of being reported as 'not found'."""
    manager = _failing_manager(TimeoutError("timed out"))

    with pytest.raises(TimeoutError, match="timed out"):
        getattr(manager, lookup)(77)


def test_parse_sample_data_of_an_empty_list_is_empty() -> None:
    """An empty list answer yields no data instead of an IndexError."""
    manager, _ = _manager({})

    assert manager.parse_sample_data([]) == {}


def test_get_sample_with_an_unidentifiable_hash_makes_no_request() -> None:
    """When the hash type can't be determined no request is sent and None comes back with a warning."""
    log = _Log()
    calls: list[str] = []
    manager = VMRay.__new__(VMRay)
    manager.log = log
    manager.api = SimpleNamespace(call=lambda _method, path: calls.append(path))

    assert manager.get_sample("not-a-hash") is None
    assert calls == []
    assert log.warnings


def test_child_details_accept_a_list_answer() -> None:
    """get_sample may answer with a list; the first record supplies the child's details."""
    child: SingleJson = {}

    VMRay._add_child_details(child, [{"sample_filename": "a.exe", "sample_type": "PE"}])

    assert child["filename"] == "a.exe"
    assert child["type"] == "PE"


def test_child_details_of_an_empty_list_are_blank() -> None:
    """An empty list answer leaves the details blank."""
    child: SingleJson = {}

    VMRay._add_child_details(child, [])

    assert child["filename"] is None
