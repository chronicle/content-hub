# Copyright 2026 Google LLC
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

from unittest.mock import MagicMock

import pytest

from ..core import consts
from ..core.aws_guard_duty_ops import FindingsOperationsMixin
from ..core.datamodels import FindingsQuery


class _DummyFindingOps(FindingsOperationsMixin):
    def __init__(self, client: MagicMock) -> None:
        self.client = client
        self.parser = MagicMock()


def _make_ops(finding_ids: list[str] | None = None) -> tuple[_DummyFindingOps, MagicMock]:
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {
            "FindingIds": finding_ids if finding_ids is not None else ["finding-1", "finding-2"],
            "ResponseMetadata": {"HTTPStatusCode": 200},
        }
    ]
    client = MagicMock()
    client.get_paginator.return_value = paginator
    client.get_findings.return_value = {
        "Findings": [],
        "ResponseMetadata": {"HTTPStatusCode": 200},
    }
    return _DummyFindingOps(client=client), paginator


@pytest.mark.parametrize("sort_by", [None, "", "   "])
def test_get_findings_ids_for_detector_omits_sort_criteria_when_empty(sort_by: str | None) -> None:
    """Omits SortCriteria from ListFindings paginate call when Sort By is empty."""
    ops, paginator = _make_ops()

    result = ops.get_findings_ids_for_detector(
        detector_id="det-123",
        sort_by=sort_by,
        order_by=consts.ASC,
        max_results=50,
    )

    assert result == ["finding-1", "finding-2"]
    paginator.paginate.assert_called_once()
    call_kwargs = paginator.paginate.call_args.kwargs
    assert call_kwargs["DetectorId"] == "det-123"
    assert "SortCriteria" not in call_kwargs


@pytest.mark.parametrize(
    ("order_by", "expected_order"),
    [
        (consts.ASC, consts.ASC),
        (consts.DESC, consts.DESC),
        ("", consts.ASC),
    ],
)
def test_get_findings_ids_for_detector_passes_sort_criteria_when_provided(order_by: str, expected_order: str) -> None:
    """Passes SortCriteria when Sort By is provided and defaults OrderBy to ASC."""
    ops, paginator = _make_ops()

    result = ops.get_findings_ids_for_detector(
        detector_id="det-123",
        sort_by="accountId",
        order_by=order_by,
        max_results=50,
    )

    assert result == ["finding-1", "finding-2"]
    call_kwargs = paginator.paginate.call_args.kwargs
    assert call_kwargs["SortCriteria"] == {
        "AttributeName": "accountId",
        "OrderBy": expected_order,
    }


@pytest.mark.parametrize("sort_by", [None, "", "   "])
def test_get_findings_page_defaults_empty_sort_by_to_updated_at(sort_by: str | None) -> None:
    """Falls back to updatedAt in get_findings_page if query.sort_by is empty or whitespace."""
    ops, paginator = _make_ops(finding_ids=[])
    query = FindingsQuery(detector_id="det-123", sort_by=sort_by)

    ops.get_findings_page(query)

    call_kwargs = paginator.paginate.call_args.kwargs
    assert call_kwargs["SortCriteria"] == {
        "AttributeName": "updatedAt",
        "OrderBy": consts.ASC,
    }


@pytest.mark.parametrize("sort_by", [None, "", "   "])
def test_get_findings_by_ids_defaults_empty_sort_by_to_updated_at(sort_by: str | None) -> None:
    """Falls back to updatedAt in get_findings_by_ids if sort_by is empty or whitespace."""
    ops, _ = _make_ops()

    ops.get_findings_by_ids(detector_id="det-123", findings_ids=["finding-1"], sort_by=sort_by)

    ops.client.get_findings.assert_called_once()
    call_kwargs = ops.client.get_findings.call_args.kwargs
    assert call_kwargs["SortCriteria"] == {
        "AttributeName": "updatedAt",
        "OrderBy": consts.ASC,
    }
