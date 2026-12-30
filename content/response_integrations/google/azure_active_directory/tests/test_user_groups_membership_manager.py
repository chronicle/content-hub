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
from urllib.parse import quote, urljoin

import pytest
from requests.exceptions import HTTPError

from azure_active_directory.core import AzureADManager as manager_module
from azure_active_directory.core.AzureADManager import (
    AzureADManager,
    GroupMembershipQuery,
)
from azure_active_directory.core.constants import (
    CONSISTENCY_LEVEL_HEADER,
    DEFAULT_REQUEST_TIMEOUT,
    FILTER_LOGIC_CONTAINS,
    MAX_PAGE_SIZE,
    USER_GROUPS_SUMMARY_SELECT_FIELDS,
)
from azure_active_directory.core.exceptions import (
    AzureADNotFoundError,
    AzureADPaginationError,
    AzureADTimeoutError,
)
from azure_active_directory.tests.conftest import CONFIG

CUSTOM_API_ROOT: str = CONFIG["API Root"].rstrip("/") + "/"

USER_IDENTIFIER: str = "user@example.com"
GROUP_ID: str = "group-guid-abcde"


def test_get_user_groups_membership_summary_params_and_headers(
    azure_ad_manager: AzureADManager,
) -> None:
    """Checks summary query uses transitiveMemberOf cast, $select, $top, $count, headers, and timeout."""
    azure_ad_manager.timeout = DEFAULT_REQUEST_TIMEOUT
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "value": [
            {
                "@odata.type": "#microsoft.graph.group",
                "id": GROUP_ID,
                "displayName": "Security Team",
                "description": "SecOps",
                "securityEnabled": True,
            }
        ]
    }
    azure_ad_manager.session.request.return_value = mock_response

    groups = azure_ad_manager.get_user_groups_membership(
        username=USER_IDENTIFIER,
        query=GroupMembershipQuery(
            only_security_enabled_groups=False,
            detailed_groups_information=False,
            limit=25,
        ),
    )

    assert len(groups) == 1
    assert groups[0].id == GROUP_ID
    azure_ad_manager.session.request.assert_called_once()
    call_args, call_kwargs = azure_ad_manager.session.request.call_args
    user_encoded = quote(USER_IDENTIFIER, safe="")
    assert call_args == (
        "GET",
        urljoin(
            CUSTOM_API_ROOT,
            f"v1.0/users/{user_encoded}/transitiveMemberOf/microsoft.graph.group",
        ),
    )
    assert call_kwargs["headers"] == CONSISTENCY_LEVEL_HEADER
    assert call_kwargs["timeout"] == DEFAULT_REQUEST_TIMEOUT
    assert call_kwargs["params"] == {
        "$count": "true",
        "$select": USER_GROUPS_SUMMARY_SELECT_FIELDS,
        "$top": 25,
    }


def test_get_user_groups_membership_detailed_and_security_filter(
    azure_ad_manager: AzureADManager,
) -> None:
    """Checks detailed query omits $select, filters securityEnabled, and uses max page size for client filters."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"value": []}
    azure_ad_manager.session.request.return_value = mock_response

    azure_ad_manager.get_user_groups_membership(
        username=USER_IDENTIFIER,
        query=GroupMembershipQuery(
            only_security_enabled_groups=True,
            detailed_groups_information=True,
            filter_key="name",
            filter_value="Sec",
            filter_logic=FILTER_LOGIC_CONTAINS,
            limit=10,
        ),
    )

    call_kwargs = azure_ad_manager.session.request.call_args.kwargs
    assert call_kwargs["headers"] == CONSISTENCY_LEVEL_HEADER
    assert call_kwargs["params"] == {
        "$count": "true",
        "$filter": "securityEnabled eq true",
        "$top": MAX_PAGE_SIZE,
    }
    assert "$select" not in call_kwargs["params"]


def test_get_user_groups_membership_paginates_with_headers_and_stops_at_limit(
    azure_ad_manager: AzureADManager,
) -> None:
    """Verify pagination preserves headers/timeout on nextLink and stops at limit."""
    azure_ad_manager.timeout = DEFAULT_REQUEST_TIMEOUT
    page_1 = MagicMock()
    page_1.status_code = 200
    page_1.json.return_value = {
        "value": [
            {
                "@odata.type": "#microsoft.graph.group",
                "id": "g-1",
                "displayName": "Admin Group 1",
                "description": "First",
                "securityEnabled": True,
            },
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/page2",
    }
    page_2 = MagicMock()
    page_2.status_code = 200
    page_2.json.return_value = {
        "value": [
            {
                "@odata.type": "#microsoft.graph.group",
                "id": "g-2",
                "displayName": "Admin Group 2",
                "description": "Second",
                "securityEnabled": True,
            },
            {
                "@odata.type": "#microsoft.graph.group",
                "id": "g-3",
                "displayName": "Admin Group 3",
                "description": "Third",
                "securityEnabled": True,
            },
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/page3",
    }
    azure_ad_manager.session.request.side_effect = [page_1, page_2]

    groups = azure_ad_manager.get_user_groups_membership(
        username=USER_IDENTIFIER,
        query=GroupMembershipQuery(
            only_security_enabled_groups=True,
            detailed_groups_information=False,
            filter_key="name",
            filter_value="Admin",
            filter_logic=FILTER_LOGIC_CONTAINS,
            limit=2,
        ),
    )

    assert [g.id for g in groups] == ["g-1", "g-2"]
    # Stopped after page 2 without requesting page 3
    assert azure_ad_manager.session.request.call_count == 2
    second_call_args, second_call_kwargs = azure_ad_manager.session.request.call_args_list[1]
    assert second_call_args == ("GET", "https://graph.microsoft.com/v1.0/page2")
    assert second_call_kwargs["headers"] == CONSISTENCY_LEVEL_HEADER
    assert second_call_kwargs["timeout"] == DEFAULT_REQUEST_TIMEOUT
    # Each page parses response.json() only once
    assert page_1.json.call_count == 1
    assert page_2.json.call_count == 1


def test_get_user_groups_membership_clamps_top_to_max_page_size(
    azure_ad_manager: AzureADManager,
) -> None:
    """Verify $top is capped at Microsoft Graph's 999-item maximum when limit > 999."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"value": []}
    azure_ad_manager.session.request.return_value = mock_response

    azure_ad_manager.get_user_groups_membership(
        username=USER_IDENTIFIER,
        query=GroupMembershipQuery(limit=1500),
    )

    call_kwargs = azure_ad_manager.session.request.call_args.kwargs
    assert call_kwargs["params"]["$top"] == MAX_PAGE_SIZE


def test_get_user_groups_membership_non_positive_limit_makes_no_request(
    azure_ad_manager: AzureADManager,
) -> None:
    """Verify non-positive limit returns empty list without issuing HTTP calls."""
    assert (
        azure_ad_manager.get_user_groups_membership(
            USER_IDENTIFIER, query=GroupMembershipQuery(limit=0)
        )
        == []
    )
    azure_ad_manager.session.request.assert_not_called()


def test_get_user_groups_membership_raises_not_found_on_404(
    azure_ad_manager: AzureADManager,
) -> None:
    """Verify HTTP 404 from transitiveMemberOf raises AzureADNotFoundError with the Graph error."""
    mock_response = MagicMock()
    mock_response.status_code = 404
    mock_response.json.return_value = {
        "error": {"code": "Request_ResourceNotFound", "message": "User not found"}
    }
    mock_response.raise_for_status.side_effect = HTTPError("404 Not Found")
    azure_ad_manager.session.request.return_value = mock_response

    with pytest.raises(AzureADNotFoundError, match="Request_ResourceNotFound"):
        azure_ad_manager.get_user_groups_membership(
            username=USER_IDENTIFIER,
            query=GroupMembershipQuery(limit=10),
        )


def test_get_user_groups_membership_404_with_non_dict_json_raises_not_found(
    azure_ad_manager: AzureADManager,
) -> None:
    """Verify an HTTP 404 whose JSON body is not an object still raises AzureADNotFoundError."""
    mock_response = MagicMock()
    mock_response.status_code = 404
    mock_response.json.return_value = ["unexpected"]
    mock_response.raise_for_status.side_effect = HTTPError("404 Not Found")
    azure_ad_manager.session.request.return_value = mock_response

    with pytest.raises(AzureADNotFoundError, match="unexpected"):
        azure_ad_manager.get_user_groups_membership(
            username=USER_IDENTIFIER,
            query=GroupMembershipQuery(limit=10),
        )


def test_get_user_groups_membership_stops_on_repeated_next_link(
    azure_ad_manager: AzureADManager,
) -> None:
    """Verify pagination raises AzureADPaginationError on repeated nextLink."""
    page_1 = MagicMock()
    page_1.status_code = 200
    page_1.json.return_value = {
        "value": [
            {
                "@odata.type": "#microsoft.graph.group",
                "id": "g-1",
                "displayName": "Group 1",
                "securityEnabled": True,
            }
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/page2",
    }
    page_2 = MagicMock()
    page_2.status_code = 200
    page_2.json.return_value = {
        "value": [
            {
                "@odata.type": "#microsoft.graph.group",
                "id": "g-2",
                "displayName": "Group 2",
                "securityEnabled": True,
            }
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/page2",
    }
    azure_ad_manager.session.request.side_effect = [page_1, page_2]

    with pytest.raises(
        AzureADPaginationError, match="repeated @odata.nextLink"
    ):
        azure_ad_manager.get_user_groups_membership(
            username=USER_IDENTIFIER,
            query=GroupMembershipQuery(limit=10),
        )

    assert azure_ad_manager.session.request.call_count == 2


def test_get_user_groups_membership_stops_at_max_pagination_pages(
    azure_ad_manager: AzureADManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify pagination raises AzureADPaginationError at MAX_PAGINATION_PAGES."""
    monkeypatch.setattr(manager_module, "MAX_PAGINATION_PAGES", 2)

    def _make_page(page_index: int) -> MagicMock:
        page = MagicMock()
        page.status_code = 200
        page.json.return_value = {
            "value": [
                {
                    "@odata.type": "#microsoft.graph.group",
                    "id": f"g-{page_index}",
                    "displayName": f"Group {page_index}",
                    "securityEnabled": True,
                }
            ],
            "@odata.nextLink": f"https://graph.microsoft.com/v1.0/page{page_index + 1}",
        }
        return page

    azure_ad_manager.session.request.side_effect = [
        _make_page(1),
        _make_page(2),
        _make_page(3),
    ]

    with pytest.raises(
        AzureADPaginationError, match="maximum pagination page limit"
    ):
        azure_ad_manager.get_user_groups_membership(
            username=USER_IDENTIFIER,
            query=GroupMembershipQuery(limit=50),
        )

    assert azure_ad_manager.session.request.call_count == 2


def test_get_user_groups_membership_stops_on_execution_deadline(
    azure_ad_manager: AzureADManager,
) -> None:
    """Verify pagination raises AzureADTimeoutError when the execution deadline passes."""
    page_1 = MagicMock()
    page_1.status_code = 200
    page_1.json.return_value = {
        "value": [
            {
                "@odata.type": "#microsoft.graph.group",
                "id": "g-1",
                "displayName": "Group 1",
                "securityEnabled": True,
            }
        ],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/page2",
    }
    azure_ad_manager.session.request.return_value = page_1

    with pytest.raises(
        AzureADTimeoutError, match="Execution deadline reached during pagination"
    ):
        azure_ad_manager.get_user_groups_membership(
            username=USER_IDENTIFIER,
            query=GroupMembershipQuery(limit=50),
            execution_deadline_unix_time_ms=0,
        )

    assert azure_ad_manager.session.request.call_count == 1


def _make_next_link_page(page_index: int, has_next: bool) -> MagicMock:
    page = MagicMock()
    page.status_code = 200
    payload = {
        "value": [
            {
                "id": f"id-{page_index}",
                "displayName": f"Name {page_index}",
                "userPrincipalName": f"user{page_index}@example.com",
            }
        ]
    }
    if has_next:
        payload["@odata.nextLink"] = (
            f"https://graph.microsoft.com/v1.0/page{page_index + 1}"
        )
    page.json.return_value = payload
    return page


@pytest.mark.parametrize(
    ("method_name", "kwargs"),
    [
        (
            "get_list_of_groups",
            {"filter_value": None, "filter_logic": "Equal", "order_by": "ASC"},
        ),
        (
            "get_list_of_users",
            {"filter_field": "All Fields", "filter_value": None, "filter_logic": "Equal"},
        ),
        (
            "get_group_members",
            {
                "filter_key": "Select One",
                "filter_value": None,
                "filter_logic": None,
                "group_id": GROUP_ID,
            },
        ),
    ],
)
def test_directory_listing_methods_are_not_capped_by_max_pagination_pages(
    azure_ad_manager: AzureADManager,
    monkeypatch: pytest.MonkeyPatch,
    method_name: str,
    kwargs: dict[str, str | None],
) -> None:
    """Verify List Groups/Users/Members pagination ignores MAX_PAGINATION_PAGES."""
    monkeypatch.setattr(manager_module, "MAX_PAGINATION_PAGES", 2)
    total_pages = 5
    azure_ad_manager.session.request.side_effect = [
        _make_next_link_page(index, has_next=index < total_pages)
        for index in range(1, total_pages + 1)
    ]

    results = getattr(azure_ad_manager, method_name)(**kwargs)

    assert len(results) == total_pages
    assert azure_ad_manager.session.request.call_count == total_pages
    assert "timeout" not in azure_ad_manager.session.request.call_args.kwargs
