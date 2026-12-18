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

from unittest import mock

from jira import JIRA

from scc_enterprise.core.JiraApiClient import JiraApiClient
from scc_enterprise.core.JiraManager import JiraManager

SERVER = "https://example.atlassian.net"


def _build_client() -> JiraApiClient:
    """Build a JiraApiClient without contacting a Jira server.

    Returns:
        JiraApiClient: Client with a mocked HTTP session.

    """
    client = JiraApiClient.__new__(JiraApiClient)
    client._options = {"server": f"{SERVER}/"}
    client._session = mock.Mock()
    client._raise_for_status = mock.Mock()
    return client


def test_client_does_not_shadow_jira_enhanced_search_issues() -> None:
    """JIRA.search_issues calls its own enhanced_search_issues on Jira Cloud."""
    assert JiraApiClient.enhanced_search_issues is JIRA.enhanced_search_issues


def test_search_issues_by_jql_v3_builds_request() -> None:
    """The v3 JQL search endpoint is called with token pagination parameters."""
    client = _build_client()
    client._session.get.return_value.json.return_value = {"issues": []}

    result = client.search_issues_by_jql_v3(
        jql_str="project = SCC",
        max_results=10,
        next_page_token="tok",
        fields="summary",
    )

    client._session.get.assert_called_once_with(
        f"{SERVER}/rest/api/3/search/jql",
        params={"jql": "project = SCC", "maxResults": 10, "nextPageToken": "tok", "fields": "summary"},
    )
    assert result == {"issues": []}


def test_search_issues_by_jql_v3_omits_empty_optional_params() -> None:
    """NextPageToken and fields are only sent when provided."""
    client = _build_client()
    client._session.get.return_value.json.return_value = {}

    client.search_issues_by_jql_v3(jql_str="project = SCC")

    _, kwargs = client._session.get.call_args
    assert kwargs["params"] == {"jql": "project = SCC", "maxResults": 50}


def test_fetch_via_cloud_follows_next_page_token() -> None:
    """_fetch_via_cloud keeps requesting pages until nextPageToken is empty."""
    manager = JiraManager.__new__(JiraManager)
    manager.jira = mock.Mock()
    manager.jira.search_issues_by_jql_v3.side_effect = [
        {"issues": [{"key": "SCC-1"}], "nextPageToken": "page-2"},
        {"issues": [{"key": "SCC-2"}]},
    ]
    manager.parser = mock.Mock()
    manager.parser.build_issue_obj_list.side_effect = lambda raw: [issue["key"] for issue in raw]

    issues = list(manager._fetch_via_cloud(query="project = SCC", fields=["summary", "status"]))

    assert issues == ["SCC-1", "SCC-2"]
    assert manager.jira.search_issues_by_jql_v3.call_count == 2
    second_call = manager.jira.search_issues_by_jql_v3.call_args_list[1].kwargs
    assert second_call["next_page_token"] == "page-2"
    assert second_call["fields"] == "summary,status"
