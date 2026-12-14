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

import copy
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest
import requests

from wiz.core import constants
from wiz.core.auth_manager import SessionAuthenticationParameters, _generate_token, get_auth_url
from wiz.core.datamodels import Issue
from wiz.core.exceptions import InvalidCredsError, IssueNotFoundError, WizManagerError
from wiz.core.utils import get_integration_parameters

from . import common

if TYPE_CHECKING:

    from tests.core.product import Wiz
    from tests.core.session import WizSession

    from wiz.core.api_client import WizApiClient


ISSUE: Issue = common.ISSUE


class TestApiManager:
    """Unit tests for Integration's WizApiClient methods."""

    def test_ping_success(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test ping success.

        Verify that the test_connectivity method successfully pings the Wiz API and
        returns a 200 status code.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: Issue = copy.deepcopy(ISSUE)
        wiz.add_issue(issue)

        manager.test_connectivity()

        assert len(script_session.request_history) == 1
        assert script_session.request_history[0].response.status_code == 200

    def test_ping_failure_invalid_token(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test ping failure due to invalid token.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: Issue = copy.deepcopy(ISSUE)
        issue.issue_id = common.INVALID_TOKEN_ID
        wiz.add_issue(issue)

        expected_error_message_regex = (
            r"Invalid credentials provided\. "
            r"Please check the integration configuration\."
        )

        with pytest.raises(InvalidCredsError, match=expected_error_message_regex):
            manager.test_connectivity()

        assert len(script_session.request_history) == 1
        assert script_session.request_history[0].response.status_code == 401
        assert script_session.request_history[0].response.json() == common.INVALID_TOKEN

    def test_get_issue_details_success(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test get issue details success.

        Verify that the get_issue_details method successfully retrieves issue details
        and returns a 200 status code.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: Issue = copy.deepcopy(ISSUE)
        issue_id: str = issue.issue_id
        wiz.add_issue(issue)

        result = manager.get_issue_details(issue_id=issue_id)

        assert len(script_session.request_history) == 2
        assert script_session.request_history[0].response.status_code == 200
        assert script_session.request_history[0].response.json() == {
            "data": {"issue": issue.to_json()}
        }
        assert script_session.request_history[1].response.status_code == 200
        assert len(result.comments) == 1
        assert result.comments[0].message == "Test Comment from Wiz Comments API."

    def test_get_issue_details_failure(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test get issue details failure due to invalid token.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: Issue = copy.deepcopy(ISSUE)
        issue.issue_id = common.INVALID_ISSUE_ID
        wiz.add_issue(issue)
        expected_error_message_regex = r"id must be a valid service issue id"

        with pytest.raises(IssueNotFoundError, match=expected_error_message_regex):
            manager.get_issue_details(issue.issue_id)

        assert len(script_session.request_history) == 1
        assert script_session.request_history[0].response.status_code == 200
        assert script_session.request_history[0].response.json() == common.INVALID_ISSUE

    def test_add_comment_to_issue_success(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test add comment to issue success.

        Verify that the add_comment_to_issue method successfully adds a comment to an
        issue and returns a 200 status code.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: Issue = copy.deepcopy(ISSUE)
        issue_id: str = issue.issue_id
        comment: common.Comment = common.Comment(
            issue_id=issue_id,
            comment=common.TEST_COMMENT,
        )
        wiz.add_issue(issue)
        wiz.add_comment(comment)

        manager.add_comment_to_issue(
            issue_id=issue_id,
            comment=comment.comment,
        )

        assert comment.is_comment is True
        assert len(script_session.request_history) == 1
        assert script_session.request_history[0].response.status_code == 200
        assert script_session.request_history[0].response.json() == common.ADD_COMMENT_TO_ISSUE

    def test_reopen_issue_success(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test reopen issue success.

        Verify that the reopen_issue method successfully reopens an issue and returns a
        200 status code.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: common.IssueStatus = common.IssueStatus(issue_id="test_issue_id")
        issue_id = issue.issue_id
        wiz.add_issue(issue)

        manager.reopen_issue(issue_id=issue_id)

        assert issue.status == constants.STATUS_REOPEN
        assert len(script_session.request_history) == 1
        assert script_session.request_history[0].response.status_code == 200
        assert script_session.request_history[0].response.json() == common.REOPEN_ISSUE

    def test_ignore_issue_success(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test reopen issue success.

        Verify that the reopen_issue method successfully reopens an issue and returns a
        200 status code.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: common.IssueStatus = common.IssueStatus(issue_id="test_issue_id")
        issue_id: str = issue.issue_id
        wiz.add_issue(issue)

        manager.ignore_issue(
            issue_id=issue_id,
            resolution_reason="False Positive",
            note="Test ignore note",
        )

        assert issue.status == constants.STATUS_REJECTED
        assert len(script_session.request_history) == 2
        assert script_session.request_history[0].response.status_code == 200
        assert script_session.request_history[0].response.json() == common.IGNORE_ISSUE
        assert script_session.request_history[1].response.json() == common.ADD_COMMENT_TO_ISSUE

    def test_resolve_issue_success(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Test resolve issue success.

        Verify that the resolve_issue method updates status and posts the
        resolution note via the Wiz Comments API.

        Args:
            manager (WizApiClient): WizApiClient object.
            wiz (Wiz): Wiz product object.
            script_session (WizSession): WizSession object.
        """
        wiz.cleanup_issues()
        issue: common.IssueStatus = common.IssueStatus(issue_id="test_issue_id")
        issue_id: str = issue.issue_id
        wiz.add_issue(issue)

        manager.resolve_issue(
            issue_id=issue_id,
            resolution_note="Test resolution note",
            resolution_reason="Malicious Threat",
        )

        assert issue.status == constants.STATUS_RESOLVED
        assert len(script_session.request_history) == 2
        assert script_session.request_history[0].response.status_code == 200
        assert script_session.request_history[0].response.json() == common.RESOLVE_ISSUE
        assert script_session.request_history[1].response.json() == common.ADD_COMMENT_TO_ISSUE

    def test_add_comment_uses_comments_api_mutation(
        self,
        manager: WizApiClient,
        wiz: Wiz,
        script_session: WizSession,
    ) -> None:
        """Verify add_comment_to_issue sends createCommentThreadComment with AddCommentInput."""
        wiz.cleanup_issues()
        issue: Issue = copy.deepcopy(ISSUE)
        wiz.add_issue(issue)

        result = manager.add_comment_to_issue(issue_id=issue.issue_id, comment="Hello Wiz")

        assert result.comment_id == "a52184e4-4f61-418b-924e-3e144cd9cd32"
        sent_payload = script_session.request_history[0].request.kwargs["json"]
        assert "createCommentThreadComment" in sent_payload["query"]
        assert "createIssueNote" not in sent_payload["query"]
        assert sent_payload["variables"] == {
            "input": {
                "subjectId": issue.issue_id,
                "subjectType": "ISSUE",
                "body": "Hello Wiz",
            }
        }

    def test_get_issue_comments_paginates_and_handles_null_thread(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify get_issue_comments paginates across cursors and handles null commentThread."""
        page1 = MagicMock(status_code=200)
        page1.json.return_value = {
            "data": {
                "issue": {
                    "commentThread": {
                        "comments": {
                            "nodes": [{"id": "c1", "body": "First"}],
                            "pageInfo": {"hasNextPage": True, "endCursor": "cursor-1"},
                        }
                    }
                }
            }
        }
        page2 = MagicMock(status_code=200)
        page2.json.return_value = {
            "data": {
                "issue": {
                    "commentThread": {
                        "comments": {
                            "nodes": [{"id": "c2", "body": "Second"}],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        }
                    }
                }
            }
        }
        null_thread = MagicMock(status_code=200)
        null_thread.json.return_value = {"data": {"issue": {"commentThread": None}}}

        with patch.object(manager.session, "post", side_effect=[page1, page2]) as mock_post:
            comments = manager.get_issue_comments("issue-123")
            assert [c.message for c in comments] == ["First", "Second"]
            assert mock_post.call_count == 2
            assert mock_post.call_args_list[0].kwargs["json"]["variables"]["after"] is None
            assert mock_post.call_args_list[1].kwargs["json"]["variables"]["after"] == "cursor-1"

        with patch.object(manager.session, "post", return_value=null_thread):
            assert manager.get_issue_comments("issue-123") == []

    def test_get_issue_details_skips_comments_when_read_comments_scope_missing(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify get_issue_details succeeds when service account lacks read:comments scope."""
        issue_resp = MagicMock(status_code=200)
        issue_resp.json.return_value = copy.deepcopy(common.GET_ISSUE_DETAILS)
        scope_err_resp = MagicMock(status_code=200)
        scope_err_resp.json.return_value = {
            "errors": [{"message": "access denied: [read:all read:comments]"}]
        }

        with patch.object(manager.session, "post", side_effect=[issue_resp, scope_err_resp]):
            issue = manager.get_issue_details("abc")

        assert issue.issue_id == "abc"
        assert issue.comments == []
        assert issue.to_json()["comments"] == []

    def test_ignore_issue_retries_legacy_note_when_rejection_note_required(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify ignore_issue falls back to legacy patch.note if tenant requires a rejection note."""
        require_note_resp = MagicMock(status_code=200)
        require_note_resp.json.return_value = {
            "errors": [{"message": "A note is required for rejection"}]
        }
        retry_ok_resp = MagicMock(status_code=200)
        retry_ok_resp.json.return_value = common.IGNORE_ISSUE

        with patch.object(
            manager.session, "post", side_effect=[require_note_resp, retry_ok_resp]
        ) as mock_post:
            result = manager.ignore_issue(
                issue_id="issue-1",
                resolution_reason="False Positive",
                note="Required rejection note",
            )

        assert result.status == constants.STATUS_REJECTED
        assert mock_post.call_count == 2
        assert "note" not in mock_post.call_args_list[0].kwargs["json"]["variables"]["patch"]
        assert (
            mock_post.call_args_list[1].kwargs["json"]["variables"]["patch"]["note"]
            == "Required rejection note"
        )

    def test_resolve_issue_succeeds_when_post_comment_fails(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify resolve_issue keeps status update success if adding the comment fails."""
        resolve_resp = MagicMock(status_code=200)
        resolve_resp.json.return_value = common.RESOLVE_ISSUE
        comment_err_resp = MagicMock(status_code=200)
        comment_err_resp.json.return_value = {
            "errors": [{"message": "access denied: [write:comments]"}]
        }

        with patch.object(manager.session, "post", side_effect=[resolve_resp, comment_err_resp]):
            result = manager.resolve_issue(
                issue_id="issue-1",
                resolution_reason="Malicious Threat",
                resolution_note="Resolved with note",
            )

        assert result.status == constants.STATUS_RESOLVED

    def test_get_issue_details_without_comments_skips_comments_query(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify get_issue_details(include_comments=False) skips the IssueComments query."""
        issue_resp = MagicMock(status_code=200)
        issue_resp.json.return_value = copy.deepcopy(common.GET_ISSUE_DETAILS)

        with patch.object(manager.session, "post", return_value=issue_resp) as mock_post:
            issue = manager.get_issue_details("abc", include_comments=False)

        assert issue.issue_id == "abc"
        assert mock_post.call_count == 1
        assert "comments" not in issue.raw_data

    def test_get_issue_details_reraises_non_scope_comments_error(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify get_issue_details re-raises non-scope GraphQL errors from IssueComments."""
        issue_resp = MagicMock(status_code=200)
        issue_resp.json.return_value = copy.deepcopy(common.GET_ISSUE_DETAILS)
        non_scope_err = MagicMock(status_code=200)
        non_scope_err.json.return_value = {
            "errors": [{"message": "internal server error"}]
        }

        with (
            patch.object(manager.session, "post", side_effect=[issue_resp, non_scope_err]),
            pytest.raises(WizManagerError, match="internal server error"),
        ):
            manager.get_issue_details("abc")

    def test_get_issue_comments_stops_on_repeated_cursor_and_skips_null_nodes(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify get_issue_comments stops when endCursor repeats and ignores non-dict nodes."""
        page1 = MagicMock(status_code=200)
        page1.json.return_value = {
            "data": {
                "issue": {
                    "commentThread": {
                        "comments": {
                            "nodes": [{"id": "c1", "body": "Valid"}, None],
                            "pageInfo": {"hasNextPage": True, "endCursor": "same-cursor"},
                        }
                    }
                }
            }
        }
        page2 = MagicMock(status_code=200)
        page2.json.return_value = {
            "data": {
                "issue": {
                    "commentThread": {
                        "comments": {
                            "nodes": [{"id": "c2", "body": "Second"}],
                            "pageInfo": {"hasNextPage": True, "endCursor": "same-cursor"},
                        }
                    }
                }
            }
        }

        with patch.object(manager.session, "post", side_effect=[page1, page2]) as mock_post:
            comments = manager.get_issue_comments("issue-123")

        assert mock_post.call_count == 2
        assert [c.message for c in comments] == ["Valid", "Second"]

    def test_ignore_and_resolve_issue_skip_comment_when_disabled_or_blank(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify post_comment=False or whitespace notes do not send createCommentThreadComment."""
        ignore_resp = MagicMock(status_code=200)
        ignore_resp.json.return_value = common.IGNORE_ISSUE
        resolve_resp = MagicMock(status_code=200)
        resolve_resp.json.return_value = common.RESOLVE_ISSUE

        with patch.object(manager.session, "post", side_effect=[ignore_resp, resolve_resp]) as mock_post:
            manager.ignore_issue("issue-1", "False Positive", note="   ")
            manager.resolve_issue("issue-1", "Malicious Threat", resolution_note="Note", post_comment=False)

        assert mock_post.call_count == 2

    def test_ignore_issue_succeeds_when_post_comment_fails(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify ignore_issue keeps status update success if adding the comment fails."""
        ignore_resp = MagicMock(status_code=200)
        ignore_resp.json.return_value = common.IGNORE_ISSUE
        comment_err_resp = MagicMock(status_code=200)
        comment_err_resp.json.return_value = {
            "errors": [{"message": "access denied: [write:comments]"}]
        }

        with patch.object(manager.session, "post", side_effect=[ignore_resp, comment_err_resp]):
            result = manager.ignore_issue(
                issue_id="issue-1",
                resolution_reason="False Positive",
                note="Rejected with note",
            )

        assert result.status == constants.STATUS_REJECTED


class TestCommentsApiEdgeCases:
    """Edge-case unit tests for Comments API pagination and parsing."""

    def test_get_issue_comments_breaks_on_multi_page_cursor_cycle(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify get_issue_comments detects A -> B -> A cursor cycles immediately."""
        page1 = MagicMock(status_code=200)
        page1.json.return_value = {
            "data": {
                "issue": {
                    "commentThread": {
                        "comments": {
                            "nodes": [{"id": "c1", "body": "Page 1"}],
                            "pageInfo": {"hasNextPage": True, "endCursor": "cursor-a"},
                        }
                    }
                }
            }
        }
        page2 = MagicMock(status_code=200)
        page2.json.return_value = {
            "data": {
                "issue": {
                    "commentThread": {
                        "comments": {
                            "nodes": [{"id": "c2", "body": "Page 2"}],
                            "pageInfo": {"hasNextPage": True, "endCursor": "cursor-b"},
                        }
                    }
                }
            }
        }
        page3 = MagicMock(status_code=200)
        page3.json.return_value = {
            "data": {
                "issue": {
                    "commentThread": {
                        "comments": {
                            "nodes": [{"id": "c3", "body": "Cycle back"}],
                            "pageInfo": {"hasNextPage": True, "endCursor": "cursor-a"},
                        }
                    }
                }
            }
        }

        with (
            patch.object(manager.session, "post", side_effect=[page1, page2, page3]) as mock_post,
            patch.object(manager.logger, "warn") as mock_warn,
        ):
            comments = manager.get_issue_comments("issue-cycle")

        assert mock_post.call_count == 3
        assert [c.message for c in comments] == ["Page 1", "Page 2", "Cycle back"]
        mock_warn.assert_called_once()

    def test_get_issue_details_skips_comments_on_http_403_and_graphql_forbidden(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify HTTP 403 and GraphQL FORBIDDEN codes degrade gracefully with comments=[]."""
        issue_resp = MagicMock(status_code=200)
        issue_resp.json.side_effect = lambda: copy.deepcopy(common.GET_ISSUE_DETAILS)
        forbidden_http_resp = MagicMock(status_code=403)
        forbidden_http_resp.raise_for_status.side_effect = requests.exceptions.HTTPError(
            "403 Client Error: Forbidden"
        )

        with patch.object(
            manager.session, "post", side_effect=[issue_resp, forbidden_http_resp]
        ):
            issue_http_403 = manager.get_issue_details("abc")

        assert issue_http_403.comments == []
        assert issue_http_403.to_json()["comments"] == []

        gql_forbidden_resp = MagicMock(status_code=200)
        gql_forbidden_resp.json.return_value = {
            "errors": [{"message": "Permission denied", "extensions": {"code": "FORBIDDEN"}}]
        }

        with patch.object(
            manager.session, "post", side_effect=[issue_resp, gql_forbidden_resp]
        ):
            issue_gql_403 = manager.get_issue_details("abc")

        assert issue_gql_403.comments == []
        assert issue_gql_403.to_json()["comments"] == []

    def test_resolve_issue_succeeds_when_comment_thread_payload_missing_id(
        self,
        manager: WizApiClient,
    ) -> None:
        """Verify resolve_issue keeps status success if commentThread lacks an id key."""
        resolve_resp = MagicMock(status_code=200)
        resolve_resp.json.return_value = common.RESOLVE_ISSUE
        empty_thread_resp = MagicMock(status_code=200)
        empty_thread_resp.json.return_value = {
            "data": {"createCommentThreadComment": {"commentThread": None}}
        }

        with (
            patch.object(manager.session, "post", side_effect=[resolve_resp, empty_thread_resp]),
            patch.object(manager.logger, "warn") as mock_warn,
        ):
            result = manager.resolve_issue(
                issue_id="issue-1",
                resolution_reason="Malicious Threat",
                resolution_note="Resolved with note",
            )

        assert result.status == constants.STATUS_RESOLVED
        mock_warn.assert_called_once()

    def test_issue_from_json_skips_non_dict_comments(self) -> None:
        """Verify Issue.from_json ignores non-dict entries in comments list."""
        issue = Issue.from_json(
            {
                "id": "issue-1",
                "comments": [{"id": "c1", "body": "Valid"}, None, "corrupt"],
            }
        )

        assert len(issue.comments) == 1
        assert issue.comments[0].message == "Valid"


class TestAuthManager:
    """Unit tests for AuthManager functions."""

    @pytest.mark.parametrize(
        ("auth_url_input", "expected_auth_url"),
        [
            ("https://auth.app.wiz.io", "https://auth.app.wiz.io/oauth/token"),
            ("https://auth.app.wiz.io/", "https://auth.app.wiz.io/oauth/token"),
            ("https://auth.app.wiz.us", "https://auth.app.wiz.us/oauth/token"),
            ("https://auth.app.wiz.us/", "https://auth.app.wiz.us/oauth/token"),
            (" https://auth.app.wiz.us  ", "https://auth.app.wiz.us/oauth/token"),
            ("https://auth.app.wiz.us/oauth/token", "https://auth.app.wiz.us/oauth/token"),
            ("https://auth.app.wiz.us/oauth/token/", "https://auth.app.wiz.us/oauth/token"),
            (" https://auth.app.wiz.us/oauth/token/  ", "https://auth.app.wiz.us/oauth/token"),
            ("https://auth.gov.wiz.io", "https://auth.gov.wiz.io/oauth/token"),
            ("https://auth.eu1.app.wiz.io", "https://auth.eu1.app.wiz.io/oauth/token"),
            ("", "https://auth.app.wiz.io/oauth/token"),
            ("   ", "https://auth.app.wiz.io/oauth/token"),
            (None, "https://auth.app.wiz.io/oauth/token"),
        ],
    )
    def test_get_auth_url(self, auth_url_input: str | None, expected_auth_url: str) -> None:
        """Test get_auth_url resolves the correct token URL based on the input."""
        assert get_auth_url(auth_url_input) == expected_auth_url

    def test_generate_token_gov(self) -> None:
        """Test _generate_token calls the Gov auth URL when a Gov Auth URL is configured."""
        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"access_token": "mocked_jwt_value"}
        mock_session.post.return_value = mock_response

        params = SessionAuthenticationParameters(
            api_root="https://api.us1.app.wiz.us",
            client_id="test_client_id",
            client_secret="test_client_secret",  # ruff: ignore[hardcoded-password-argument]
            verify_ssl=True,
            auth_url="https://auth.app.wiz.us",
        )

        result: str = _generate_token(session=mock_session, session_parameters=params)

        assert result == "mocked_jwt_value"
        mock_session.post.assert_called_once_with(
            "https://auth.app.wiz.us/oauth/token",
            data={
                "client_id": "test_client_id",
                "client_secret": "test_client_secret",
                "audience": "wiz-api",
                "grant_type": "client_credentials",
            },
        )

    def test_generate_token_commercial(self) -> None:
        """Test _generate_token calls the Commercial auth URL by default."""
        mock_session = MagicMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"access_token": "mocked_jwt_value"}
        mock_session.post.return_value = mock_response

        params = SessionAuthenticationParameters(
            api_root="https://api.us100.app.wiz.io",
            client_id="test_client_id",
            client_secret="test_client_secret",  # ruff: ignore[hardcoded-password-argument]
            verify_ssl=True,
            auth_url="https://auth.app.wiz.io",
        )

        result: str = _generate_token(session=mock_session, session_parameters=params)

        assert result == "mocked_jwt_value"
        mock_session.post.assert_called_once_with(
            "https://auth.app.wiz.io/oauth/token",
            data={
                "client_id": "test_client_id",
                "client_secret": "test_client_secret",
                "audience": "wiz-api",
                "grant_type": "client_credentials",
            },
        )


class TestUtils:
    """Unit tests for utility functions."""

    @patch("wiz.core.utils.extract_configuration_param")
    def test_get_integration_parameters_action_context(
        self,
        mock_extract_config: MagicMock,
    ) -> None:
        """Test get_integration_parameters extracts auth_url in action context."""
        mock_soar = MagicMock()
        type(mock_soar).__name__ = "SiemplifyAction"

        mock_extract_config.side_effect = [
            "https://api.us100.app.wiz.io",
            "test_client_id",
            "mocked_secret_val",
            True,
            "https://auth.app.wiz.us",
        ]

        params = get_integration_parameters(mock_soar)

        assert params.api_root == "https://api.us100.app.wiz.io"
        assert params.client_id == "test_client_id"
        assert params.client_secret == "mocked_secret_val"  # ruff: ignore[hardcoded-password-string]
        assert params.verify_ssl is True
        assert params.auth_url == "https://auth.app.wiz.us"

    @patch("wiz.core.utils.extract_job_param")
    def test_get_integration_parameters_job_context(
        self,
        mock_extract_job: MagicMock,
    ) -> None:
        """Test get_integration_parameters extracts auth_url in job context."""
        mock_soar = MagicMock()
        type(mock_soar).__name__ = "SiemplifyJob"

        mock_extract_job.side_effect = [
            "https://api.us1.app.wiz.us",
            "test_client_id",
            "mocked_secret_val",
            True,
            "https://auth.app.wiz.us",
        ]

        params = get_integration_parameters(mock_soar)

        assert params.api_root == "https://api.us1.app.wiz.us"
        assert params.client_id == "test_client_id"
        assert params.client_secret == "mocked_secret_val"  # ruff: ignore[hardcoded-password-string]
        assert params.verify_ssl is True
        assert params.auth_url == "https://auth.app.wiz.us"
