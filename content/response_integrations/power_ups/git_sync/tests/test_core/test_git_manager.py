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

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from ...core.GitManager import Git, HEADREF


def _init_git(repo_url: str, tmp_path: Path, password: str = "secret-token") -> Git:
    """Instantiate Git with filesystem/network operations mocked out."""
    mock_repo = MagicMock()
    mock_repo.refs.get_symrefs.return_value = {HEADREF: b"refs/heads/main"}
    mock_tree = MagicMock()

    def _fake_clone(self: Git) -> None:
        self.repo = mock_repo

    with (
        patch.object(Git, "modify_dulwich_client"),
        patch.object(Git, "_clone", _fake_clone),
        patch.object(Git, "get_head_tree", return_value=mock_tree),
    ):
        return Git(
            repo_url=repo_url,
            branch_name="main",
            working_directory=str(tmp_path / "repo"),
            password=password,
            username="gituser",
            author="Test User <test@example.com>",
            verify_ssl=True,
            logger=MagicMock(),
            git_server_fingerprint="",
        )


@pytest.mark.parametrize(
    ("repo_url", "expected_url"),
    [
        (
            "https://bitbucket.org/org/repo.git",
            "https://x-token-auth:secret-token@bitbucket.org/org/repo.git",
        ),
        (
            "https://sub.bitbucket.org/org/repo.git",
            "https://x-token-auth:secret-token@sub.bitbucket.org/org/repo.git",
        ),
        (
            "https://bitbucket.org:443/org/repo.git",
            "https://x-token-auth:secret-token@bitbucket.org:443/org/repo.git",
        ),
        (
            "https://bitbucket.org/org/x-token-auth-repo.git",
            "https://x-token-auth:secret-token@bitbucket.org/org/x-token-auth-repo.git",
        ),
    ],
)
def test_bitbucket_url_rewrites_with_x_token_auth(
    tmp_path: Path, repo_url: str, expected_url: str
) -> None:
    """Valid Bitbucket hosts rewrite netloc with x-token-auth and preserve port."""
    git = _init_git(repo_url, tmp_path)

    assert git.repo_url == expected_url
    assert "username" not in git.connection_args
    assert "password" not in git.connection_args


@pytest.mark.parametrize(
    "repo_url",
    [
        "https://evil.com/bitbucket.org/repo.git",
        "https://evil-bitbucket.org/org/repo.git",
        "https://evil.com/?ref=bitbucket.org",
        "https://github.com/org/repo.git",
        "https://gitlab.com/org/repo.git",
    ],
)
def test_non_bitbucket_url_does_not_inject_x_token_auth(
    tmp_path: Path, repo_url: str
) -> None:
    """Non-Bitbucket hosts (including spoofed paths/domains) must not receive x-token-auth."""
    git = _init_git(repo_url, tmp_path)

    assert git.repo_url == repo_url
    assert "x-token-auth" not in git.repo_url
    assert git.connection_args["username"] == "gituser"
    assert git.connection_args["password"] == "secret-token"


def test_bitbucket_url_already_has_x_token_auth_username(tmp_path: Path) -> None:
    """Bitbucket URLs already containing username x-token-auth are not double-rewritten."""
    repo_url = "https://x-token-auth:existing@bitbucket.org/org/repo.git"
    git = _init_git(repo_url, tmp_path)

    assert git.repo_url == repo_url
    assert git.connection_args["username"] == "gituser"
    assert git.connection_args["password"] == "secret-token"
