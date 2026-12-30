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

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, MutableMapping

    from TIPCommon.types import SingleJson

    from wiz.core.datamodels import Issue

    from .. import common


class Wiz:
    def __init__(self) -> None:
        self._issues: MutableMapping[str, Issue] = {}
        self._comments: MutableMapping[str, common.Comment] = {}
        self._vulnerabilities: MutableMapping[str, list[SingleJson]] = {}
        self._threat_ai_analyses: MutableMapping[str, SingleJson] = {}

    def add_issue(self, issue: Issue) -> None:
        self._issues[issue.issue_id] = issue

    def get_issue(self, issue_id: str) -> Issue:
        return self._issues[issue_id]

    def get_issues(self) -> Iterable[Issue]:
        return list(self._issues.values())

    def get_comment(self, issue_id: str) -> common.Comment | None:
        return self._comments.get(issue_id)

    def add_comment(self, comment: common.Comment) -> None:
        self._comments[comment.issue_id] = comment

    def cleanup_issues(self) -> None:
        self._issues = {}

    def add_vulnerability(self, resource_name: str, vuln: SingleJson) -> None:
        if resource_name not in self._vulnerabilities:
            self._vulnerabilities[resource_name] = []
        self._vulnerabilities[resource_name].append(vuln)

    def get_vulnerabilities(self, resource_name: str) -> list[SingleJson]:
        return self._vulnerabilities.get(resource_name, [])

    def cleanup_vulnerabilities(self) -> None:
        self._vulnerabilities = {}

    def add_threat_ai_analysis(self, issue_id: str, analysis: SingleJson) -> None:
        self._threat_ai_analyses[issue_id] = analysis

    def get_threat_ai_analysis(self, issue_id: str) -> SingleJson | None:
        return self._threat_ai_analyses.get(issue_id)

    def cleanup_threat_ai_analyses(self) -> None:
        self._threat_ai_analyses = {}
