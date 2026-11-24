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

"""Offline fakes for the root `mp` CLI startup used by `CliRunner` tests."""

from __future__ import annotations

import logging

OUTDATED_VERSION_WARNING: str = "WARNING: A newer version of mp (1.0.0 -> 99.0.0) is available."


class FakeUpdateChecker:
    """Offline stand-in for `UpdateChecker` that never touches the network."""

    outdated: bool = False

    def start_background_check(self, current_version: str | None) -> None:
        """Emit the outdated-version warning immediately when `outdated` is set."""
        if self.outdated:
            logging.getLogger("mp.core.update_checker").warning(OUTDATED_VERSION_WARNING)

    def print_warning_if_needed(self) -> None:
        """Do nothing; the warning is emitted eagerly by `start_background_check`."""
