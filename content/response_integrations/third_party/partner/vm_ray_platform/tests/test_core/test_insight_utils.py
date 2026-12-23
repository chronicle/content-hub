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

from __future__ import annotations

from ...core import insight_utils


def test_hero_with_a_zero_maximum_does_not_raise() -> None:
    """A zero score maximum renders an empty bar instead of dividing by zero."""
    options = insight_utils.HeroOptions(maximum=0)

    assert "width:0%" in insight_utils.hero("malicious", 5, options)
