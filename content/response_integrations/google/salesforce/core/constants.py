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

INTEGRATION_NAME: str = "Salesforce"
DEFAULT_API_VERSION: str = "64.0"
DEFAULT_TIMEOUT: int = 60
DEFAULT_MAX_RECORDS: int = 50
MAX_RECORDS_LIMIT: int = 1000
INVALID_MAX_RECORDS_MSG: str = f'"Max Records To Return" must be an integer between 1 and {MAX_RECORDS_LIMIT}.'
