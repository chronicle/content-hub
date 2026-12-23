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
class AzureADError(Exception):
    """
    General Exception for AzureAD manager
    """

    pass


class AzureADNotFoundError(AzureADError):
    """
    Azure AD not found Exception
    """

    pass


class AzurePasswordComplexityError(AzureADError):
    """
    Azure AD Password Complexity Exception
    """

    pass


class AzureWrongFiltersError(AzureADError):
    """
    Azure AD Wrong Filters Exception
    """

    pass


class AzureADTimeoutError(AzureADError):
    """Raised when the action execution deadline is exceeded during pagination."""


class AzureADPaginationError(AzureADError):
    """Raised when pagination stops early due to page limits or repeated nextLink."""
