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
class MicrosoftIntuneManagerError(Exception):
    pass


class MicrosoftIntuneNotFoundError(MicrosoftIntuneManagerError):
    pass


class MissingHostNameIDEntitiesError(Exception):
    pass


class InvalidMaxRecordsValueError(Exception):
    pass


class WrongFilterKeyError(Exception):
    pass


class MicrosoftIntuneBadRequestError(Exception):
    pass


class MicrosoftIntuneServerError(
    MicrosoftIntuneBadRequestError, MicrosoftIntuneManagerError
):
    """Raised on HTTP 500 server errors from Microsoft Intune.

    Inherits from MicrosoftIntuneBadRequestError for backward compatibility so
    LocateManagedDevice, RemoteLockManagedDevice, and ResetManagedDevicePasscode
    continue recording per-host 500 failures without aborting the entire batch.
    """


class MicrosoftIntuneAuthenticationError(Exception):
    pass
