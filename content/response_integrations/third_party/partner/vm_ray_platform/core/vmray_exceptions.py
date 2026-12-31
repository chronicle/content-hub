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
"""Custom exceptions used across the VMRay Google SecOps SOAR integration."""

from __future__ import annotations


class VMRayException(Exception):
    """Base/general exception for the VMRay integration."""

    pass


class InvalidIntegerException(VMRayException):
    """Raised when a parameter that is expected to be an integer is not."""

    pass


class InvalidTagException(VMRayException):
    """Raised when a supplied tag does not meet VMRay's tag constraints
    (max 255 characters, restricted character set).
    """

    pass


class InvalidAnalyzerModeException(VMRayException):
    """Raised when Analyzer Mode is not one of the supported VMRay modes."""

    pass


class NoEntitiesException(VMRayException):
    """Raised when no applicable entities/parameter values were provided
    for an entity-driven action.
    """

    pass


class AnalysisNotFoundException(VMRayException):
    """Raised when the given Analysis ID does not exist on the VMRay
    platform.
    """

    pass


class NoScreenshotsAvailableException(VMRayException):
    """Raised when an existing analysis has no associated screenshots
    archive to download.
    """

    pass


class SubmissionNotFoundException(VMRayException):
    """Raised when the given Submission ID does not exist on the VMRay
    platform.
    """

    pass


class TagNotFoundException(VMRayException):
    """Raised when the given Submission ID exists but does not have the
    given tag.
    """

    pass
