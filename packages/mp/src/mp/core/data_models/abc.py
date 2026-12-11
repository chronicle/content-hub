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

import abc
import enum
import logging
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Generic, Self, TypeVar, cast

import pydantic
import yaml

import mp.core.file_utils

if TYPE_CHECKING:
    from pathlib import Path

logger: logging.Logger = logging.getLogger(__name__)
_EnumT = TypeVar("_EnumT", bound=enum.Enum)


def parse_built_enum_list(raw_values: Sequence[Any] | None, enum_cls: type[_EnumT]) -> list[_EnumT]:
    """Parse a sequence of built enum values, skipping unrecognized entries with a warning.

    Args:
        raw_values: Optional sequence of raw enum values from a built definition.
        enum_cls: Target ``enum.Enum`` subclass.

    Returns:
        list[_EnumT]: Valid parsed enum members in original order.

    """
    parsed: list[_EnumT] = []
    for raw in raw_values or ():
        try:
            parsed.append(enum_cls(raw))
        except ValueError:
            logger.warning("Skipping unrecognized %s value: %r", enum_cls.__name__, raw)
    return parsed


class RepresentableEnum(enum.Enum):
    @classmethod
    def from_string(cls, s: str, /) -> Self:
        """Create the enum object from a string.

        Args:
            s: the string representation of the enum object

        Returns:
            The corresponding enum member

        """
        str_to_enum: dict[str, Self] = {
            name.casefold(): member for name, member in cls.__members__.items()
        }
        return str_to_enum[s.casefold()]

    def to_string(self) -> str:
        """Represent an enum member as a string.

        Returns:
            The string representation of the enum member

        """
        return self.name.casefold()

    @classmethod
    def parse_optional(
        cls,
        raw: int | str | None,
        *,
        aliases: Mapping[str, Self] | None = None,
    ) -> Self | None:
        """Parse an optional enum member from an integer or string value.

        Args:
            raw: Raw integer, string, or None value.
            aliases: Optional mapping of case-folded string aliases to enum members.

        Returns:
            The parsed enum member, or None if ``raw`` is None.

        Raises:
            ValueError: If ``raw`` is a boolean, unknown string, or unsupported value.

        """
        if raw is None:
            return None
        if isinstance(raw, str):
            stripped: str = raw.strip()
            if stripped.isdigit():
                return cls(int(stripped))
            if aliases and stripped.casefold() in aliases:
                return aliases[stripped.casefold()]
            try:
                return cls.from_string(stripped)
            except KeyError as err:
                msg: str = f"Invalid {cls.__name__} value: {raw!r}"
                raise ValueError(msg) from err
        if isinstance(raw, int) and not isinstance(raw, bool):
            return cls(raw)
        msg = f"Invalid {cls.__name__} value: {raw!r}"
        raise ValueError(msg)


_BT = TypeVar("_BT", bound=Mapping[str, Any])
_NBT = TypeVar("_NBT", bound=Mapping[str, Any])


class Buildable(pydantic.BaseModel, abc.ABC, Generic[_BT, _NBT]):
    @classmethod
    @abc.abstractmethod
    def _from_built(cls, built: _BT) -> Self:
        """Create the object from a "built" typed dict.

        Args:
            built: the built typed dict object representation

        Returns:
            A new instance of the Buildable object

        """

    @classmethod
    @abc.abstractmethod
    def _from_non_built(cls, non_built: _NBT) -> Self:
        """Create the object from a "non-built" typed dict.

        Args:
            non_built: the non-built typed dict object representation

        Returns:
            A new instance of the Buildable object

        """

    @abc.abstractmethod
    def to_built(self) -> _BT:
        """Turn the buildable object into a "built" typed dict.

        Returns:
            The "built" typed dict representation of the object

        """

    @abc.abstractmethod
    def to_non_built(self) -> _NBT:
        """Turn the buildable object into a "non-built" typed dict.

        Returns:
            The "non-built" typed dict representation of the object

        """

    @classmethod
    def from_built(cls, built: _BT) -> Self:
        """Create the object from a "built" typed dict.

        Args:
            built: the built typed dict object representation

        Returns:
            A new instance of the Buildable object

        Raises:
            ValueError: when the built object failed to be loaded

        """
        try:
            metadata: Self = cls._from_built(built)
        except (KeyError, ValueError) as e:
            msg: str = f"Failed to load built component '{cls.__name__}'"
            raise ValueError(msg) from e
        else:
            return metadata

    @classmethod
    def from_non_built(cls, non_built: _NBT) -> Self:
        """Create the object from a "non-built" typed dict.

        Args:
            non_built: the non-built typed dict object representation

        Returns:
            A new instance of the Buildable object

        Raises:
            ValueError: when the non-built object failed to be loaded

        """
        try:
            metadata: Self = cls._from_non_built(non_built)
        except (KeyError, ValueError) as e:
            msg: str = f"Failed to load non-built component '{cls.__name__}'"
            raise ValueError(msg) from e
        else:
            return metadata


class BuildableComponent(pydantic.BaseModel, abc.ABC, Generic[_BT, _NBT]):
    """Represents a component that can be built and deconstructed."""

    @classmethod
    @abc.abstractmethod
    def _from_built(cls, file_name: str, built: _BT) -> Self:
        """Create the object from a "built" typed dict.

        Args:
            file_name: the built component's file name
            built: the built typed dict object representation

        Returns:
            A new instance of the Buildable object

        """

    @classmethod
    @abc.abstractmethod
    def _from_non_built(cls, file_name: str, non_built: _NBT) -> Self:
        """Create the object from a "non-built" typed dict.

        Args:
            file_name: the built component's file name
            non_built: the non-built typed dict object representation

        Returns:
            A new instance of the Buildable object

        """

    @abc.abstractmethod
    def to_built(self) -> _BT:
        """Turn the buildable object into a "built" typed dict.

        Returns:
            The "built" typed dict representation of the object

        """

    @abc.abstractmethod
    def to_non_built(self) -> _NBT:
        """Turn the buildable object into a "non-built" typed dict.

        Returns:
            The "non-built" typed dict representation of the object

        """

    @classmethod
    def from_built(cls, file_name: str, built: _BT) -> Self:
        """Create the object from a "built" typed dict.

        Args:
            file_name: the built component's file name
            built: the built typed dict object representation

        Returns:
            A new instance of the Buildable object

        Raises:
            ValueError: when the built object failed to be loaded

        """
        try:
            metadata: Self = cls._from_built(file_name, built)
        except (KeyError, ValueError) as e:
            msg: str = f"Failed to load built '{cls.__name__}' from '{file_name}'"
            raise ValueError(msg) from e
        else:
            return metadata

    @classmethod
    def from_non_built(cls, file_name: str, non_built: _NBT) -> Self:
        """Create the object from a "non-built" typed dict.

        Args:
            file_name: the built component's file name
            non_built: the non-built typed dict object representation

        Returns:
            A new instance of the Buildable object

        Raises:
            ValueError: when the non-built object failed to be loaded

        """
        try:
            metadata: Self = cls._from_non_built(file_name, non_built)
        except (KeyError, ValueError) as e:
            msg: str = f"Failed to load non-built '{cls.__name__}' from '{file_name}'"
            raise ValueError(msg) from e
        else:
            return metadata


class SingularComponentMetadata(BuildableComponent, abc.ABC, Generic[_BT, _NBT]):
    """Represents a component stored by a single object in a single file.

    Examples:
        A playbook trigger is a single object that appears only once in a playbook.

    """

    @classmethod
    @abc.abstractmethod
    def from_built_path(cls, path: Path) -> Self:
        """Create the script's metadata object from the built path.

        Args:
            path: The path to the built metadata component

        Returns:
            A metadata object

        """

    @classmethod
    @abc.abstractmethod
    def from_non_built_path(cls, path: Path) -> Self:
        """Create the script's metadata object from the non-built path.

        Args:
            path: The path to the non-built metadata component

        Returns:
            A metadata object

        """

    @classmethod
    def _from_built_path(cls, metadata_path: Path) -> Self:
        """Create the script's metadata object from the built path.

        Args:
            metadata_path: The path to the built metadata component

        Returns:
            A metadata object

        Raises:
            ValueError: when the built JSON failed to be loaded

        """
        try:
            metadata_json: _BT = cast("_BT", mp.core.file_utils.load_json_file(metadata_path))
            built: Self = cls.from_built(metadata_path.stem, metadata_json)
        except ValueError as e:
            msg: str = f"Failed to load json from {metadata_path}"
            raise ValueError(msg) from e
        else:
            return built

    @classmethod
    def _from_non_built_path(cls, metadata_path: Path) -> Self:
        """Create the script's metadata object from the non-built path.

        Args:
            metadata_path: The path to the non-built metadata component

        Returns:
            A metadata object

        Raises:
            ValueError: when the non-built YAML failed to be loaded

        """
        try:
            metadata_json: _NBT = cast("_NBT", mp.core.file_utils.load_yaml_file(metadata_path))
            non_built: Self = cls.from_non_built(metadata_path.stem, metadata_json)
        except ValueError as e:
            msg: str = f"Failed to load yaml from {metadata_path}"
            raise ValueError(msg) from e
        else:
            return non_built


class ComponentMetadata(BuildableComponent, abc.ABC, Generic[_BT, _NBT]):
    """Represents a component stored by a single object in multiple files.

    Examples:
        A response action is a single object that may appear in multiple times in an integration.

    """

    @classmethod
    @abc.abstractmethod
    def from_built_path(cls, path: Path) -> Sequence[Self]:
        """Create the script's metadata object from the built path.

        Args:
            path: The path to the built metadata component

        Returns:
            A metadata object

        """

    @classmethod
    @abc.abstractmethod
    def from_non_built_path(cls, path: Path) -> Sequence[Self]:
        """Create the script's metadata object from the non-built path.

        Args:
            path: The path to the non-built metadata component

        Returns:
            A metadata object

        """

    @classmethod
    def _from_built_path(cls, metadata_path: Path) -> Self:
        """Create the script's metadata object from the built path.

        Args:
            metadata_path: The path to the built metadata component

        Returns:
            A metadata object

        Raises:
            ValueError: when the built JSON failed to be loaded

        """
        try:
            metadata_json: _BT = cast("_BT", mp.core.file_utils.load_json_file(metadata_path))
            built: Self = cls.from_built(metadata_path.stem, metadata_json)
        except ValueError as e:
            msg: str = f"Failed to load json from {metadata_path}"
            raise ValueError(msg) from e
        else:
            return built

    @classmethod
    def _from_non_built_path(cls, metadata_path: Path) -> Self:
        """Create the script's metadata object from the non-built path.

        Args:
            metadata_path: The path to the non-built metadata component

        Returns:
            A metadata object

        Raises:
            ValueError: when the non-built YAML failed to be loaded

        """
        try:
            metadata_json: _NBT = cast("_NBT", mp.core.file_utils.load_yaml_file(metadata_path))
            non_built: Self = cls.from_non_built(metadata_path.stem, metadata_json)
        except ValueError as e:
            msg: str = f"Failed to load yaml from {metadata_path}"
            raise ValueError(msg) from e
        else:
            return non_built


class SequentialMetadata(Buildable, abc.ABC, Generic[_BT, _NBT]):
    """Represents a sequence of components stored in a single file.

    Examples:
        Release notest are stored in a single file per content type, but each file contains
        a sequence of release notes.

    """

    @classmethod
    @abc.abstractmethod
    def from_built_path(cls, path: Path) -> Sequence[Self]:
        """Create the script's metadata object from the built path.

        Args:
            path: The path to the built metadata component

        Returns:
            A metadata object

        """

    @classmethod
    @abc.abstractmethod
    def from_non_built_path(cls, path: Path) -> Sequence[Self]:
        """Create the script's metadata object from the non-built path.

        Args:
            path: The path to the non-built metadata component

        Returns:
            A metadata object

        """

    @classmethod
    def _from_built_path(cls, meta_path: Path) -> list[Self]:
        """Create the script's metadata object from the built path.

        Args:
            meta_path: The path to the built metadata component

        Returns:
            A metadata object

        Raises:
            ValueError: when the built JSON failed to be loaded

        """
        try:
            content: list[_BT] = cast("list[_BT]", mp.core.file_utils.load_json_file(meta_path))
            results: list[Self] = [cls.from_built(c) for c in content]
        except ValueError as e:
            msg: str = f"Failed to load json from {meta_path}"
            raise ValueError(msg) from e
        else:
            return results

    @classmethod
    def _from_non_built_path(cls, meta_path: Path) -> list[Self]:
        """Create the script's metadata object from the non-built path.

        Args:
            meta_path: The path to the non-built metadata component

        Returns:
            A metadata object

        """
        non_built: str = meta_path.read_text(encoding="utf-8")
        return cls.from_non_built_str(non_built)

    @classmethod
    def from_non_built_str(cls, raw_text: str) -> list[Self]:
        """Create the script's metadata object from the non-built raw text.

        Args:
            raw_text: The path to the built metadata component

        Returns:
            A metadata object

        Raises:
            ValueError: when the built JSON failed to be loaded

        """
        try:
            content: list[_NBT] = yaml.safe_load(raw_text)
            results: list[Self] = [cls.from_non_built(c) for c in content]
        except (ValueError, yaml.YAMLError) as e:
            msg: str = "Failed to load yaml."
            raise ValueError(msg) from e
        else:
            return results
