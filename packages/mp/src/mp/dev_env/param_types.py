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

"""Translate action parameter types between mp, Chronicle, and Legacy SOAR names.

`RemoteActionParamDef.param_type` always holds an mp `ActionParamType` name;
each backend adapter converts to and from its own wire representation here.
"""

from __future__ import annotations

from mp.core.data_models.integrations.action.parameter import ActionParamType

DEFAULT_PARAM_TYPE: str = ActionParamType.STRING.name

# mp names whose Chronicle `IntegrationActionParameter.ActionParamType` name differs.
# Every other mp name is identical on the wire.
MP_TO_GCP_PARAM_TYPE: dict[str, str] = {
    "DDL": "LIST",
    "MULTI_CHOICE_PARAMETER": "MULTIPLE_CHOICE_PARAMETER",
    "PLAYBOOK_NAME": "WFS_REPOSITORY",
    "USER": "USER_REPOSITORY",
    "STAGE": "STAGES_REPOSITORY",
    "CLOSE_CASE_REASONS": "CLOSE_CASE_REASON_REPOSITORY",
    "CLOSE_ROOT_CAUSE": "CLOSE_CASE_ROOT_CAUSE_REPOSITORY",
    "CASE_PRIORITIES": "PRIORITIES_REPOSITORY",
    "TIME_SPAN_SECONDS": "STRING",
    "NULL": "STRING",
}
_GCP_TO_MP_PARAM_TYPE: dict[str, str] = {
    gcp: mp_name for mp_name, gcp in MP_TO_GCP_PARAM_TYPE.items() if gcp != DEFAULT_PARAM_TYPE
}

# Legacy SOAR and V2 package exports serialize PascalCase action parameter type names.
_LEGACY_TO_MP_PARAM_TYPE: dict[str, str] = {
    "string": "STRING",
    "boolean": "BOOLEAN",
    "wfs_repository": "PLAYBOOK_NAME",
    "user_repository": "USER",
    "stages_repository": "STAGE",
    "closecase_reason_repository": "CLOSE_CASE_REASONS",
    "closecase_rootcause_repository": "CLOSE_ROOT_CAUSE",
    "priorities_repository": "CASE_PRIORITIES",
    "emailcontent": "EMAIL_CONTENT",
    "content": "CONTENT",
    "password": "PASSWORD",
    "entity_type": "ENTITY_TYPE",
    "multivalues": "MULTI_VALUES",
    "list": "DDL",
    "code": "CODE",
    "timespanseconds": "TIME_SPAN_SECONDS",
    "multiplechoiceparameter": "MULTI_CHOICE_PARAMETER",
}

# Legacy `ide/TestItem` parameters use a distinct integer mapping (`Boolean=0, String=2, Password=3`).
# Unlisted types fall back to String.
_MP_TO_LEGACY_IDE_PARAM_TYPE: dict[str, int] = {
    "BOOLEAN": 0,
    "STRING": 2,
    "PASSWORD": 3,
    "USER": 6,
    "STAGE": 7,
    "CLOSE_CASE_REASONS": 8,
    "CLOSE_ROOT_CAUSE": 9,
    "CASE_PRIORITIES": 10,
    "EMAIL_CONTENT": 11,
    "CONTENT": 12,
    "PLAYBOOK_NAME": 14,
    "ENTITY_TYPE": 15,
    "DDL": 16,
    "TIME_SPAN_SECONDS": 17,
    "CODE": 20,
    "MULTI_CHOICE_PARAMETER": 21,
}
LEGACY_IDE_STRING_PARAM_TYPE: int = 2


def to_gcp_param_type(mp_name: str) -> str:
    """Return the Chronicle wire name of an mp parameter type.

    Args:
        mp_name: An mp `ActionParamType` name.

    Returns:
        The Chronicle `ActionParamType` name.

    """
    name: str = mp_name.upper()
    return MP_TO_GCP_PARAM_TYPE.get(name, name)


def from_gcp_param_type(value: object) -> str:
    """Return the mp parameter type name of a Chronicle wire value.

    Args:
        value: A Chronicle `ActionParamType` name or number.

    Returns:
        The mp `ActionParamType` name, or `STRING` when unknown.

    """
    if isinstance(value, int) and not isinstance(value, bool):
        return _from_enum_value(value)
    name: str = str(value or "").upper()
    if name in _GCP_TO_MP_PARAM_TYPE:
        return _GCP_TO_MP_PARAM_TYPE[name]
    if name in ActionParamType.__members__:
        return ActionParamType[name].name
    return DEFAULT_PARAM_TYPE


def from_legacy_param_type(value: object) -> str:
    """Return the mp parameter type name of a Legacy SOAR wire value.

    Args:
        value: A wire enum member name (`"WFS_Repository"`) or number.

    Returns:
        The mp `ActionParamType` name, or `STRING` when unknown.

    """
    if isinstance(value, int) and not isinstance(value, bool):
        return _from_enum_value(value)
    text: str = str(value or "").strip()
    if text.isdigit():
        return _from_enum_value(int(text))
    return _LEGACY_TO_MP_PARAM_TYPE.get(text.casefold(), from_gcp_param_type(text))


def to_legacy_ide_param_type(mp_name: str) -> int:
    """Return the Legacy IDE item parameter type code for an mp parameter type.

    Args:
        mp_name: An mp `ActionParamType` name.

    Returns:
        The IDE item parameter type number.

    """
    return _MP_TO_LEGACY_IDE_PARAM_TYPE.get(mp_name.upper(), LEGACY_IDE_STRING_PARAM_TYPE)


def _from_enum_value(value: int) -> str:
    try:
        return ActionParamType(value).name
    except ValueError:
        return DEFAULT_PARAM_TYPE
