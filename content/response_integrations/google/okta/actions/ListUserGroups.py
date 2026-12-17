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
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import EntityTypes
from soar_sdk.SiemplifyUtils import construct_csv, dict_to_flat
from TIPCommon.extraction import extract_action_param
from ..core.OktaManager import OktaManager
import json

PROVIDER = "Okta"
ACTION_NAME = "Okta - ListUserGroups"


def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = ACTION_NAME
    conf = siemplify.get_configuration(PROVIDER)

    api_root = conf.get("Api Root")
    api_token = conf.get("Api Token")
    client_id = conf.get("Client ID")
    use_oauth_authentication = (
        conf.get("Use Oauth Authentication", "false").lower() == "true"
    )
    key_id = conf.get("Key ID")
    private_key = conf.get("Private Key")
    verify_ssl = conf.get("Verify SSL", "false").lower() == "true"

    user_ids_or_logins = siemplify.parameters.get("User IDs Or Logins", "")
    is_scope = siemplify.parameters.get("Also Run On Scope", "false").lower() == "true"
    max_groups_to_return = extract_action_param(
        siemplify,
        param_name="Max Groups To Return",
        default_value="",
        print_value=True,
    )
    max_groups_to_return = str(max_groups_to_return or "").strip()
    if max_groups_to_return:
        try:
            max_groups_to_return = int(max_groups_to_return)
        except ValueError:
            raise Exception("Max Groups To Return must be a positive integer")
        if max_groups_to_return < 1:
            raise Exception("Max Groups To Return must be a positive integer")
    ids = []
    res = {}
    ret = {}
    output_message = ""
    errors = "\n\nErrors:\n\n"

    okta = OktaManager(
        api_root=api_root,
        api_token=api_token,
        client_id=client_id,
        use_oauth_authentication=use_oauth_authentication,
        key_id=key_id,
        private_key=private_key,
        verify_ssl=verify_ssl,
        logger=siemplify.LOGGER,
    )
    if user_ids_or_logins:
        for _id in user_ids_or_logins.split(","):
            _id = _id.strip()
            ids.append(_id)
    message = ""
    if ids:
        for _id in ids:
            try:
                res = okta.list_user_groups(_id)
                if res:
                    total_groups = len(res)
                    if max_groups_to_return:
                        res = res[:max_groups_to_return]
                    groups = []
                    ret[_id] = []
                    for group in res:
                        groups.append(group["profile"]["name"])
                        ret[_id].append(group)
                    if len(groups) < total_groups:
                        message += (
                            f"The user with id {_id} belongs to {total_groups} groups. "
                            f"Only the first {len(groups)} are returned because "
                            f"\"Max Groups To Return\" is set: {', '.join(groups)}\n\n"
                        )
                    else:
                        message += f"The user with id {_id} belongs to {len(groups)} groups: {', '.join(groups)}\n\n"
                else:
                    message += "The user with id {0} doesn't belong to any group\n\n"
                    continue
            except Exception as err:
                siemplify.LOGGER.exception(err)
                siemplify.LOGGER.error(_id + ": " + str(err))
                errors += str(err) + "\n\n"
                pass
    if is_scope:
        entitiesWithGroup = []
        entityGroups = {}
        for entity in siemplify.target_entities:
            if (
                entity.entity_type == EntityTypes.USER
                or entity.entity_type == EntityTypes.HOSTNAME
            ):
                try:
                    res = okta.list_user_groups(entity.identifier)
                    if res:
                        total_groups = len(res)
                        if max_groups_to_return:
                            res = res[:max_groups_to_return]
                        entitiesWithGroup.append(entity)
                        groups = []
                        entityGroups[entity.identifier] = {}
                        ret[entity.identifier] = []
                        for group in res:
                            groups.append(group["profile"]["name"])
                            entityGroups[entity.identifier][
                                group["profile"]["name"]
                            ] = group
                            ret[entity.identifier].append(group)
                        if len(groups) < total_groups:
                            message += (
                                f'The user "{entity.identifier}" belongs to '
                                f"{total_groups} groups. Only the first {len(groups)} "
                                f'are returned because "Max Groups To Return" is set: '
                                f"{', '.join(groups)}\n\n"
                            )
                        else:
                            message += (
                                f'The user "{entity.identifier}" belongs to '
                                f"{len(groups)} groups: {', '.join(groups)}\n\n"
                            )
                    else:
                        message += f'The user "{entity.identifier}" doen\'t belong to any group.\n\n'
                        continue
                except Exception as err:
                    siemplify.LOGGER.exception(err)
                    siemplify.LOGGER.error(entity.identifier + ": " + str(err))
                    errors += str(err) + "\n\n"
                    pass
            else:
                continue
        # ret = entityGroups
    if ret:
        flag = False
        output_message = message
        for user, groups in list(ret.items()):
            rows = []
            if groups:
                for group in groups:
                    if group:
                        flat_group = dict_to_flat(group)
                        rows.append(flat_group)
            if rows:
                flag = True
                csv_output = construct_csv(rows)
                siemplify.result.add_data_table(
                    f'Okta - User "{user}" Groups', csv_output
                )
        if not flag:
            output_message = f"No groups were found. {message}"
    else:
        output_message = f"No groups were found. {message}"
    siemplify.end(output_message + errors, json.dumps(ret))


if __name__ == "__main__":
    main()
