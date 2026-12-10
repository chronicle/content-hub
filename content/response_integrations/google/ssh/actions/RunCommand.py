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

from soar_sdk.ScriptResult import EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.SshManager import SSH_KNOWN_HOSTS_ERRORS, create_ssh_manager


@output_handler
def main():
    siemplify = SiemplifyAction()
    ssh_wrapper = create_ssh_manager(siemplify)

    command = siemplify.parameters["Command"]
    try:
        status_code, output, error = ssh_wrapper.run_command(command)
    except SSH_KNOWN_HOSTS_ERRORS as err:
        siemplify.end(
            f'Error executing action "Run Command". Reason: {err}',
            "False",
            EXECUTION_STATE_FAILED,
        )
        return
    json_results = {}
    if status_code == 0:
        results = "True"
        output_message = output.read().decode("utf-8")
        json_results = {command: output_message, "output": output_message}
    else:
        results = "False"
        output_message = error.read().decode("utf-8")

    # add json
    siemplify.result.add_result_json(json_results)
    siemplify.end(output_message, results)


if __name__ == "__main__":
    main()
