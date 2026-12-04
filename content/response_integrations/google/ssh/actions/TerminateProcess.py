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
from soar_sdk.SiemplifyUtils import output_handler
from soar_sdk.SiemplifyAction import *
from ..core.SshManager import create_ssh_manager


@output_handler
def main():
    siemplify = SiemplifyAction()
    ssh_wrapper = create_ssh_manager(siemplify)

    process = siemplify.parameters["PROCESS"]
    status_code = ssh_wrapper.terminate_process(process)
    if status_code == 0:
        results = "True"
        output_message = f"Successfully Terminated Process ID: {process}"
    else:
        results = "False"
        output_message = f"Failed to Terminated Process ID: {process}"
    siemplify.end(output_message, results)


if __name__ == "__main__":
    main()
