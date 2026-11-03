Role: Senior Integration Engineer / SecOps Developer

Context:
We are developing/refining our Google SecOps (Chronicle SOAR) partner integration for Flare located in `@content/response_integrations/third_party/partner/Flare`.
Note: The core manager script and metadata configuration files do NOT use default names like `FlareManager.py` or `definition.yaml`. Please inspect the actual directory structure first to identify the correct client/manager file and integration definition/schema files.

Task:
Analyze our existing codebase in `@content/response_integrations/third_party/partner/Flare` alongside the requirement updates below. Implement the necessary fixes across the correct files in the repository.

---

### 1. Fix Action: "Explain Identifier Match"
* Bug Description: The action fails with the error message:
  `The requested Flare event or identifier was not found: leaked_credential/stealer_logs/d20e90d6c6e4db7526efff7ec8e4c4dc`
  even though the UID returns a valid response in the API docs playground.
* Endpoint Reference: `POST /firework/v4/events/explain-identifier`
  (https://api.docs.flare.io/api-reference/v4/endpoints/explain-identifier-event)
* Requirement:
  - Locate the manager/client class and fix the UID path variable parsing and URL encoding logic.
  - Ensure `metadata.uid` slashes (`/`) or path components are handled properly when constructing the request payload/path.

---

### 2. Fix Action: "Get Alert Details"
* Bug Description: Fails with: `Error executing action Flare - Get Alert Details. Reason: Invalid request to Flare. Check the connector filters and try again.`
* Endpoint Correction: Update the endpoint implementation to use:
  `GET /firework/v2/assets/groups/{asset_group_id}/alerts`
  (https://api.docs.flare.io/api-reference/v2/endpoints/identifiers/get-fireworkv2assetsgroups-alerts)
* UI / Schema Updates:
  - In the action's definition/metadata file, rename the parameter label `Alert ID*` to `Identifier ID*` (since this endpoint expects the Identifier / Asset Group ID).
  - Update the underlying Python script to pass this input as the `asset_group_id` path parameter.

---

### 3. Update Action: "Execute Event Action"
* Requirement:
  - Add `unremediate` to the supported action list.
  - Ensure the action options dropdown in the configuration metadata includes all 4 options:
    `remediate`, `ignore`, `unignore`, `unremediate`.
* Endpoint Reference: `POST /firework/v4/events/actions`

---

### 4. Update Action: "Get Event Field Details"
* Requirement:
  - Add supported expansion fields to the action parameters.
  - In the integration metadata, add/update the dropdown or multiselect choices with these exact options:
    `credentials`, `cookies`, `associated_events`, `leaked_files`, `leaked_file_extensions`, `secrets`, `secret_types`
* Endpoint Reference: `GET /events/v2/expand`

---

### 5. Endpoint Mapping Updates for Remaining Actions:
Update the core API client/manager class to route the following actions to their correct API endpoints:

1. Search Global Data:
   - Endpoint: `POST /firework/v4/global/_search`
   - Reference: https://api.docs.flare.io/api-reference/v4/endpoints/global-search

2. Set Identifier Status:
   - Endpoint: `POST /firework/v4/identifiers/{identifier_id}/status` (or `POST /firework/v4/identifiers/update`)
   - Reference: https://api.docs.flare.io/api-reference/v4/endpoints/update-identifier

3. Update Tenant Metadata:
   - Endpoint: `POST /firework/v4/events/tenant-metadata`
   - Reference: https://api.docs.flare.io/api-reference/v4/endpoints/public/update-tenant-metadata

4. Get Event AI Insights:
   - Endpoint: `GET /firework/v2/activities/{index}/{source}/{id}/ai-assistance`
   - Reference: https://api.docs.flare.io/api-reference/v2/endpoints/activities/get-fireworkv2activities--ai_assistance
   - Note: Extract `index`, `source`, and `id` by parsing `metadata.uid` from the event.for eg  "bot/russian_market/testbench_stealer_log_2026-09-30"
   index=bot,source=russian_market,id=testbench_stealer_log_2026-09-30

---

### Deliverables:
1. Updated API Client/Manager script with corrected URL routing, path variable parsing, and safe parameter handling.
2. Updated Action metadata/schema files with correct action display names, parameter labels, and dropdown choices.
3. Updated individual Action execution scripts reflecting the parameter changes.