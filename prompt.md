Prompt:
Review and refactor my Google SecOps (Siemplify) custom Python connector script to ensure every fetched alert is reliably ingested as its own individual case without hitting single-run ingestion limits, Alert Overflow throttling, or unintended case grouping.

Make the following specific changes to my connector code:

Add Batch Limiting (MAX_ALERTS_PER_CYCLE): Introduce a configurable connector parameter (defaulting to 150 or 200) that caps the maximum number of AlertInfo objects passed to siemplify.return_package(alerts) in a single execution cycle.

Safe Checkpoint / Timestamp Advancement: Sort the fetched raw events chronologically by timestamp before processing. Only slice the top MAX_ALERTS_PER_CYCLE items, and update siemplify.save_timestamp() (or the state file/offset) strictly to the timestamp/ID of the last processed alert in that slice—never to the end of the entire fetched list or datetime.now()—so remaining alerts are cleanly picked up on the next connector run without data loss or duplicates.

Ensure 1-to-1 Case Creation (Prevent Grouping & Overflow):

Assign a unique ticket_id and display_id (e.g., using a unique event UUID or hash) to every AlertInfo object so SecOps does not group them into shared cases.

Ensure source_grouping_identifier is either unique per alert or omitted unless intentional grouping is desired.

Set is_overflow = False on AlertInfo (if supported by the SDK version) or add a parameter to toggle it, and log a clear warning if the batch size approaches the 50-alerts-per-10-minutes overflow threshold.

Error Handling & Logging: Wrap individual alert parsing in a try/except block so one malformed event doesn't abort the batch, and log the exact counts of fetched, sliced_for_package, and new_checkpoint_timestamp.