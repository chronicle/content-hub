"""Update Case Description — Flare cases found by the ``Flare`` tag.

Cases without the Flare tag are dropped by BaseSyncJob before overview load.
For tagless / field-based discovery see ``TestUpdateCaseDescriptionByFields``.
"""

from __future__ import annotations

from TIPCommon.base.job.job_case import JobCase

from ..core import constants
from ..core.case_description import is_flare_case, product_ids_from_flare_case
from ..core.case_description_job import CaseDescriptionSyncJob


class UpdateCaseDescription(CaseDescriptionSyncJob):
    """Write Flare case descriptions for cases that have the Flare tag."""

    def __init__(self) -> None:
        super().__init__(
            job_name=constants.UPDATE_CASE_DESCRIPTION_SCRIPT_NAME,
            context_identifier=constants.UPDATE_CASE_DESCRIPTION_IDENTIFIER,
            tags_identifiers=[constants.VENDOR_NAME],
        )
        self.sync_limit = constants.CASES_SYNC_LIMIT
        self.product_alerts_limit = 0

    def _case_matches(self, job_case: JobCase) -> bool:
        return is_flare_case(job_case)

    def _product_ids(self, job_case: JobCase) -> list[str]:
        return product_ids_from_flare_case(job_case)


def main() -> None:
    UpdateCaseDescription().start()


if __name__ == "__main__":
    main()
