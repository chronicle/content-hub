"""TI IMC Incidents Connector: one case per Group-IB IMC incident, upserted on the incident id.

Per run (core/imc.py):

1. read the checkpoint from the connector context: the ``syncToken`` stored verbatim, the newest ``updatedAt``
   consumed, the filter fingerprint and the re-sync counter;
2. a first run (no token, or changed filters) and a periodic re-sync send ``filter.updatedAtFrom`` = the earlier of the
   stored position minus 5 minutes and now minus ``First Run Window Days`` (a connector that never ran: now minus the
   window); a resumed run sends the token only;
3. drain ``imc/incidents/updated`` page by page (100 incidents a page, the server's size) at 1 request/s, bounded by
   ``Max incidents per run`` and by 60 % of ``PythonProcessTimeout``, masking every page as it arrives;
4. a rejected token (HTTP 400) drops the checkpoint and re-synchronises once in the same run; a 404 on the feed, a
   credentials failure or a failure with nothing consumed end the run with an ERROR row naming the cause and no alert
   (a Test run raises it); a failure mid-run keeps the pages that arrived and their token;
5. one ``AlertInfo`` per distinct incident id (the newest copy wins), grouped on the id so a re-delivery updates the
   case; the rule's priority mapped through an explicit table; the token saved once, after the drain.

Only counts, page counts, the token's length, incident and rule ids and failure classes are logged.
"""

from __future__ import annotations

from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.connector_common import run_connector
from ..core.imc import run_incidents_connector


@output_handler
def main() -> None:
    run_connector(Config.GC_IMC_CONNECTOR_SCRIPT_NAME, run_incidents_connector)


if __name__ == "__main__":
    main()
