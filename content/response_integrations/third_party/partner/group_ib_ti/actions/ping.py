from __future__ import annotations

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler

from ..core.config import Config
from ..core.enrichment import GRAPH_GRANT
from ..core.errors import classify
from ..core.feed import FEED_LIMITS
from ..core.imc import IMC_GRANT
from ..core.utils_manager import GIBConnector

# Every API route this integration calls: the feeds of the per-feed cap table (connectors, Search TI, Search
# Compromised Email, Search CVE, Enrich IoC over ioc/primary), the WHOIS route, the two scoring routes and the IMC
# incidents entry (a non-feed grant-list entry, like utils/graph). The retired mapping parser's table is
# not the reference any more - it lacked ioc/primary and named the legacy ioc/common;
# the actions' 403 and 404 messages send the operator here.
SCORING_ROUTES = ("scoring/ip", "scoring/domain")
SUPPORTED_ROUTES: frozenset[str] = frozenset(FEED_LIMITS) | {GRAPH_GRANT, IMC_GRANT, *SCORING_ROUTES}


@output_handler
def main() -> None:
    # Google Chronicle base class initialization
    siemplify = SiemplifyAction()

    # Google Chronicle base class set up
    siemplify.script_name = Config.GC_PING

    # Get poller
    poller = GIBConnector(siemplify).init_action_poller()

    output_message = "Successfully connected to the Group-IB TI API."
    connectivity_result = True
    status = EXECUTION_STATE_COMPLETED
    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    try:
        granted = poller.send_request(endpoint="user/granted_collections") or []
        siemplify.LOGGER.info("Connection to API established, performing action {}".format(Config.GC_PING))

        # The grant list names every API route the account may call (aliases, admin and
        # lookup routes included); `supported` is the part this integration actually calls, and
        # `mapped_but_not_granted` the routes it calls that this account lacks.
        # `validate_response` checks the list, not its elements: a string or null entry is ignored, not a crash
        # (`_grants_graph` in core/enrichment.py tolerates it the same way).
        granted_names = {entry.get("collection") for entry in granted if isinstance(entry, dict)}
        supported = sorted(granted_names & SUPPORTED_ROUTES)
        unsupported_mapped = sorted(SUPPORTED_ROUTES - granted_names)
        output_message = (
            "Successfully connected to the Group-IB TI API. {} of the {} routes this integration calls are granted "
            "to the account.".format(len(supported), len(SUPPORTED_ROUTES))
        )
        siemplify.result.add_result_json({
            "supported_collections": supported,
            "mapped_but_not_granted": unsupported_mapped,
            "granted_collections": granted,
        })

    except Exception as e:
        failure = classify(e)
        output_message = "Failed to connect to the Group-IB TI API. {}".format(
            failure.action_message if failure else "An error occurred: {}".format(e)
        )
        connectivity_result = False
        if failure is None:
            siemplify.LOGGER.exception(e)  # an error the classifier does not know: the stack is the information
        else:
            siemplify.LOGGER.error(
                "Connection to API failed, performing action {}: {}".format(Config.GC_PING, output_message)
            )
        status = EXECUTION_STATE_FAILED

    siemplify.end(output_message, connectivity_result, status)


if __name__ == "__main__":
    main()
