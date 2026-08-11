"""Debug output writes an API key and the request headers."""

import logging

logger = logging.getLogger(__name__)


def call(session, params, headers):
    logger.debug("Parameters: %s", params["api_key"])
    logger.debug("Headers: %s", headers)
    return session.get("/v1", params=params, headers=headers)
