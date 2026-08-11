"""Fail-closed handler: narrow clause, logged, re-raised."""

import logging

logger = logging.getLogger(__name__)


def acquire_slot(client, name):
    try:
        return client.acquire(name)
    except OSError as exc:
        logger.error("acquire failed: %s", exc)
        raise
