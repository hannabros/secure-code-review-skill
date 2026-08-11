"""Handler logs and falls through with no error response."""

import logging

logger = logging.getLogger(__name__)


def refresh(store):
    try:
        store.reload()
    except Exception as exc:
        logger.warning("reload failed: %s", exc)
