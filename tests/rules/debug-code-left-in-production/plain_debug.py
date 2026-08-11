"""Debug output with no protected value: nothing to report."""

import logging

logger = logging.getLogger(__name__)


def summarize(rows):
    for index, row in enumerate(rows):
        logger.debug("row %s", index)
    return len(rows)
