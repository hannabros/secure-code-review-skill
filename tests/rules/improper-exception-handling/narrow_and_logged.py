"""Narrow clause, logged, re-raised: produces nothing."""

import logging

logger = logging.getLogger(__name__)


def parse_amount(raw):
    try:
        return int(raw)
    except ValueError as exc:
        logger.warning("bad amount: %s", exc)
        raise
