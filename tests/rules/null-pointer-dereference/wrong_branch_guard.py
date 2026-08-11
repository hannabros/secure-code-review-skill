"""Synthetic wrong-branch guard fixtures. Never execute."""


def inverted_check(registry, key):
    entry = registry.one_or_none(key)
    if entry is None:
        return entry.owner
    return "known"


def guard_on_else(registry, key):
    entry = registry.one_or_none(key)
    if entry is not None:
        return "known"
    else:
        return entry.owner
