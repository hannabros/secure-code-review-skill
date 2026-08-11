"""Synthetic fixed fixtures for null-pointer-dereference. Never execute."""
import re


def report_owner(registry, key):
    entry = registry.one_or_none(key)
    if entry is None:
        raise LookupError("entry missing")
    return entry.owner


def first_digit(text):
    matched = re.search(r"\d+", text)
    if not matched:
        return ""
    return matched.group(0)


def next_port(settings):
    port = settings.get("port", 8080)
    return port + 1


def run_handler(handlers, name):
    handler = handlers.get(name)
    if handler is not None:
        return handler()
    return None


def tag_count(payload):
    tags = payload.get("tags") or []
    total = 0
    for tag in tags:
        total += 1
    return total


def first_item(items):
    bucket = items.get("first")
    return bucket[0] if bucket else None
