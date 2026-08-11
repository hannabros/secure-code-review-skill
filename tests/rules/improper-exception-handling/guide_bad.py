"""Fail-open handler in a security-named function."""


def acquire_slot(client, name):
    try:
        return client.acquire(name)
    except Exception:
        return True
