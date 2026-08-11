"""Returns None on failure with no same-file caller: undetermined."""


def load_policy(name):
    try:
        return store.fetch(name)
    except Exception:
        return None
