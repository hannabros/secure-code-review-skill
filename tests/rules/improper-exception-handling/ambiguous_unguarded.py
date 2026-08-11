"""Returns None on failure; a caller dereferences it without checking."""


def load_policy(name):
    try:
        return store.fetch(name)
    except Exception:
        return None


def apply(name):
    policy = load_policy(name)
    return policy.rules
