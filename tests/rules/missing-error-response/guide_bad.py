"""Exception swallowed with pass and no error response."""


def refresh(store):
    try:
        store.reload()
    except Exception:
        pass
