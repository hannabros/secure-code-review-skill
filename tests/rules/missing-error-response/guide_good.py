"""Exception converted into an explicit error response."""


def refresh(store):
    try:
        store.reload()
    except OSError as exc:
        raise RuntimeError("reload failed") from exc
