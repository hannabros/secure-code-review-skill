"""Handler continues the loop, dropping the failed item silently."""


def refresh_all(items):
    results = []
    for item in items:
        try:
            results.append(item.reload())
        except Exception:
            continue
    return results
