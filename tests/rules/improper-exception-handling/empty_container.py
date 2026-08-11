"""Security pattern loader that returns an empty mapping on failure."""


def load_mask_patterns(path):
    try:
        return read_json(path)
    except Exception:
        return {}
