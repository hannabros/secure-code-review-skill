"""Returns None on failure; every caller treats None as failure."""


def decode_claims(raw):
    try:
        return backend.decode(raw)
    except Exception:
        return None


def handle(raw):
    claims = decode_claims(raw)
    if claims is None:
        raise PermissionError("invalid token")
    return claims
