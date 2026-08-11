"""Masking failure is swallowed and the original value continues downstream."""


def apply_mask(payload):
    masked = mask_secrets(payload.content)
    try:
        payload.content = masked
    except Exception:
        pass
    return payload
