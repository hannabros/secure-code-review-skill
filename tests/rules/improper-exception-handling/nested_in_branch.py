import json


def as_text(payload):
    if isinstance(payload, (dict, list)):
        text = json.dumps(payload)
    else:
        def _default(o):
            try:
                return o.model_dump()
            except Exception:
                return str(o)
        text = json.dumps(payload, default=_default)
    return text
