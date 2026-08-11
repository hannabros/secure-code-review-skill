"""Synthetic short-circuit guard fixtures. Never execute."""


def normalized(payload):
    blob_name = payload.get("blob")
    if blob_name and isinstance(blob_name, str):
        return blob_name.strip()
    return ""


def upper_or_none(payload):
    value = payload.get("value")
    return value and value.upper()


def label(payload):
    tag = payload.get("tag")
    return tag.strip() if tag else "untagged"


def port_or_default(settings):
    port = settings.get("port", 8080)
    return port + 1


def mode(table):
    value = table.get("mode") or "safe"
    return value.upper()
