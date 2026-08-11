"""Synthetic cross-function scope fixtures. Never execute."""


def resolve_blob(bucket):
    blob_name = bucket.get("blob")
    if blob_name is None:
        raise KeyError("missing blob")
    return blob_name.upper()


def format_blob(record):
    blob_name = record["blob"]
    return blob_name.strip()


def untouched(record):
    value = record["value"]
    return value.strip()
