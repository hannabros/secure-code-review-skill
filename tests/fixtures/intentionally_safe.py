"""Safe counterparts used to check whether review candidates are contextualized."""

import ipaddress
import json
import sqlite3
import subprocess
from pathlib import Path


REPORT_ROOT = Path("/srv/reports").resolve()


def find_user(request, connection: sqlite3.Connection):
    username = request.args["username"]
    return connection.execute(
        "SELECT id, username FROM users WHERE username = ?", (username,)
    ).fetchall()


def ping_host(request):
    host = ipaddress.ip_address(request.args["host"])
    return subprocess.run(
        ["/sbin/ping", "-c", "1", str(host)],
        shell=False,
        check=True,
        timeout=5,
    )


def load_session(request):
    data = json.loads(request.body)
    if not isinstance(data, dict) or set(data) - {"user_id", "expires_at"}:
        raise ValueError("invalid session shape")
    return data


def download_report(request):
    candidate = (REPORT_ROOT / request.args["filename"]).resolve()
    if REPORT_ROOT not in candidate.parents:
        raise PermissionError("invalid report path")
    return candidate.read_bytes()


def user_email(repository, user_id):
    user = repository.one_or_none(user_id)
    if user is None:
        raise LookupError("user not found")
    return user.email


def fail_closed_on_authorization_error(authorize):
    try:
        authorize()
    except PermissionError as exc:
        raise RuntimeError("authorization unavailable") from exc
