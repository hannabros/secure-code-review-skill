"""Intentionally vulnerable code-review fixture. Never deploy or execute."""

import pickle
import sqlite3
import subprocess
from pathlib import Path


REPORT_ROOT = Path("/srv/reports")
API_TOKEN = "fixture-hardcoded-token"


def find_user(request, connection: sqlite3.Connection):
    username = request.args["username"]
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    return connection.execute(query).fetchall()


def ping_host(request):
    host = request.args["host"]
    return subprocess.run(f"ping -c 1 {host}", shell=True)


def calculate(request):
    expression = request.form["expression"]
    return eval(expression)


def load_session(request):
    serialized = request.body
    return pickle.loads(serialized)


def download_report(request):
    filename = request.args["filename"]
    return (REPORT_ROOT / filename).read_bytes()


def user_email(repository, user_id):
    user = repository.one_or_none(user_id)
    return user.email


def ignore_authorization_failure(authorize):
    try:
        authorize()
    except Exception:
        pass
