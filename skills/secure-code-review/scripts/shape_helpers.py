"""AST helpers and vocabulary shared by the guide-shape detectors."""

from __future__ import annotations

import ast
import io
import re
import tokenize

HTTP_CLIENTS = {"requests", "httpx"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request"}
SQL_SINKS = {"execute", "executemany", "raw"}
REDIRECTS = {
    "redirect",
    "HttpResponseRedirect",
    "HttpResponsePermanentRedirect",
    "RedirectResponse",
}
LDAP_SEARCHES = {"search", "search_s", "search_st", "search_ext", "search_ext_s"}
CLIENT_ATTRS = {"COOKIE", "COOKIES", "cookies", "headers", "META"}
UPLOAD_ATTRS = {"FILES", "files"}
EXISTENCE_CHECKS = {"os.path.exists", "os.path.isfile", "os.path.isdir", "os.access"}
CHECKED_USES = {
    "open",
    "os.remove",
    "os.unlink",
    "os.rename",
    "shutil.rmtree",
    "shutil.move",
    "shutil.copy",
}
KEY_GENERATORS = {
    "RSA.generate",
    "DSA.generate",
    "rsa.generate_private_key",
    "dsa.generate_private_key",
}
WEAK_CURVES = {
    "secp192r1",
    "secp160r1",
    "prime192v1",
    "p-192",
    "sect163k1",
    "secp112r1",
}
FIXED_WIDTH_MATH = {"power", "multiply", "prod", "cumprod", "add", "sum", "cumsum"}
MUTABLE_FACTORIES = {"list", "dict", "set", "bytearray"}
# Per-function facts, saved and reset at each function boundary.
FUNCTION_STATE = (
    "client_names",
    "upload_names",
    "download_names",
    "escaped_names",
    "download_uses",
    "integrity_seen",
    "function_params",
)
MINIMUM_ASYMMETRIC_KEY_BITS = 2048
WORLD_WRITABLE = 0o002

PASSWORD_NAME = re.compile(r"passw|pwd|(?:^|_)pw(?:$|_)", re.IGNORECASE)
ESCAPE_CALL = re.compile(r"escape|quote|sanitiz", re.IGNORECASE)
PROTECTED_NAME = re.compile(r"hash|enc|digest|crypt|salt", re.IGNORECASE)
RESPONSE_NAME = re.compile(r"(?:^|[._])(?:res|resp|response|headers)$", re.IGNORECASE)
LOCK_NAME = re.compile(r"lock|mutex|semaphore", re.IGNORECASE)
INTEGRITY_NAME = re.compile(
    r"hashlib|hmac|verify|checksum|signature|digest", re.IGNORECASE
)
FIXED_WIDTH_DTYPE = re.compile(r"u?int(?:8|16|32|64)$")
# ponytail: a comment is a secret only when the value has a digit or a quote;
# "# token: str" stays quiet, "# passwd = passw0rd" is flagged.
COMMENT_SECRET = re.compile(
    r"\b(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|private[_-]?key)\b\s*[=:]\s*(?=\S*[\d'\"])\S+",
    re.IGNORECASE,
)


def dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def last_segment(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def assigned_names(node) -> set[str]:
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, (ast.Tuple, ast.List)):
        return {name for item in node.elts for name in assigned_names(item)}
    return set()


def contains_name(node, names) -> bool:
    return any(
        isinstance(item, ast.Name) and item.id in names for item in ast.walk(node)
    )


def contains_untrusted(node, tainted_names) -> bool:
    return contains_name(node, tainted_names | {"request", "argv", "environ"})


def contains_request_attr(node, attrs) -> bool:
    """`request.COOKIES`, `self.request.files`: an attribute of the inbound request."""
    return any(
        isinstance(item, ast.Attribute)
        and item.attr in attrs
        and last_segment(dotted(item.value)) == "request"
        for item in ast.walk(node)
    )


def dynamic_string(node) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("format", "join")
    )


def is_http_call(name: str) -> bool:
    base, _, method = name.rpartition(".")
    return (base in HTTP_CLIENTS and method in HTTP_METHODS) or last_segment(
        name
    ) == "urlopen"


def keyword_disabled(node: ast.Call, name: str) -> bool:
    """True when the keyword is absent or a literal False/None; a variable counts as set."""
    for keyword in node.keywords:
        if keyword.arg == name:
            return isinstance(keyword.value, ast.Constant) and not keyword.value.value
    return True


def keyword_constant(node: ast.Call, name: str):
    for keyword in node.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            return keyword.value.value
    return None


def _is_mutable(node) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set)):
        return True
    return isinstance(node, ast.Call) and dotted(node.func) in MUTABLE_FACTORIES


def _is_private(name: str) -> bool:
    return name.startswith("__") and not name.endswith("__")


def private_mutables(class_node: ast.ClassDef) -> set[str]:
    """Name-mangled attributes of a class that hold a mutable collection."""
    names: set[str] = set()
    for node in ast.walk(class_node):
        if not isinstance(node, ast.Assign) or not _is_mutable(node.value):
            continue
        for target in node.targets:
            name = (
                target.id
                if isinstance(target, ast.Name)
                else getattr(target, "attr", "")
            )
            if _is_private(name):
                names.add(name)
    return names


def comment_candidates(source: str) -> list[tuple]:
    """Credentials left in comments: (line, severity, control_id, message)."""
    items = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return items
    for token in tokens:
        if token.type == tokenize.COMMENT and COMMENT_SECRET.search(token.string):
            items.append(
                (
                    token.start[0],
                    "MEDIUM",
                    "sensitive-information-in-comments",
                    "comment holds a credential-like assignment; remove it and redact before reporting",
                )
            )
    return items
