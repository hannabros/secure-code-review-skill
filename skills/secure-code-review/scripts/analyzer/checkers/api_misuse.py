"""Local-proof checkers for API misuse shapes the guide names outright.

Five packs share one traversal: weak hash algorithms, non-cryptographic
randomness, hardcoded secrets, unreleased file handles, and parameters that
reach a filesystem sink. Each shape is decided by its use context, not by the
call alone: md5 over a password is a weakness, md5 for a cache key is a guide
violation (advisory), md5 with usedforsecurity=False is nothing.
"""

from __future__ import annotations

import ast
import re

from ..evidence import Evidence
from ..structure import iter_scope_nodes

WEAK = "weak-cryptography"
RANDOM = "insecure-randomness"
HARDCODED = "hardcoded-sensitive-information"
RESOURCE = "improper-resource-release"
PATH = "path-traversal-resource-injection"
MINIMUM_SECRET_LENGTH = 8

WEAK_HASH_CALLS = {"hashlib.md5", "hashlib.sha1", "md5", "sha1", "MD5.new", "SHA.new", "SHA1.new"}
WEAK_CIPHER_CALLS = {"DES.new", "DES3.new", "ARC4.new", "Blowfish.new", "ARC2.new"}
RANDOM_CALLS = {
    "random.random", "random.randint", "random.choice", "random.choices", "random.randrange",
    "random.uniform", "random.getrandbits", "random.sample", "random.shuffle", "random.randbytes",
}
FILE_SINKS = {
    "open", "os.remove", "os.unlink", "os.makedirs", "os.mkdir", "os.rmdir", "os.rename",
    "shutil.rmtree", "shutil.copy", "shutil.move", "FileResponse", "send_file", "send_from_directory",
}
PATH_BUILDERS = {"os.path.join", "Path", "pathlib.Path", "os.path.abspath", "os.path.realpath"}
PATH_METHOD_SINKS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "mkdir"}
UNTRUSTED_ROOTS = {"request", "params", "form", "payload", "body", "query"}

# Use context that turns a weak hash or non-crypto random into a security weakness.
SECURITY_USE = re.compile(
    r"password|passwd|secret|token|nonce|salt|otp|session|csrf|signature|hmac|auth"
    r"|credential|api_?key|private_?key|verif|integrity|license|reset|activation",
    re.IGNORECASE,
)
SECRET_NAME = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|secret|token|api_?key|private_?key|client_secret"
    r"|access_key|secret_key|credential|auth)s?$",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"[<>{}$*]|your|example|dummy|changeme|placeholder|xxx|todo|redacted|\bnone\b|\btest\b|\bfake\b|sample",
    re.IGNORECASE,
)
PATH_GUARD_CALL = re.compile(r"safe|sanitiz|secure|basename|normaliz|validate|clean|strict|is_relative_to", re.IGNORECASE)
ENTRY_POINT_DECORATOR = re.compile(r"route|\.get|\.post|\.put|\.delete|\.patch|websocket|\btool\b|command|task|endpoint|handler", re.IGNORECASE)
PATH_GUARD_TEST = re.compile(r"startswith|is_relative_to|commonpath|commonprefix|\.\.|realpath|abspath|resolve\(|parents|relative_to")


def _dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _identifiers(node: ast.AST) -> str:
    parts = []
    for item in ast.walk(node):
        if isinstance(item, ast.Name):
            parts.append(item.id)
        elif isinstance(item, ast.Attribute):
            parts.append(item.attr)
        elif isinstance(item, ast.Constant) and isinstance(item.value, str):
            parts.append(item.value)
    return " ".join(parts)


class ApiMisuseChecker:
    """Structural checker. See walk.STRUCTURAL_CHECKER_CLASSES for the protocol."""

    RULE_IDS = (WEAK, RANDOM, HARDCODED, RESOURCE, PATH)

    def __init__(self, packs: dict, filename: str, tree: ast.Module):
        self.packs = packs
        self.filename = filename
        self.tree = tree
        self.evidence: list[Evidence] = []
        self.syntactic: list[Evidence] = []
        # Same-file helpers whose parameter reaches a file sink unguarded:
        # short name -> {param: sink line}. Lets an entry point that passes
        # request input into such a helper be reported at the helper's sink.
        # ponytail: one hop, same file; a helper calling a helper is not followed.
        self.helper_sinks: dict[str, dict[str, int]] = {}
        self.helper_params: dict[str, list[str]] = {}
        if PATH in packs:
            self._summarize_helpers(tree)

    def _summarize_helpers(self, tree: ast.Module) -> None:
        saved = self.evidence, self.syntactic
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            self.evidence, self.syntactic = [], []
            self.check_scope(node.name, node)
            params = [a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]]
            sinks = {
                item.source_desc: item.sink_line
                for item in self.syntactic
                if item.rule_id == PATH and item.verdict_hint == "advisory" and item.source_desc in params
            }
            if sinks:
                self.helper_sinks[node.name] = sinks
                self.helper_params[node.name] = params
        self.evidence, self.syntactic = saved

    # -- protocol ---------------------------------------------------------

    def check_scope(self, qualname: str, node: ast.AST) -> None:
        self.qualname = qualname
        self.parent: dict[int, ast.AST] = {}
        nodes = list(iter_scope_nodes(node))
        for item in nodes:
            for child in ast.iter_child_nodes(item):
                self.parent.setdefault(id(child), item)
        params: set[str] = set()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = {a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]} - {"self", "cls"}
            if node.args.vararg:
                params.add(node.args.vararg.arg)
            if node.args.kwarg:
                params.add(node.args.kwarg.arg)
        tainted = set(params) | UNTRUSTED_ROOTS
        # Derived name -> the parameter or request root it came from, so a
        # helper summary can be keyed by parameter rather than by local alias.
        self.origin: dict[str, str] = {name: name for name in tainted}
        # A plain helper's parameter has an unknown caller: local proof stops at
        # advisory. A route/tool entry point receives the request directly.
        self.entry_point = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            ENTRY_POINT_DECORATOR.search(ast.unparse(d)) for d in node.decorator_list
        )
        self.request_names = set(UNTRUSTED_ROOTS)
        guarded_names: set[str] = set()
        opened: dict[str, ast.Call] = {}
        closed: set[str] = set()
        closed_in_finally: set[str] = set()

        for item in nodes:
            if isinstance(item, (ast.Assign, ast.AnnAssign)):
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                names = {t.id for t in targets if isinstance(t, ast.Name)}
                value = item.value
                if value is None:
                    continue
                if _names(value) & tainted:
                    tainted |= names
                    root = self.origin.get(sorted(_names(value) & tainted)[0], "")
                    for name in names:
                        self.origin.setdefault(name, root)
                    if _names(value) & self.request_names:
                        self.request_names |= names
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    for name in names:
                        self._hardcoded(item, name, value)
                if isinstance(value, ast.Call) and _dotted(value.func) in ("open", "socket.socket") and names:
                    opened[next(iter(names))] = value
            elif isinstance(item, ast.If):
                if PATH_GUARD_TEST.search(ast.unparse(item.test)):
                    guarded_names |= _names(item.test)
            elif isinstance(item, ast.Try):
                for stmt in item.finalbody:
                    for call in ast.walk(stmt):
                        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "close":
                            closed_in_finally |= _names(call.func.value)
            elif isinstance(item, ast.Dict):
                for key, value in zip(item.keys, item.values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str) and isinstance(value, ast.Constant) and isinstance(value.value, str):
                        self._hardcoded(value, key.value, value)
            elif isinstance(item, ast.Call):
                self._call(item, tainted, guarded_names)
                self._helper_call(item, tainted)
                if isinstance(item.func, ast.Attribute) and item.func.attr == "close":
                    closed |= _names(item.func.value)
                for keyword in item.keywords:
                    if keyword.arg and isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
                        self._hardcoded(keyword.value, keyword.arg, keyword.value)

        for name, call in opened.items():
            if name in closed_in_finally:
                self._emit(RESOURCE, call, "call", f"{name} is closed in a finally block", "false_positive", syntactic=True)
            elif name in closed:
                self._emit(RESOURCE, call, "call", f"{name} is closed, but not in a finally block or with statement, so an exception leaks it", "advisory")
            else:
                self._emit(RESOURCE, call, "call", f"{name} is opened and never closed in this scope", "confirmed")

    # -- shapes -----------------------------------------------------------

    def _call(self, call: ast.Call, tainted: set[str], guarded: set[str]) -> None:
        name = _dotted(call.func)
        if name in WEAK_HASH_CALLS or name in WEAK_CIPHER_CALLS or (name == "hashlib.new" and self._first_literal(call) in ("md5", "sha1")):
            if any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False for k in call.keywords):
                self._emit(WEAK, call, "call", f"{name} declares usedforsecurity=False", "false_positive", syntactic=True)
            elif name in WEAK_CIPHER_CALLS:
                self._emit(WEAK, call, "call", f"{name} is a broken cipher; use AES-GCM or ChaCha20-Poly1305", "confirmed")
            elif self._security_use(call):
                self._emit(WEAK, call, "call", f"{name} protects a security value ({self._security_use(call)})", "confirmed")
            else:
                self._emit(WEAK, call, "call", f"{name} used for a non-security identifier; still a guide violation", "advisory", syntactic=True)
        elif name in RANDOM_CALLS:
            use = self._security_use(call)
            if use:
                self._emit(RANDOM, call, "call", f"{name} generates a security value ({use}); use secrets", "confirmed")
            else:
                self._emit(RANDOM, call, "call", f"{name} in a non-security context; confirm it never feeds a token or key", "advisory", syntactic=True)
        elif name in FILE_SINKS or (isinstance(call.func, ast.Attribute) and call.func.attr in PATH_METHOD_SINKS and name not in FILE_SINKS):
            arguments = list(call.args)
            if isinstance(call.func, ast.Attribute) and name not in FILE_SINKS:
                arguments = [call.func.value]  # `Path(x).open()`: the receiver is the path
            if not arguments:
                return
            path_arg = arguments[0]
            names = _names(path_arg)
            if not names & tainted:
                return
            source = sorted(names & tainted)[0]
            root = self.origin.get(source, source)
            if names & guarded or self._guard_call(path_arg):
                self._emit(PATH, call, "call", "path argument is validated by a guard before reaching the sink", "false_positive", syntactic=True)
            elif self.entry_point or names & self.request_names:
                self._emit(PATH, call, "call", f"request-controlled value {source!r} reaches {name} without a trust-root check", "needs_review", source=root)
            else:
                self._emit(PATH, call, "call", f"parameter {source!r} reaches {name} without a trust-root check; caller trust unknown", "advisory", syntactic=True, source=root)

    def _helper_call(self, call: ast.Call, tainted: set[str]) -> None:
        """Entry point passes request input into a same-file helper whose parameter reaches a sink."""
        name = _dotted(call.func)
        sinks = self.helper_sinks.get(name)
        if not sinks or name == self.qualname.rsplit(".", 1)[-1]:
            return
        params = self.helper_params[name]
        passed = {params[i]: arg for i, arg in enumerate(call.args) if i < len(params)}
        passed.update({k.arg: k.value for k in call.keywords if k.arg})
        for param, sink_line in sinks.items():
            value = passed.get(param)
            if value is None:
                continue
            names = _names(value) & tainted
            if not names or not (self.entry_point or names & self.request_names):
                continue
            source = sorted(names)[0]
            self.evidence.append(
                Evidence(
                    rule_id=PATH,
                    file=self.filename,
                    function=self.qualname,
                    source_line=call.lineno,
                    source_desc=source,
                    sink_line=sink_line,
                    sink_kind="call",
                    sink_desc=f"request-controlled value {source!r} is passed to {name}({param}) which reaches a file sink at line {sink_line} without a trust-root check",
                    unguarded_path=f"line {call.lineno}: {source!r} -> {name}({param}) -> sink at line {sink_line}",
                    confidence="medium",
                    severity="medium",
                    verdict_hint="needs_review",
                )
            )

    def _hardcoded(self, node: ast.AST, name: str, value: ast.Constant) -> None:
        if not SECRET_NAME.search(name):
            return
        text = value.value
        if not text:
            self._emit(HARDCODED, node, "literal", f"{name} is assigned an empty string, not a secret", "false_positive", syntactic=True)
        elif PLACEHOLDER.search(text):
            self._emit(HARDCODED, node, "literal", f"{name} holds a placeholder value", "false_positive", syntactic=True)
        elif len(text) < MINIMUM_SECRET_LENGTH:
            # The guide's own example is passwd='1234': short is not the same as harmless.
            self._emit(HARDCODED, node, "literal", f"{name} holds a short literal of {len(text)} characters (value redacted); confirm whether it is a live credential", "needs_review")
        else:
            self._emit(HARDCODED, node, "literal", f"{name} holds a literal secret of {len(text)} characters (value redacted)", "confirmed")

    # -- helpers ----------------------------------------------------------

    def _first_literal(self, call: ast.Call) -> str:
        if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
            return call.args[0].value
        return ""

    def _security_use(self, call: ast.Call) -> str:
        """Nearest use context: assignment target, enclosing function, or argument names."""
        haystack = [self.qualname.rsplit(".", 1)[-1], _identifiers(call)]
        node = call
        while id(node) in self.parent:
            node = self.parent[id(node)]
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                haystack.extend(_dotted(t) for t in targets)
                break
            if isinstance(node, ast.Return):
                break
        match = SECURITY_USE.search(" ".join(haystack))
        return match.group(0) if match else ""

    def _guard_call(self, node: ast.AST) -> bool:
        return any(
            isinstance(item, ast.Call) and PATH_GUARD_CALL.search(_dotted(item.func))
            for item in ast.walk(node)
        )

    def _emit(self, rule_id: str, node: ast.AST, kind: str, description: str, verdict: str, syntactic: bool = False, source: str = "") -> None:
        if rule_id not in self.packs:
            return
        line = getattr(node, "lineno", 1)
        target = self.syntactic if syntactic else self.evidence
        target.append(
            Evidence(
                rule_id=rule_id,
                file=self.filename,
                function=self.qualname,
                source_line=line,
                source_desc=source or description.split(" ", 1)[0],
                sink_line=line,
                sink_kind=kind,
                sink_desc=description,
                unguarded_path=f"line {line}: {description}",
                confidence="low" if syntactic else ("high" if verdict == "confirmed" else "medium"),
                severity={"confirmed": "high", "advisory": "low", "needs_review": "medium", "false_positive": "low"}[verdict],
                verdict_hint=verdict,
                method="python-syntactic" if syntactic else "python-analyzer",
            )
        )
