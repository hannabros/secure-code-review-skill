"""Guide-shape detectors for controls that have no rule pack.

Each detector flags the code shape the Python 시큐어코딩 가이드 prints as its
"안전하지 않은 코드 예시". A hit is a candidate (kind python-ast) the reviewer
must disposition, never a verdict. tests/test_guide_examples.py holds the
guide's own examples as the regression set.
"""

from __future__ import annotations

import ast

from guide_call_shapes import CallShapes
from shape_helpers import (
    CHECKED_USES,
    CLIENT_ATTRS,
    ESCAPE_CALL,
    EXISTENCE_CHECKS,
    FUNCTION_STATE,
    LOCK_NAME,
    RESPONSE_NAME,
    UPLOAD_ATTRS,
    contains_name,
    contains_request_attr,
    contains_untrusted,
    dotted,
    is_http_call,
    private_mutables,
)


class GuideShapes(CallShapes):
    """Mixin for security_scan.Visitor; relies on its add(), tainted_names and dynamic_string_names."""

    def init_shapes(self) -> None:
        self.client_names: set[str] = set()
        self.upload_names: set[str] = set()
        self.download_names: set[str] = set()
        self.escaped_names: set[str] = set()
        self.download_uses: list[ast.Call] = []
        self.integrity_seen = False
        self.lock_depth = 0
        self.ldap_imported = False
        self.class_names: set[str] = set()
        self.private_mutables: list[set[str]] = []
        self.function_params: set[str] = set()

    # -- traversal hooks ---------------------------------------------------

    def visit_Module(self, node):
        self.class_names = {
            item.name for item in ast.walk(node) if isinstance(item, ast.ClassDef)
        }
        for item in ast.walk(node):
            modules = (
                [alias.name for alias in item.names]
                if isinstance(item, ast.Import)
                else []
            )
            if isinstance(item, ast.ImportFrom):
                modules = [item.module or ""]
            if any(module.split(".")[0] in ("ldap", "ldap3") for module in modules):
                self.ldap_imported = True
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        self.private_mutables.append(private_mutables(node))
        self.generic_visit(node)
        self.private_mutables.pop()

    def visit_With(self, node):
        locked = any(
            LOCK_NAME.search(ast.unparse(item.context_expr)) for item in node.items
        )
        self.lock_depth += locked
        self.generic_visit(node)
        self.lock_depth -= locked

    visit_AsyncWith = visit_With

    def visit_While(self, node):
        endless = isinstance(node.test, ast.Constant) and node.test.value in (True, 1)
        exits = (ast.Break, ast.Return, ast.Raise)
        if endless and not any(
            isinstance(item, exits) for stmt in node.body for item in ast.walk(stmt)
        ):
            self.add(
                node,
                "LOW",
                "unbounded-loop-or-recursion",
                "endless loop with no break, return or raise; confirm a bound, timeout or cancellation",
            )
        self.generic_visit(node)

    def visit_Return(self, node):
        value = node.value
        if (
            isinstance(value, ast.Attribute)
            and dotted(value.value) == "self"
            and self.private_mutables
            and value.attr in self.private_mutables[-1]
        ):
            self.add(
                node,
                "LOW",
                "mutable-private-data-returned",
                f"private mutable collection {value.attr} is returned without a copy",
            )
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if dotted(node) == "ssl.CERT_NONE":
            self.add(
                node,
                "HIGH",
                "improper-certificate-validation",
                "ssl.CERT_NONE disables peer certificate verification",
            )
        self.generic_visit(node)

    def enter_function(self, node) -> dict:
        saved = {name: getattr(self, name) for name in FUNCTION_STATE}
        self.client_names, self.upload_names, self.download_names = set(), set(), set()
        self.escaped_names, self.download_uses, self.integrity_seen = set(), [], False
        self.function_params = {
            arg.arg
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        }
        return saved

    def exit_function(self, node, saved: dict) -> None:
        if self.download_uses and not self.integrity_seen:
            self.add(
                self.download_uses[0],
                "HIGH",
                "code-download-without-integrity",
                "downloaded content is written or executed without a hash or signature check",
            )
        self._recursion(node)
        for name, value in saved.items():
            setattr(self, name, value)

    def _recursion(self, node) -> None:
        branching = (
            ast.If,
            ast.IfExp,
            ast.Try,
            ast.While,
            ast.For,
            ast.Match,
            ast.BoolOp,
        )
        calls_itself = any(
            isinstance(item, ast.Call)
            and (
                (isinstance(item.func, ast.Name) and item.func.id == node.name)
                or (
                    isinstance(item.func, ast.Attribute)
                    and item.func.attr == node.name
                    and dotted(item.func.value) == "self"
                )
            )
            for item in ast.walk(node)
        )
        if calls_itself and not any(
            isinstance(item, branching) for item in ast.walk(node)
        ):
            self.add(
                node,
                "MEDIUM",
                "unbounded-loop-or-recursion",
                f"{node.name} calls itself with no base case",
            )

    # -- statement shapes --------------------------------------------------

    def shape_assign(self, node: ast.Assign, names: set[str]) -> None:
        value = node.value
        if isinstance(value, ast.Call) and ESCAPE_CALL.search(dotted(value.func)):
            self.escaped_names |= names
        if contains_request_attr(value, CLIENT_ATTRS):
            self.client_names |= names
        if contains_request_attr(value, UPLOAD_ATTRS) or contains_name(
            value, self.upload_names
        ):
            self.upload_names |= names
        if contains_name(value, self.download_names) or any(
            isinstance(item, ast.Call) and is_http_call(dotted(item.func))
            for item in ast.walk(value)
        ):
            self.download_names |= names
        for target in node.targets:
            self._assign_target(node, target)

    def _assign_target(self, node: ast.Assign, target) -> None:
        value = node.value
        if (
            isinstance(target, ast.Subscript)
            and RESPONSE_NAME.search(dotted(target.value))
            and contains_untrusted(value, self.tainted_names)
        ):
            self.add(
                node,
                "MEDIUM",
                "http-response-splitting",
                "untrusted value is written to a response header; strip CR/LF or allowlist it",
            )
        if not isinstance(target, ast.Attribute):
            return
        if (
            target.attr == "check_hostname"
            and isinstance(value, ast.Constant)
            and value.value is False
        ):
            self.add(
                node,
                "HIGH",
                "improper-certificate-validation",
                "TLS hostname verification disabled",
            )
        self._shared_state_target(node, target)

    def _shared_state_target(self, node: ast.Assign, target: ast.Attribute) -> None:
        value = node.value
        owner = dotted(target.value)
        if (
            owner in self.class_names
            and self.function_params
            and contains_untrusted(value, self.tainted_names)
        ):
            self.add(
                node,
                "MEDIUM",
                "cross-session-data-exposure",
                f"request data is stored in class variable {owner}.{target.attr}, shared by every session",
            )
        if (
            owner == "self"
            and self.private_mutables
            and target.attr in self.private_mutables[-1]
            and isinstance(value, ast.Name)
            and value.id in self.function_params
        ):
            self.add(
                node,
                "LOW",
                "public-mutable-data-stored",
                f"caller-owned mutable argument {value.id} is stored in private {target.attr} without a copy",
            )

    def shape_if(self, node: ast.If) -> None:
        for item in ast.walk(node.test):
            if isinstance(item, ast.Compare) and self._client_compare(item):
                self.add(
                    node,
                    "HIGH",
                    "improper-security-input",
                    "a cookie or header value decides a branch; take the security decision from server-side state",
                )
                break
        if self.lock_depth:
            return
        checked = {
            ast.dump(call.args[0])
            for call in ast.walk(node.test)
            if isinstance(call, ast.Call)
            and dotted(call.func) in EXISTENCE_CHECKS
            and call.args
        }
        for stmt in node.body:
            for call in ast.walk(stmt):
                if (
                    isinstance(call, ast.Call)
                    and dotted(call.func) in CHECKED_USES
                    and call.args
                    and ast.dump(call.args[0]) in checked
                ):
                    self.add(
                        call,
                        "MEDIUM",
                        "toctou-race-condition",
                        "path is checked and then used without a lock; the file can change in between",
                    )
                    return

    def _client_compare(self, node: ast.Compare) -> bool:
        sides = [node.left, *node.comparators]
        client = any(
            contains_name(side, self.client_names)
            or contains_request_attr(side, CLIENT_ATTRS)
            for side in sides
        )
        return client and any(isinstance(side, ast.Constant) for side in sides)
