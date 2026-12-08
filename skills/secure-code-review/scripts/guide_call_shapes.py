"""Call-level guide shapes: one method per group of related controls."""

from __future__ import annotations

import ast

from shape_helpers import (
    FIXED_WIDTH_DTYPE,
    FIXED_WIDTH_MATH,
    INTEGRITY_NAME,
    KEY_GENERATORS,
    LDAP_SEARCHES,
    MINIMUM_ASYMMETRIC_KEY_BITS,
    PASSWORD_NAME,
    PROTECTED_NAME,
    REDIRECTS,
    WEAK_CURVES,
    WORLD_WRITABLE,
    contains_name,
    contains_untrusted,
    dotted,
    dynamic_string,
    is_http_call,
    keyword_constant,
    keyword_disabled,
    last_segment,
)


class CallShapes:
    """Mixin; relies on add(), tainted_names, dynamic_string_names and the GuideShapes state."""

    def shape_call(self, node: ast.Call, name: str) -> None:
        self._injection_calls(node, last_segment(name))
        self._input_handling_calls(node, last_segment(name))
        self._transport_calls(node, name, last_segment(name))
        self._crypto_calls(node, name)
        self._resource_calls(node, name, last_segment(name))
        self._download_use(node, name, last_segment(name))

    def only_escaped(self, node) -> bool:
        """Every variable interpolated into the string went through an escape call."""
        names = {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}
        return bool(names) and names <= self.escaped_names

    def _is_dynamic(self, node) -> bool:
        return dynamic_string(node) or (
            isinstance(node, ast.Name) and node.id in self.dynamic_string_names
        )

    def _injection_calls(self, node: ast.Call, last: str) -> None:
        first = node.args[0] if node.args else None
        if (
            last in REDIRECTS
            and first is not None
            and contains_untrusted(first, self.tainted_names)
        ):
            self.add(
                node,
                "MEDIUM",
                "untrusted-url-redirect",
                "redirect target comes from the request; allowlist the destination",
            )
        if last == "xpath" and first is not None and self._is_dynamic(first):
            self.add(
                node,
                "HIGH",
                "xml-injection",
                "XPath query is built from a dynamic string; bind variables instead",
            )
        if (
            self.ldap_imported
            and last in LDAP_SEARCHES
            and any(self._is_dynamic(arg) for arg in node.args)
        ):
            self.add(
                node,
                "HIGH",
                "ldap-injection",
                "LDAP filter is built from a dynamic string; escape filter characters",
            )
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        if (
            last == "format"
            and isinstance(receiver, ast.Name)
            and receiver.id in self.tainted_names
        ):
            self.add(
                node,
                "MEDIUM",
                "format-string-injection",
                "request-controlled string is used as the format template",
            )

    def _input_handling_calls(self, node: ast.Call, last: str) -> None:
        if last == "save" and any(
            contains_name(arg, self.upload_names) for arg in node.args
        ):
            self.add(
                node,
                "MEDIUM",
                "dangerous-file-upload",
                "uploaded file is saved; verify size, count, extension and content type first",
            )
        if (
            last == "setFeature"
            and len(node.args) == 2
            and dotted(node.args[0]).endswith(
                ("feature_external_ges", "feature_external_pes")
            )
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value is True
        ):
            self.add(
                node,
                "HIGH",
                "xml-external-entity",
                "XML parser enables external entities",
            )
        if last == "XMLParser" and keyword_constant(node, "resolve_entities") is True:
            self.add(
                node,
                "HIGH",
                "xml-external-entity",
                "XML parser resolves external entities",
            )
        if last == "execute" and any(
            isinstance(item, ast.Name)
            and PASSWORD_NAME.search(item.id)
            and not PROTECTED_NAME.search(item.id)
            for arg in node.args[1:]
            for item in ast.walk(arg)
        ):
            self.add(
                node,
                "HIGH",
                "unencrypted-sensitive-information",
                "a password value is stored without hashing or encryption",
            )

    def _transport_calls(self, node: ast.Call, name: str, last: str) -> None:
        if is_http_call(name):
            targets = [
                *node.args[:2],
                *(k.value for k in node.keywords if k.arg == "url"),
            ]
            if any(contains_untrusted(arg, self.tainted_names) for arg in targets):
                self.add(
                    node,
                    "HIGH",
                    "server-side-request-forgery",
                    "outbound request URL comes from the request; allowlist the destination",
                )
        if keyword_constant(node, "verify") is False:
            self.add(
                node,
                "HIGH",
                "improper-certificate-validation",
                "TLS certificate verification disabled",
            )
        if name == "ssl._create_unverified_context":
            self.add(
                node,
                "HIGH",
                "improper-certificate-validation",
                "unverified TLS context",
            )
        if last == "set_cookie":
            if keyword_disabled(node, "secure") or keyword_disabled(node, "httponly"):
                self.add(
                    node,
                    "MEDIUM",
                    "cookie-information-exposure",
                    "cookie set without secure=True and httponly=True; also check max_age",
                )
            if len(node.args) > 1 and contains_untrusted(
                node.args[1], self.tainted_names
            ):
                self.add(
                    node,
                    "MEDIUM",
                    "http-response-splitting",
                    "untrusted value is written to a cookie header",
                )

    def _crypto_calls(self, node: ast.Call, name: str) -> None:
        identifiers = " ".join(
            item.id
            for arg in node.args
            for item in ast.walk(arg)
            if isinstance(item, ast.Name)
        )
        if (
            name.startswith("hashlib.")
            and PASSWORD_NAME.search(identifiers)
            and "salt" not in identifiers.lower()
        ):
            self.add(
                node,
                "HIGH",
                "unsalted-password-hash",
                "password hashed without a salt; use a salted KDF (PBKDF2, bcrypt, scrypt, Argon2)",
            )
        bits = keyword_constant(node, "key_size") or keyword_constant(node, "bits")
        if (
            name in KEY_GENERATORS
            and bits is None
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ):
            bits = node.args[0].value
        if (
            name in KEY_GENERATORS
            and isinstance(bits, int)
            and bits < MINIMUM_ASYMMETRIC_KEY_BITS
        ):
            self.add(
                node,
                "HIGH",
                "insufficient-key-length",
                f"{bits}-bit asymmetric key; use {MINIMUM_ASYMMETRIC_KEY_BITS} bits or more",
            )
        constants = [
            arg.value
            for arg in [*node.args, *(k.value for k in node.keywords)]
            if isinstance(arg, ast.Constant)
        ]
        if any(
            isinstance(value, str) and value.lower() in WEAK_CURVES
            for value in constants
        ):
            self.add(
                node, "HIGH", "insufficient-key-length", "elliptic curve below 224 bits"
            )

    def _resource_calls(self, node: ast.Call, name: str, last: str) -> None:
        mode = (
            node.args[1].value
            if name == "os.chmod"
            and len(node.args) > 1
            and isinstance(node.args[1], ast.Constant)
            else None
        )
        if isinstance(mode, int) and mode & WORLD_WRITABLE:
            self.add(
                node,
                "HIGH",
                "incorrect-resource-permission",
                f"os.chmod grants world-writable mode {oct(mode)}",
            )
        if (
            name == "os.umask"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == 0
        ):
            self.add(
                node,
                "MEDIUM",
                "incorrect-resource-permission",
                "os.umask(0) lets new files be world-writable",
            )
        dtype = next((dotted(k.value) for k in node.keywords if k.arg == "dtype"), "")
        if last in FIXED_WIDTH_MATH and FIXED_WIDTH_DTYPE.search(dtype):
            self.add(
                node,
                "MEDIUM",
                "integer-overflow",
                f"fixed-width {last_segment(dtype)} arithmetic can overflow silently; validate the operand range",
            )

    def _download_use(self, node: ast.Call, name: str, last: str) -> None:
        if INTEGRITY_NAME.search(name):
            self.integrity_seen = True
        if (name in ("exec", "eval") or last == "write") and any(
            contains_name(arg, self.download_names) for arg in node.args
        ):
            self.download_uses.append(node)
