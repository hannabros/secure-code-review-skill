"""The Python guide's own code examples are the detection regression set.

Every "안전하지 않은 코드 예시" must be flagged under its own control, and every
"안전한 코드 예시" must stay quiet for that control. The examples are copied
from references/source-guide.md; indentation lost in PDF extraction is restored.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "secure-code-review"
EXAMPLES = ROOT / "tests" / "guide_examples"
sys.path.insert(0, str(SKILL / "scripts"))

from security_scan import scan_paths  # noqa: E402

# The weakness is an absent control (no login check, no rate limit, no CSRF
# middleware) or a judgment about meaning. No code shape marks it, so these
# stay with the per-control manual check.
MODEL_ONLY = {
    "cross-site-request-forgery/unsafe4.py",
    "cross-site-scripting/unsafe3.py",
    "dns-dependent-security-decision/unsafe1.py",
    "error-message-information-exposure/unsafe1.py",
    "improper-authorization/unsafe1.py",
    "improper-signature-verification/unsafe1.py",
    "missing-authentication-attempt-limit/unsafe1.py",
    "missing-authentication/unsafe1.py",
    "weak-password-policy/unsafe1.py",
}

# The guide calls these safe, yet the scanner keeps them as candidates on purpose.
SAFE_STILL_FLAGGED = {
    # eval() behind isalnum(): any eval of request data stays a reviewable candidate.
    "code-injection/safe1.py",
}


def flagged_controls(path: Path) -> set[str]:
    return {item["control_id"] for item in scan_paths([str(path)])["candidates"]}


def examples(prefix: str) -> list[Path]:
    return sorted(EXAMPLES.glob(f"*/{prefix}*.py"))


class GuideExampleTest(unittest.TestCase):
    def test_every_python_guide_control_has_an_unsafe_example(self):
        routing = json.loads((SKILL / "references" / "control-routing.json").read_text(encoding="utf-8"))
        python_controls = {item["id"] for item in routing["controls"] if item["python_control"]}

        with_example = {path.parent.name for path in examples("unsafe")}

        self.assertEqual(python_controls - with_example, set())

    def test_unsafe_examples_are_flagged_under_their_own_control(self):
        missed = [
            f"{path.parent.name}/{path.name}"
            for path in examples("unsafe")
            if f"{path.parent.name}/{path.name}" not in MODEL_ONLY
            and path.parent.name not in flagged_controls(path)
        ]

        self.assertEqual(missed, [])

    def test_safe_examples_are_not_flagged_under_their_own_control(self):
        flagged = [
            f"{path.parent.name}/{path.name}"
            for path in examples("safe")
            if path.parent.name in flagged_controls(path)
        ]

        self.assertEqual(flagged, sorted(SAFE_STILL_FLAGGED))

    def test_model_only_examples_exist_and_are_still_undetected(self):
        detected = [
            name for name in sorted(MODEL_ONLY)
            if name.split("/")[0] in flagged_controls(EXAMPLES / name)
        ]

        self.assertEqual(detected, [])


if __name__ == "__main__":
    unittest.main()
