---
name: secure-code-review
description: Exhaustively inspect multi-language source code, configuration, applications, diffs, and software design artifacts against all applicable controls in the 2021 소프트웨어 보안약점 진단가이드 and, for Python files only, all 45 controls in the 2022 Python 시큐어코딩 가이드; record per-control coverage, identify evidence-backed weaknesses, propose exact replacement code, present findings and coverage in a localhost review app, and apply only validated user-approved patches. Use for interactive secure-coding audits, vulnerability diagnosis, 시큐어코딩 점검, 보안약점 진단, 보안 코드 리뷰, Python security reviews, or mixed-language repository assessments.
---

# Secure Code Review

Perform an exhaustive, evidence-based guide review. Treat automated matches as leads, not findings. Do not finish a review while an applicable control is unexamined.

## Mandatory Exhaustive Contract

When this skill is invoked explicitly — `/secure-code-review` in Claude Code, `$secure-code-review` in Codex, or a direct request for a secure code review — use the localhost review app unless the user asks for text-only output.

Run every script with the `python3` on PATH. Resolve `<skill-directory>` to the directory containing this file; the scripts add their own directory to `sys.path`, so they work from any current working directory.

1. Build the sealed audit manifest and review ledger before analyzing findings.
   - Run `python <skill-directory>/scripts/review_audit.py <paths> --output <audit.json> --template <review.json>`.
   - The audit reads every Git-aware scoped file once, records its hash/size/line count/language, runs one combined multi-control probe pass, merges Python AST candidates, and creates one manual check for every applicable control.
   - Preserve the manifest's complete 49-row control ledger, every candidate ID, every manual check ID, all scope gaps, and both inventory hashes. Do not delete, combine, or invent them.
   - Candidates come from two deterministic layers: analyzer evidence (`python-analyzer`, `python-syntactic`) for packed controls and guide-shape hits (`python-ast-surface`) that flag the code shape the Python guide prints as its unsafe example. Regex probe hits are never candidates: they are `probe_statistics`, and each control row lists its `probe_hot_files`, the files to read first in that control's manual check.
   - The template arrives with `analysis.candidate_dispositions` already filled for every candidate the analyzer decided as `advisory` (`"auto": true`, with the pack's remediation as `advisory_action`) and with matching `advisory_count` values. Keep those rows; change one only when the code contradicts it, and then recount `advisory_count`. Your own dispositions are the remaining candidates: analyzer hints `confirmed` and `needs_review`, and every guide-shape hit.
   - Apply the 2021 software guide to every detected language except controls whose catalog metadata restricts them to other languages or native/FFI boundaries.
   - When Python is present, attach the Python guide basis to all 45 mapped controls and inspect every Python file against those controls. Never attach the Python guide to non-Python code.
2. Examine the complete Git-aware scope.
   - Review tracked files and untracked files that Git does not ignore. Respect `.gitignore`, `.git/info/exclude`, configured global excludes, and `.git` metadata exclusions.
   - Inspect source, configuration, manifests, templates, migrations, infrastructure definitions, and security-relevant tests. Trace cross-file callers, shared helpers, middleware, and deployment settings when a control depends on them.
   - Process the manifest category by category to control context size. Read only the files and candidate slices relevant to the current category, but retain one run-wide sealed ledger.
   - Disposition every remaining candidate as `confirmed`, `advisory`, `false_positive`, or `needs_review` with concrete path evidence and a `severity` of `critical`, `high`, `medium`, or `low`. An `advisory` also requires `advisory_action` and `guide_basis`; it is a guide violation without a demonstrated exploitable path, carries no finding, and is never patched.
   - Complete every applicable manual check as `found`, `passed`, `advisory`, or `needs_review` with at least one source/protection/sink or search trace and a `severity`. Start from the control's `probe_hot_files`, then follow callers and helpers. The scanner cannot see an absent control, so missing authentication, authorization, attempt limits, password policy, CSRF middleware, signature checks, default error pages, and DNS-based trust are found only here: read every entry point for them.
   - Resolve every non-text or parser scope gap as `reviewed` or `needs_review`. A candidate scan never replaces the per-control manual check.
3. Finalize every ledger row.
   - Replace every `pending` status with exactly one of `found`, `not_found`, `not_applicable`, or `needs_review`.
   - Do not infer `not_found` from an empty scanner result. It is valid only when all candidates for the control are false positives, its manual check passed over the sealed scope hash, no unresolved scope gap affects the conclusion, and `reviewed_files` lists every file where the control's candidates or probe statistics hit. The app rejects a `not_found` row that skipped such a file.
   - Use `not_applicable` only with a language, framework, architecture, or trust-boundary reason.
   - Use `needs_review` when a decisive fact is outside the repository, such as gateway enforcement, production IAM, secret rotation, or runtime-only configuration. Record both the repository evidence and the missing fact.
   - Completion requires all 49 catalog rows, zero `pending` rows, zero undispositioned candidates, zero unfinished manual checks, and zero undispositioned scope gaps. The browser rebuilds the manifest and rejects stale or incomplete analysis.
4. Create exact fixes for confirmed findings.
   - Create one finding per distinct source-to-sink path or violated security property, not one copy per guide.
   - For a control that has a rule pack, every finding must include a `flow` object: `{"source": {"line"}, "sink": {"line", "kind"}, "guards": [...], "unguarded_path"}`. The gate verifies that `sink.line` sits inside the finding range and that a node of the declared sink kind actually exists on that line.
   - At `dataflow` proof level the exact `source.line → sink.line` pair must already exist in the manifest's analyzer evidence. If the analyzer did not prove it, disposition the candidate as `needs_review`; do not file it as a confirmed finding. The gate rejects the run otherwise.
   - Add `control_id` and all applicable guide mappings to `bases`. Cross-link the finding ID from the matching `coverage` row and set that row to `found`.
   - Set `as_is` to the exact complete text of the tight affected line range, including original line endings.
   - Set `to_be` to exact, complete replacement code in the detected language. Never put prose, pseudocode, TODO text, commands, or remediation instructions in `to_be`.
   - Preserve behavior while using the smallest safe change. Include the reason, attack path, impact, and verification method.
   - For Python, include an exact patch; the app substitutes it into the whole file and validates it with Python AST. For another language, show exact AS-IS/TO-BE code but set `patch` to `null` until a whole-file validator is configured.
   - If a safe exact replacement cannot be produced from repository evidence, keep the control as `needs_review`; do not disguise advice as replacement code.
5. Open the completed review.
   - Read [references/review-run.schema.json](references/review-run.schema.json) and create one temporary input containing the finalized `coverage` and `findings` arrays.
   - Run `python <skill-directory>/scripts/review_app.py run --repo-root <reviewed-root> --audit-manifest <audit.json> --findings <temporary-json>`.
   - Open the app even when there are no findings so the user can verify the 49-control coverage ledger.
   - Keep the server running while the user reviews Findings, Needs Review, and Coverage. Apply no patch outside the app during the session.
6. Verify approved changes.
   - Read the session `review.json` after the user finishes.
   - Report accepted, rejected, dismissed, and applied findings plus the coverage counts.
   - Re-run focused scanners, linters, and tests for applied fixes. Confirm the working-tree diff contains only approved replacements.
7. Export the reviewed result when the user wants a document.
   - Run `python <skill-directory>/scripts/review_export.py --session <session-dir> --output <dir>`.
   - It writes `findings.tsv` (확정 + 개선권고, one row each) and `SECURE-REVIEW.md` (요약, 확정 AS-IS/TO-BE, 파일별 개선권고).

## Coverage Status Rules

- `found`: require concrete evidence and one or more cross-linked finding IDs.
- `not_found`: require the reviewed files/surfaces and evidence of the completed source/sink/control search; allow no finding IDs.
- `not_applicable`: require a specific exclusion reason; allow no finding IDs.
- `needs_review`: require repository evidence and the external or runtime fact still needed; allow no finding IDs.

Never emit `pending` in review input. Never mark a category complete from a generic statement such as “scanner found nothing” or “framework handles this.”

## Disposition Tiers

- `confirmed` (확정): an exploitable path or a defeated security control is proven. Requires a finding and, for a packed control, a `flow` object.
- `advisory` (개선권고): the code violates the guide but no exploitable path is demonstrated. Requires `advisory_action` and `guide_basis`. Never carries a finding and is never patched.
- `false_positive` (오탐): a preceding guard, a non-None contract, or a non-security use makes the candidate harmless. Requires the concrete reason.
- `needs_review` (검토필요): the deciding fact is outside the repository or outside the analyzer's reach. Requires both the repository evidence and the missing fact.

An `advisory`-only control derives coverage `not_found` with a non-zero `advisory_count`. An advisory is a guide violation, not a weakness.

For exception handling, the verdict axis is the handler's **exit disposition**, not the breadth of its `except` clause. A handler that logs and re-raises is fail-closed and is not a weakness. A handler that returns a success value, an empty container, a constructed default, or swallows the exception while a security-relevant value continues downstream is fail-open. `return None` and `return False` are undetermined until the caller contract is known; with no same-file call site the verdict is `needs_review`.

Promotion from `advisory` to `confirmed` requires an amplifier: a dangerous sink whose failure the handler conceals (`eval`, `exec`, `pickle.loads`, `yaml.load`, `subprocess`, `os.system`), a security control in the `try` body (lock, authentication, authorization, signature, masking, encryption), a boolean contract where `True` means allow, or strong security vocabulary in the enclosing name (auth, mask, secret, security, encrypt, ...). Weak vocabulary (lock, token, filter) is recorded as `weak-vocabulary` and never promotes alone.

Packed controls also emit a **syntactic layer**: candidates of kind `python-syntactic` (`SX-` ids) mark a guide-shape hit with no semantic proof, such as a broad `except` whose handler is fail-closed or a debug call with no secret argument. Disposition them as `advisory`; they never become findings and the gate never accepts them as `confirmed`. Syntactic hits the analyzer already explains as `false_positive` (fail-closed handler, guarded path, placeholder secret) are not candidates.

## Efficient Exhaustive Strategy

- Inventory and hash the complete scope once. All 49 controls refer to the same sealed per-control file-set hash instead of copying or rereading the repository 49 times.
- Use the analyzer and guide-shape scan for candidate discovery, and the regex statistics only to choose which files a manual check reads first. Analyze candidate-heavy controls first and reuse discovered entry points, trust boundaries, authentication helpers, storage helpers, and error wrappers across related controls.
- Work category by category and load narrow file/range slices. Do not place an entire large repository or the whole manifest into one model context.
- Deduplicate the same source-to-sink path across probes and guides. One finding may satisfy both guides and multiple candidate IDs when the violated security property is identical.
- Cache the manifest while file hashes remain unchanged. Rebuild only when the scoped inventory changes; the review app independently rebuilds once at sealing time.
- For very large repositories, partition analysis by category and directory, not by control. Merge dispositions into the one run-wide ledger and refuse completion until every partition is accounted for.

## Investigation Method

1. Identify trust boundaries, entry points, sensitive data, authentication, authorization, and deployment assumptions.
2. Search for the control's sources, sinks, bypass APIs, and enforcement points with `rg` and repository-aware navigation.
3. Use candidates already captured by `review_audit.py`; run `security_scan.py --format json` only for focused debugging. When the user supplies an external SAST issue list (`issue.tsv` with no/이슈이름/파일경로/줄번호), run `python <skill-directory>/scripts/sast_triage.py <issue.tsv> --repo-root <root> --output <draft.tsv>` first and start each issue from its `판정초안` and `근거`; a `검토필요` draft means the analyzer has no evidence for that line and the verdict must come from reading the code. Also use project-configured security linters or dependency audits when available and add their results to the same candidate dispositions; do not install tools without authorization.
4. Trace every plausible path from untrusted input or security-sensitive state to the sink. Check validation, normalization, encoding, parameterization, authorization, failure behavior, limits, and framework semantics on every branch.
5. Distinguish confirmed weakness, completed non-finding, not-applicable behavior, and residual uncertainty. Redact any discovered credential value.

Prioritize remotely reachable and high-impact paths, but do not skip lower-priority catalog rows. Cover injection, path traversal, XSS, SSRF, uploads, authentication, authorization, sessions, cookies, secrets, cryptography, signatures, certificates, password handling, resource limits, races, error handling, null/None behavior, resource lifetimes, deserialization, debug code, encapsulation, DNS decisions, and unsafe APIs.

## Reference Routing

- Read [references/control-routing.json](references/control-routing.json) first. It is the authoritative 49-control catalog and 45-control Python mapping.
- For a control that has a rule pack in [rules/](rules/), the pack is the authoritative judgment contract: its `sources`, `propagation`, `sinks`, `guards`, and `false_positive_conditions` decide what counts as a finding, and `proof_level` decides what evidence the gate demands. The manifest embeds the pack-set checksum. Controls without a pack still rely on the manual per-control check. Packs currently exist for `null-pointer-dereference`, `improper-exception-handling`, `missing-error-response`, `debug-code-left-in-production`, `weak-cryptography`, `insecure-randomness`, `hardcoded-sensitive-information`, `improper-resource-release`, and `path-traversal-resource-injection`. The remaining Python-guide controls rely on guide-shape hits where the weakness has a code shape (SQL, code, command, XPath, LDAP and format-string injection, redirect, SSRF, response splitting, upload, XXE, certificate validation, cookies, key length, unsalted hashes, plaintext passwords, permissions, TOCTOU, unbounded recursion, class-level session data, private-collection exposure, credentials in comments) and on the per-control manual check for everything else. A weak cipher (DES, 3DES, RC4, Blowfish) is confirmed whatever it encrypts; only weak hashes are judged by use. The last five decide by use context: a weak hash or `random` call is confirmed only when it protects or generates a security value, a hardcoded secret only when the literal is neither empty nor a placeholder, and a parameter reaching a file sink is `needs_review` only when the function is an entry point (route/tool/task decorator) or the value comes from `request.*`, including one hop through a same-file helper whose parameter reaches the sink; a plain helper's parameter alone is a syntactic advisory.
- For each applicable 2021 implementation control, read the matching section in [references/diagnosis-implementation-a.md](references/diagnosis-implementation-a.md) or [references/diagnosis-implementation-b.md](references/diagnosis-implementation-b.md). Use [references/diagnosis-guide-2021.md](references/diagnosis-guide-2021.md) only when exact source detail is necessary; search it by title instead of loading it wholesale.
- For every Python-mapped control, use [references/checklist.md](references/checklist.md). Read [references/secure-patterns.md](references/secure-patterns.md) before proposing Python fixes. Search [references/source-guide.md](references/source-guide.md) when the condensed checklist is ambiguous or guide-level evidence is requested.
- For analysis/design evidence, use [references/diagnosis-design.md](references/diagnosis-design.md). Do not mark a design requirement satisfied from policy text alone; require enforcement and negative-test evidence.

## Finding Quality

For every confirmed finding, include:

```text
[Severity] Title — repository / relative/path:line-range
Control ID and guide mappings
Evidence: source → missing/failed control → sink
Attack scenario and concrete impact
AS-IS and exact TO-BE replacement code
Why the replacement closes the path
Verification test or command
```

Report only reproducible or well-supported weaknesses. Deduplicate findings by affected range, source-to-sink path, and security property. Base severity on exploitability and impact, not theoretical worst case alone.

## Browser Decisions

- `accepted`: select a validated patch for later batch application.
- `applied`: apply the sealed patch after file-hash and exact-text checks.
- `rejected`: keep the finding valid but reject the proposed fix and preserve the user's comment.
- `dismissed`: record a false positive or accepted risk without inserting a source comment.

## Guardrails

- Never execute untrusted project code merely to inspect it.
- Never review or patch Git-ignored untracked files or `.git` metadata. Keep tracked files in scope even if a later ignore pattern matches their names.
- Never map non-Python artifacts to the Python guide.
- Never enable Apply without a configured whole-file validator; currently only Python uses `python-ast`.
- Never let the app write outside the repository, follow symlinks, apply stale/overlapping patches, stage files, commit changes, or insert rejected findings as comments.
- Never expose live secrets in evidence, diffs, or logs. Redact values while retaining enough shape to identify the issue.
- Never point a finding at a line that does not contain the control's sink node; the gate rejects it.
- Never claim the code is secure. State completed coverage, findings, needs-review items, and residual limitations.
