# V4 final: audit of the 11 parked items, against the current candidate (2026-10-01)

**Candidate:** branch `v4-final-rc`, starting at `ee2005c`. Its kit is unchanged from `c794763` (`7016a7ec…`).
Nothing in this audit changes product code.

**Evidence collected on this candidate today** (not taken from earlier reports):
- `tools/feedback_store/tests`: 354 tests, OK with 2 skipped (symlinks). Run 6 times verbosely on Python 3.13.15,
  plus once on the embedded 3.13; all 7 runs passed.
- `tools/context_manifest/tests`: 369 OK.
- `scripts/macos/consistency-check.sh`: `REVIEW_REQUIRED`, with 23 expected hits.

The read-only audits of the code and documents were done by independent agents. Their findings are summarised
below, with file:line kept in the session records.

## The 11 items

| # | Original problem | Current location | Committed fix | Reproducible test now | Disposition | Blocks release? |
|---|---|---|---|---|---|---|
| 1 | AD/SSO capability not measured (Batch 5) | `plays/enterprise-identity-security.md`; 13 fixtures in `tests/fixtures/enterprise_identity/`; `tests/validation/v4-enterprise-identity-*.md` | **The Batch 5 harness path defect is NOT fixed** (frozen planning harness). The product has review guidance only. | Structural and routing tests: `test_batch4_enterprise_identity.py` and `Re08TrustBoundaryTests`. **There is no deterministic code check of `group_lookup_fail_open_unsafe` or either `identity_config_missing_*` fixture.** The 13 cases are judged only by the 52-case release validation (RE-01 to RE-13). | Support boundary: review guidance for OIDC/JWT, LDAP/LDAPS and Windows authentication. It has never been run against a live directory or IdP, and the documents say so. The kit has no runtime fallback of its own: fail-closed behaviour is a review rule for the reviewed application. | **Yes**, until RE-01 to RE-13 pass in the final validation. Still to add: code checks for the two fixture pairs that have none, and the line references in `v4-enterprise-identity-test-cases.md`, which have drifted. |
| 2 | `RESOLVED` status contract | planning repo, `tools/batch5_measurement/result_tool.py` | Per-form status rule (`7827c28`), in the result tool and the harness validator | `test_status_forms.py`: 11 tests (planning repo) | Done for the measurement channel. The routing-causality experiment stays **NOT_SCHEDULED, not resolved**. The product makes no causal or token claim (README:131-136). | No |
| 3 | Chaining rules | `plays/finding-validation.md:315-330`; `plays/attack-chain-analysis.md`; `tests/validation/v3-attack-chain-test-cases.md` | none | none; wording only | **Real inconsistency.** See defect P1. | **Yes** (guidance) |
| 4 | Rule copies kept in step by hand | the five layers | none | The only exact-copy check is the play against the procedure entry (`test_release_manifest_cli.py:129-133`). No check covers other copies, or section-heading references. | **Real contradictions (C1–C11) and 11 broken pointers.** See defects P2 and P3. | **Yes** (guidance consistency) |
| 5a | Stale-lock double acquisition | `tools/feedback_store/store.py:130-149, 167-267` | breaker marker plus a re-check (`e266ba1`) | `StaleLockDoubleAcquisitionTests`, 4 tests | The waiter-versus-waiter race is closed. **Still open: the release step does not check ownership.** An owner paused longer than 30 s deletes the lock of the writer that broke it, so two or three writers can run at once. No test covers this. See P4. | **Yes** (data integrity of an experimental feature) |
| 5b | `hop_key` collisions | `eligibility.py:53-71` | key encoded as a JSON pair (`e266ba1`) | `HopKeyCollisionTests`, 4 tests | Fixed. Collisions now happen only by design (equal canonical path and identical symbol). | No |
| 5c | Go and C++ symbol forms refused | `schema.py:199-237`; README:372-376 | none | No test of Go or C++ forms | **Inconsistent.** `pkg.(*T).Method` is refused, but `github.com/x/y.(*T).M` is accepted. `::f` and non-ASCII segments are refused without any documentation. The README does not claim Go or C++ support. See P5. | **Yes** (the support boundary must be exact) |
| 5d | recordId shared across collections | `store.py:550-571` | load degrades, write refuses (`e266ba1`) | `DuplicateRecordIdAcrossCollectionsTests` | Fixed. **Still open:** a duplicate JSON key inside one collection is accepted silently (the last one wins); no test covers append-rejection-after-miss; and `templates/feedback-store.md:196-204` still describes the old behaviour. See P4. | **Yes** (the integrity gap; the documentation is stale) |
| 6 | Unicode format characters in paths | `paths.py:84-107` | any Cf character rejected | `FormatCharacterPathPolicyTests`, 5 cases | Policy decided and tested. The module docstring of `test_batch2_review_fixes.py:8-9` is stale. | No (one stale docstring) |
| 7 | One unreproduced suite failure | `tools/feedback_store/tests` | none (deliberately) | 7 full runs today, all OK. **16 timing-sensitive tests identified** (the session records hold the list). | **Still an unresolved risk**, not closed. A recurrence keeps its verbose output and leads to a root-cause analysis; no sleep, timeout or assertion change. | No, while it does not recur. Any recurrence during validation blocks. |
| 8 | Local paths and identity in history | — | — | Scan of the push range `origin/v4-release..ee2005c` (12 commits): **0 hits** in diffs and in messages. Tree: 1 hit, `work/v3-slim/phase0-baseline-record.md:5`, **already public** in `origin/v4-release`. `04f2926` and `96a2cfb` are **not on any public branch**; they are local planning history only. | Release handling: push only the candidate range, which adds no new exposure. The planning branch is not pushed. The one public, inherited hit stays (no rewrite of remote history); it is disclosed and offered for a separate decision. | No (adds nothing new) |
| 9 | Batch 2.5 follow-ups | planning repo, `batch2.5-stage2-report.md:45-49` | none | — | Measurement-harness items for a closed `LIMITED_EVIDENCE` study. The product claims none of its results. | No |
| 10 | Callers and controls outside the reviewed scope | `plays/finding-validation.md:207-286` | the out-of-scope caller rule (the injection and authorization branches) | `test_release_caller_scope.py` checks wording only | **Gap:** a callee or deciding control outside scope (the RV-30 situation) is covered by no rule. The RV-15 and RV-30 records also read "not assumed to exist" in opposite directions, and `file-security.md` and the corpus document cite a sentence that `finding-validation.md` does not contain. See P1. | **Yes** (guidance gap behind a validation failure) |
| 11 | Batch 6 closed INCONCLUSIVE | planning repo, `batch6-closing-report.md` | none (N1–N5 unfixed, deliberately) | — | Measurement harness for a closed study. The product claims no Jev or Evidence Reuse benefit (README:131-136). It is never reported as PASS. | No |

## Product defects found (must be fixed before the final validation)

- **P1. Chaining and scope rules (#3, #10).**
  - The old chaining example in `finding-validation.md` folds non-findings into a chain.
  - `attack-chain-analysis.md` says "independently-confirmed" but allows a LOW component.
  - The V3 chain test's steps are actions, not findings.
  - No rule covers a callee or control outside scope.
  - "Not assumed to exist" is applied in two directions, and its citation does not resolve.
- **P2. Contradicting copies (#4).**
  - C1, C2: the attack-path rule in `AGENTS.md`, `README.md` and two skills drops the exposure-type exception.
  - C3: "never" against "normally".
  - C4: a confidence level that does not exist.
  - C5: a worked example cited for the wrong result.
  - C6: the NONE-exception scope against "domains is a minimum".
  - C7: stale TARGETED wording in `code-review.md`.
  - C8: Trivy and dependency review.
  - C9, C10: library against CLI, and "the only fallback".
  - C11: safe testing in the adversarial play against `finding-validation.md`.
  - The Jev permission lists differ between `work/v4-design`, the skill and the README.
- **P3. Drift detection (#4).**
  - 11 pointers name a heading or file that does not exist.
  - The ps1 and sh checkers handle SCOPE_COVERAGE exit codes differently, and neither treats a malformed pattern line as the error the play defines.
  - One pattern comment cites the wrong file.
  - No check compares the four scanner maps, or verifies section-heading references.
- **P4. Feedback store integrity (#5a, #5d).**
  - A lock is released without an ownership check.
  - A duplicate key inside one collection is accepted silently.
  - The template is stale.
- **P5. Symbol-form support boundary (#5c).** The refusal rule is inconsistent, and the documentation is incomplete.
- **P6. Test gaps** (from the AD/SSO and Jev audits).
  - No responding fake Jev omits a domain that the signal floor added.
  - The fail-open and config-missing EI fixtures have no code check.
  - Line references have drifted in `v4-enterprise-identity-test-cases.md`.

## Also required before the final validation (from the closed revision 14)

- **The release-validation package must be closed under its pins.** In revision 14:
  - the manifest producer imported product code from an unpinned working tree (the remaining Major);
  - a direct `caseval.py init` could still start runs in a launcher base (Minor).
- **The kit will change with P1–P5**, so RU-3 (real use) must be run again on the new kit. The revision-13 RU-3 PASS
  holds for kit `7016a7ec` only.

## Jev and Evidence Reuse

Both are labelled **optional / experimental**, with no benefit claimed (README:57-62, 88, 104, 131-136, 372;
`tools/README.md:251, 282`). They are not presented as complete V4 features.

The deterministic tests already cover the following, all with fakes and no network:
- **Jev:**
  - the no-token path is the default product path;
  - an invalid token;
  - malformed answers;
  - a transport failure falls back to the built-in producer;
  - a secret is refused;
  - a domain the floor requires cannot be removed.
- **Reuse:**
  - accepted, stale, malformed and ambiguous records;
  - reuse cannot suppress a finding (API level).

No token, cost or accuracy claim is made, and none may be made without a measurement.

## Update 2026-10-08: item 7 removed from the backlog (user decision)

The user decided (2026-10-08) to remove item 7 from the backlog, with this record:
- **The test.** `tools/feedback_store/tests/test_store.py`,
  `AtomicWriteAndConcurrencyTests.test_deterministic_serialization_no_diff_from_key_order_alone`. Its name was first
  captured in the revision-17 mutation baseline.
- **The cause and how to reproduce it.** `store.write()` stamps `updated` with the current second
  (`time.gmtime()`). The test wrote two files and compared their bytes, so two writes on either side of a second
  boundary differed for that reason alone. To reproduce: replace `store.time.gmtime` with a controlled clock that
  gives 1790000000 to the first write and 1790000001 to the second, and the two files differ; with one second for
  both, they are identical. Re-checked on 2026-10-08 at `8b3230b`.
- **The fix** (`7c4bea1`). Both writes use one fixed clock. The assertion (only the key order differs, so the bytes
  must not) is unchanged, and no sleep or timeout was changed.
- **Scope: only that test's instability is resolved.** The fix changed only the test; the product behaviour it
  checks did not change. (The same commit also changed `store.py` for an unrelated reason, the Windows path depth.) The 2026-09-23 failure kept
  no test name and no traceback, so it cannot be shown to have been this test. The other timing-sensitive tests in
  this row are not shown to be stable by this fix. A future failure still keeps its verbose output and leads to a
  root-cause analysis, as the row says.
