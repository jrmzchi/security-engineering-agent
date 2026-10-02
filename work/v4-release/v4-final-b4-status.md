# V4 final, B4 status: the independent security review found 2 Majors; waiting for the user's decisions (2026-10-02)

**STATUS: B4 is paused before its fix round. No model has run.**

The independent security review found 2 Majors.
- One needs a trust-model decision.
- Two open points decide what counts as a gate.

B4 has one bounded cycle: one review, at most one fix round, one fix-only re-review. So every fix goes into that
single round, after the decisions. A product fix changes the kit, so the B3 pins (`2ba554f`) will then be
re-generated mechanically for the new kit. The B3 package itself does not change.

## Where things stand

**B3 (validation package, revision 16): passed.**

Revision 15 stopped at `23700c1`; that record is unchanged.

| Step | Commit | Result |
|---|---|---|
| Revision 16 package | `98e40d1` | decisive outputs count only through trusted re-computation; no interpreter inference; plan tree bound to `planCommit` |
| Review | — | 1 Major: the decoy input. 1 Minor, 1 Nit, and an open point on `#` comments |
| Fix round | `85b8f2b` | input binding to the pinned target and changed file; `#` refused; tests for M8 and M9 |
| Fix-only re-review | — | **adopt**; no Blocker or Major |
| Pins | `2ba554f` | 52 case pins; NONE case file `f15e8388` (the revision-11 value); NW-1..3 and RU-3 targets; `verify` passes |

**Carried to the next batch (test gap only, the code is correct):** the subset comparison and the duplicate manifest
`--root` have no test of their own.

**Interpretation flagged for the user:** "the pinned input" is taken as the case's changed file.

## B4 steps done (candidate `8146bd4`, kit `93d2037b…`)

| Step | Result |
|---|---|
| `tools/context_manifest/tests` | 393 OK |
| `tools/feedback_store/tests` | 379 OK (2 skipped: symlinks need a privilege on this machine). This includes the new `test_b4_reuse_paths.py`: 7 tests covering the fresh, stale-after-contradiction, undecidable, duplicate-key, missing, corrupt and quarantined paths, and that the scanner selection is unchanged with a reusable record |
| `work/v4-release/relval` tests | 65 OK (1 skipped) |
| Consistency wrappers | sh, PowerShell 7, Windows PowerShell 5: 23 hits each, twice. Without Python: `ERROR`, exit 2, in all three |
| Privacy gate, `origin/v4-release..HEAD` (9,762 added lines) | 0 local-path or identity hits except one generic example (`/c/Users/x` in a test); 0 private-project tokens; the credential value is in neither the diff nor any tracked file |
| Jev, live with the existing credential (only the `valid` child had it) | see below |
| Enterprise identity code checks | in the suites (T9, T11, T12 fixture facts; structure) |

**Jev scenarios** (kit export of `8146bd4`, product code run by the embedded interpreter):

| Scenario | producedBy / jevOutcome | Result |
|---|---|---|
| valid (live API) | jev / success | validity passed; the floor held, signal-floor `web-security` included. Jev only added domains |
| no key | built_in / no_token | Jev not attempted |
| rejected key (live API) | built_in / invalid_token | HTTP 401 → fallback |
| transport error | built_in / incomplete_output | connection refused → fallback |
| invalid body | built_in / incomplete_output | non-JSON 2xx → fallback |
| wrong shape | built_in / incomplete_output | missing `usage` → fallback |
| HTTP 500 | built_in / incomplete_output | fallback |
| NONE, with a token | built_in / no_token | "Jev not invoked"; the client factory was never called |

In every scenario the credential appeared in no manifest, audit, stdout or stderr.

## B4 independent security review: findings

The fixes are not applied yet.

| # | Severity | Finding | Fix (cost) |
|---|---|---|---|
| 1 | **Major** | **Trust model of `.security/feedback.json`.** A REJECTED record that an attacker writes into the repository (`validatedBy:"human"`, matching a real vulnerability's identity) loads and is reused. Neither load nor eligibility has a provenance or integrity condition. A diff that adds or changes the store does not turn reuse off. No document states who may write a reusable record | **needs the user's decision** (question 1) |
| 2 | **Major** | Committed directories at `.security/feedback.json.lock/` and `.security/feedback.json.quarantine.lock/` make both the STALE mark and the quarantine fail. The next `load()` is not degraded, so a contradicted record stays reusable | `load()` reports the store degraded when either lock path is not a plain removable file (low) |
| 3 | Minor | `jev_client` uses urllib's default opener, which follows 3xx redirects, including to plain `http://`, and carries the `Authorization` header along | refuse every redirect; a 3xx becomes an HTTP error (very low) |
| 4 | Minor | `signal_floor`: two patterns backtrack quadratically. A 144 KB crafted file takes 21 s. Fail-closed, availability only | bounded repetition, or a per-file length limit (low) |
| 5 | Minor | `schema` dependency coverage is O(hops²): a 2,000-hop record takes 27 s to validate. Fail-closed, availability only | canonicalise once, or cap the hop count (low) |
| A | open | A compromised Jev can lower `reviewBudget`, for example from AUDIT to MINIMAL in DEEP mode. The confidence it reports is the only check. Current documents do not call the budget a gate | **user's decision** (question 2) |
| B | open | The redaction heuristic lets common secret formats through in free-text fields: `ghp_`, `xoxb-`, JWT, `AccountKey=`, PGP private key blocks | **user's decision** (question 3) |
| extra | — | DEEP's domain floor also reads repository-controlled `.security/baseline.json`, the same trust question as #1. `none_gate` joins paths without a containment check; the content is never output or sent | recorded |

Confirmed sound by the same review:
- TLS verification is on (CERT_REQUIRED, hostname check), and the base URL cannot be overridden;
- the token never reaches a repr, a result, a reason or the audit;
- malformed Jev responses fail closed, and Jev cannot lower sensitivity, drop a floor domain or remove a scanner;
- `.security` junctions are refused;
- none-gate exit 0 is reachable only for STOP_NONE;
- the new code has no subprocess, eval or pickle.

## Not done yet

- the fix round, and the fix-only re-review;
- re-pinning for the new kit;
- the model runs: RU-3, NONE, canary, the 52 cases, the repeats;
- publication.

Nothing has been pushed. `origin/v4-release` is still `6536968`, PR #1 is a draft at `c377cc6`, and `master` is
`dc51ce9`.
