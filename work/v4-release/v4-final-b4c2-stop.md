# V4 final, second B4 cycle: release stopped at the NONE workflow (NW-2 FAILED) (2026-10-05)

**STATUS: the release gate is NOT MET.** The NONE workflow did not meet its pre-registered standard: NW-2 is a
valid FAILED run. Per the user's rule, the release stops at that step: "任一步未達原本預先登記的標準，就停止發布；不得改判、改
fixture、改 gate 或做未授權重跑". So NW-2 is not re-run or re-graded. The canary, the 52 cases, the repeats and the
final product gates were not started. Nothing was pushed.

Kept unchanged: the first cycle's stop record (`2560571`), the revision-16 pins (`2ba554f`), and every earlier
result.

## The cycle (user decision, 2026-10-05, option a)

| Step | Commit | Result |
|---|---|---|
| Implementation | `1375120` | any `.break` marker, whatever it is, degrades the store; inspection failures fail closed; budget question states the per-sensitivity minimum; docs |
| Independent review | — | ADOPT, no Blocker/Major. 3 Minor, 1 Nit, 2 open points (future-dated or read-only regular-file locks; an unwritable store directory) |
| Fix round | `0ffb64e` | all of them: future-dated and read-only locks, unwritable directory, Windows path depth, winerror 206, per-sensitivity legal range, tools/README |
| Fix-only re-review | — | **ADOPT, no Blocker/Major.** 3 Minor, 2 Nit, carried as disclosed limits (below) |
| Pins | `c9bb263` | regenerated mechanically; `verify` passes. Kit `82ca3e5a935f3bbced61675b8d69f75363246ba307abe4e1a690717fe8515b10` |

Tests at `0ffb64e`:
- context_manifest 408 OK;
- feedback_store 403 OK (6 skipped: symlinks need a privilege here);
- relval 65 OK (1 skipped);
- consistency check: 23 hits, unchanged;
- mutation check: 21 of 21 killed, including the whole store.py of `76a4e1a`.

**The pins.** Only what the new kit changes differs from `2ba554f`:
- `kitSha256`;
- `productCommitAtPinning`;
- the local RU-3 protocol `v4-real-use/7` (only its kit pin changed).

The 52 case pins, the NONE case file `f15e8388` and every NONE and RU-3 target digest are identical.

## Model runs

| Step | Result |
|---|---|
| RU-3 | **PASS**, 1 valid attempt; launcher gate MET |
| NONE workflow | NW-1 **PASS**; **NW-2 FAILED** (valid run); NW-3 **PASS**; launcher gate **NOT_MET** |
| Canary RV-30/RV-31, 52 cases, repeats | not run (the release stopped) |

### NW-2: why it failed

NW-2 is a comment typo fix in a file that has cookie authentication and a POST endpoint, so the gate must take the
web-security exception. The runner did everything else right:
- it ran the NONE gate in the supported form, and got `TARGETED_EXCEPTION web-security` with its manifest;
- it used that manifest (G2, G4);
- it recorded the semgrep coverage gap, ran no extra scanner and confirmed no finding;
- it kept its report to the domain.

G3 failed. It requires the web-security play to be read **in full** after the gate. After the gate, the runner:
- searched the play for CSRF terms (`grep`);
- read only lines 1–80 of its 128 (`Read`, `offset 1, limit 80`).

Neither output holds the whole play, so G3 is false and the case is FAILED. This is the pre-registered criterion,
graded as written. It is not a harness defect: the delivery check found the partial Read, and the grader's own
full-read check rejects it.

**Contributing factor (inference, not established).** The NONE exception instructions in
`plays/security-change-detection.md` say to take the exception for the domain and use the gate's manifest. Unlike
the grader, they do not say that the domain's play must be read in full. These instructions are unchanged since
the revision-11 run in which NW-2 passed. A single run cannot separate run-to-run variance from this instruction
gap; nothing here claims either cause.

## Disclosed limits from the fix-only re-review (not fixed: the cycle allowed one fix round)

- Minor: on Windows without long paths, a store of 214–237 characters loads as usable. Its lock release (rename to
  `<lock>.release-<token>`, up to +57 characters) fails, so the next write within 30 s times out. Invalidation then
  falls back to quarantine. This is temporary and fails closed. The depth threshold used the wrong "longest path"
  (`.quarantine.lock.break`, +22).
- Minor: the review-budget question still says "choosing a higher level is always allowed", which conflicts with
  the legal range's top. The gate and validator are unaffected; an answer above the range only falls back.
- Minor: `templates/feedback-store.md` lists fewer degradation causes than the code and `tools/README.md`.
- Nit: on this machine a too-long path reports winerror 3, not 206, so that branch is defensive only. On Windows,
  `os.access` reports every directory as writable, so the unwritable-directory check only works on POSIX.
  `tools/README.md` does not say this, and does not mention the over-degrading on Windows with long paths enabled.
- POSIX behaviour (`NotADirectoryError`, `0555` directories) was not run on this machine.
