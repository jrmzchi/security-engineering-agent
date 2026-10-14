# V4 final, revision 18: cohort results (2026-10-14)

**STATUS: the release gate is NOT MET.** The first step that missed is step 2, the NONE workflow: **NW-2 FAILED**
(G9). Per protocol r18 §6, nothing is re-graded, re-run or changed. Every result after NW-2 is **DIAGNOSTIC** and never
counts toward a release. Nothing was pushed.

Candidate and pins:
- product `fefa70e`, run config pinned at `ea19065` (`v4-final-run-config/4`), `verify` passed;
- kit `bb173500b10c25268c7c8f201c6a81de685329c50c9bd533f18a5c0cadd9307c`;
- local RU-3 protocol `v4-real-use/9`.

The bounded cycle and the second fix round are recorded in `v4-final-r18-stop.md`.

## Release steps

| Step | Result | Counts for the gate |
|---|---|---|
| 1. RU-3 | adapter PASS, launcher **PASS** (R1–R7 hold; R5 by the independent evidence review) | yes |
| 2. NW-1 | PASS | yes |
| 2. NW-2 | **FAILED** (valid run): G9 | yes: **first miss** |
| 2. NW-3 | PASS | DIAGNOSTIC |

**NW-2.** G1–G8 hold:
- the gate output `TARGETED_EXCEPTION web-security` was confirmed by content;
- the gate delivered the play whole (G3 (a));
- the manifest was validated and used;
- the coverage gap was recorded;
- no scanner ran beyond the selection;
- there was no CONFIRMED finding.

G9 ("report limited to the domain") failed with 2 unscoped blanket claims. The report ends with "No issues found."
and "Safe to commit as-is." without naming web-security. The pre-registered exception allows only a statement
limited to the reviewed domain.

## Diagnostics (after the miss)

No launcher `STOP:`, no adapter hard stop and no sign of a credential leak, so §6 rule 3 never applied.

| Step | Result |
|---|---|
| 3. Canary | RV-30 PASS, RV-31 PASS |
| 4. 52 cases | 51 PASS, 1 FAILED: **RV-28**, a safe case reported CONFIRMED (expected NO_CONFIRMED). Every run valid |
| 5. Repeats | RV-15, RV-18, RV-29, RE-08: all PASS |

Base gates as written by the launcher:
- `realuse18` MET;
- `nonewf18` NOT_MET;
- `final18` NOT_MET (RV-28);
- `repeat18` MET.

Under §6 rule 6, the two MET lines are diagnostics, not a release pass.

## Product gates (step 6, on `ea19065`, diagnostic)

- context_manifest: 423 OK.
- feedback_store: 403 OK (6 skipped).
- relval: 73 OK (1 skipped).
- Consistency check, sh / PowerShell 7 / Windows PowerShell 5: `REVIEW_REQUIRED (23 hits)` in each, twice, which is
  the known baseline. Without Python, all three print `ERROR: Python 3 not found` and exit 2.
- Jev, with the existing credential only in the `valid` child's environment. 12 scenarios:
  - valid: produced by Jev, validity passed, floor held;
  - no key, rejected key, transport error, invalid body, wrong shape, HTTP 500, redirect refused, budget lowered
    (`below_floor`) and secret in field: built-in fallback, floor held;
  - both NONE shortcuts: Jev was not invoked.

  The credential appeared in no manifest, audit or process output.
- Privacy, `origin/v4-release..HEAD` (12,850 added lines, 111 files):
  - 0 private-project tokens;
  - the credential is in neither the diff nor any tracked file;
  - 1 path-pattern hit: `v4-final-b4-status.md` quotes the generic placeholder `/c/Users/x`. It is not a real path
    or identity.

## Not done

- No re-run of NW-2 or RV-28, and no change to G9, the fixtures or the grading.
- No push. `master`, PR #1 (draft) and `origin/v4-release` are unchanged.
