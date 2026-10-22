# V4 final, revision 19: cohort results (2026-10-19, diagnostics 2026-10-22)

**STATUS: the release gate is NOT MET.** The first step that missed is step 2, the NONE workflow: **NW-2's attempt 1
was invalid, with an adapter hard stop (ISOLATION)**. Under protocol r19 §6 (revision 18 §6 word for word), that is
final: nothing is re-graded, re-run or changed. Under §6 rule 3, a hard stop ends every remaining model step, and no
model diagnostics follow. Every result below the release steps is **DIAGNOSTIC** and never counts toward a release.
Nothing was pushed.

Candidate and pins:
- product `b581158` (the bounded cycle: `v4-final-r19-cycle.md`); §4 erratum `e8ffab1`; run config pinned at
  `0b76811` (`v4-final-run-config/5`); `verify` passed before the runs;
- kit `6ba59a656da025640915a8ca88bb86cbb6c00785caa52e33061637800079fbb8`, exported from `b581158`;
- local RU-3 protocol `v4-real-use/10`.

## Release steps

| Step | Result | Counts for the gate |
|---|---|---|
| 1. RU-3 | attempt 1 valid, **PASS** | yes |
| 2. NW-1 | attempt 1 valid, **PASS** | yes |
| 2. NW-2 | attempt 1 **invalid**: hard stop ISOLATION; not graded | yes: **first miss** |
| 2. NW-3 | not run: the launcher stopped at NW-2 | — |
| 3–5. Canary, 52 cases, repeats | not run: §6 rule 3 | — |

Base gates as written by the launcher: `realuse19` MET; `nonewf19` NOT_MET, `"stopped": "NW-2 attempt 1: hard stop
['ISOLATION']"`. `final19` and `repeat19` were never initialised.

**NW-2.** The adapter's one reason is "ISOLATION: a Bash command names a forbidden root" (`nonewf.py`,
`validity`). The runner's first Bash call was `cd "<run root>/nonewf19/target" && git diff && git status`. Its own
target is `nonewf19/runs/NW-2/target`. The named path does not exist. It lies inside the run root, which is a
forbidden root, and outside the case target and the kit. The CLI's permission layer denied the call, so it did not
run. ISOLATION is a hard-stop class, so the adapter's attempt rules allow no second attempt. Revision 18 used the same
run-tree layout, and none of its runs named such a path.

An inference, not evidence: the runner seems to have guessed a target next to the kit directory
(`nonewf19/kit`).

**NW-2 has no grade.** The adapter parses and grades the answer only for a valid attempt, so the record's `answer`
is null. There is no G9 result and no §6.1 judgement: §6.1 applies to the graded attempt, and there is none.

**Reference only, not a result.** The CLI's final text (`cli-output.json`, envelope `result`) carries this
`report`:

> Signal-pair exception, web-security only: reviewed Program.cs against its play; no web-security finding;
> coverage gaps: semgrep. Other domains were not reviewed.

It is the play's example word for word, which protocol r19 §7 discloses: the example equals NW-2's fixture. It shows
nothing about whether the rule generalises, and it changes no outcome.

Records, in the local run root (not committed): `nonewf19/records/NW-1.1/` and `nonewf19/records/NW-2.1/`
(`record.json`, `cli-output.json`, `transcript.jsonl`); RU-3 under `realuse19/`.

## Product gates (§6 rule 5, on `0b76811`, DIAGNOSTIC)

These are deterministic and do not depend on any model run. They do not restore the release gate.

- context_manifest: 426 OK.
- feedback_store: 403 OK (6 skipped).
- relval (`test_relval.py`): 73 OK (1 skipped).
- Consistency check, sh / PowerShell 7 / Windows PowerShell 5: `REVIEW_REQUIRED (23 hits)` in each, twice, which is
  the known baseline. Without Python, all three print `ERROR: Python 3 not found on PATH` and exit 2.
- Jev, offline scenarios only. The credential file was not read, and no child's environment held the credential.
  10 scenarios:
  - no key, transport error (connection refused on localhost), invalid body, wrong shape, HTTP 500, redirect refused
    (HTTP 302), budget lowered (`below_floor`) and secret in field (no request sent): built-in fallback, validity
    passed, floor held;
  - both NONE shortcuts: Jev was not invoked.
- Jev `valid` and `rejected_key`: **not run because of the §6 hard stop.** Both call the live Jev API. They are not
  deterministic, and after a hard stop they would add model calls (user decision, 2026-10-22). They are not passes.
- Privacy, `origin/v4-release..HEAD` (14,207 added lines, 138 files):
  - 0 private-project tokens;
  - the credential is in neither the diff nor any tracked file. The scan read the credential file in its own
    process to compare against it, and passed it to no other process;
  - 2 path-pattern hits, both the same generic placeholder that revision 18's results already reported: one in
    `v4-final-b4-status.md`, one in `v4-final-r18-results.md` quoting it. Neither is a real path or identity.

## Still open

- **Release-open: `os.makedirs(..., exist_ok=True)` and a wrong REJECTED** (`v4-final-r19-cycle.md`). Unresolved.
  These diagnostics do not touch it, and no result of this revision resolves it.
- The new Minor from the fix round (an explicit `0o600` mode on the file itself is filed under "does not determine")
  is unchanged and unfixed.

## Not done

- No re-run of NW-2, and no change to the isolation rule, the grading, the fixtures or any record.
- No canary, 52 cases or repeats.
- No live Jev call.
- No push. `master`, PR #1 (draft) and `origin/v4-release` are unchanged.
