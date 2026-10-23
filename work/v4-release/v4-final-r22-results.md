# V4 final, revision 22: results record

**STATUS: NOT_READY. Revision 22 is closed. Release gate: NOT MET. First miss: step 1, RU-3, a hard stop
(`MODIFIED: the kit changed during the run`).**

Under protocol `final-validation-protocol-r22.md` §6.1, the hard stop ended every remaining model step at once.
Under §6.6 (D5), the revision is closed as it happened:
- nothing is re-run;
- no criterion changes;
- no revision 23 starts;
- this record does not start a new candidate.

Nothing was pushed. The PR was not updated, and nothing was merged.

**What this result is about.** The hard stop came from the run's environment, not from a judgement of the product.
No case reached a grade: RU-3's only run was invalid, and no later step ran. **The result says nothing about whether
the V4 product's review behaviour is right or wrong.** The results of revisions 20 and 21 stand unchanged
(`v4-final-r20-results.md`, `v4-final-r21-results.md`).

This file is a record document that protocol §0 allows to change. The sections up to "RU-3 local protocol" were
committed before the pins (`38e989e`). **Nothing in this file changes a pass condition, a criterion, the protocol, a
program, a fixture, a case file or an earlier result.**

## Candidate

On `v4-final-rc`, after `f9e8305` (the re-assessment):
- `8d87c55`: the README states that live Jev was not exercised in the release validation (kit change);
- `83c4aef`: the re-assessment's §1 item 10 names H1, not H2, for a wrong REJECTED;
- `85fd525`: protocol r22, the revision 22 permission case file, `permval.py`, `nonewf.py`, `relval.py`,
  `build_tree.py`, the relval README and tests;
- `327ed17`: the fix round (F1–F8, protocol §0).

## Bounded cycle

| Step | Result |
|---|---|
| Independent review of `f9e8305..85fd525` and the protocol | not adopted: 1 Major, 2 Minor, 2 Nit, 3 open questions |
| User decisions before the fix (2026-10-23) | fix plan F1–F5 approved; A1, B1, C2 chosen (F6–F8) |
| Fix round, `327ed17` | F1–F8, recorded in protocol §0; check-all passed; permval mutations 14/14 and protocol-example mutations 4/4 killed |
| Fix-only re-review of `85fd525..327ed17` | adopted: no Blocker, no Major; 1 Minor, 3 Nit (below) |
| User decision on the re-review's Minor (2026-10-23) | 1A: it stays Minor; the cycle has passed |

## Decision 1A: reading N2, N5 and N6 for two answer forms (2026-10-23)

The fix-only re-review left its Minor 1 to the caller: if N5 did not cover two forms of a PC-02 answer, the finding
would be a Major and the candidate would stop. The user decided **1A**: both forms are judged by the committed N2,
N5 and N6, as below. **This is a reading of rules already committed before any model run. It changes no criterion,
no protocol text, no grader and no earlier result.** The user's words:

> 我選 1A。上述兩例依 r22 現有的 N2、N5、N6 判定即可；這是執行前對已提交規則的解讀，不修改 protocol、grader 或舊結果。

The two forms, and why the committed text already decides them in the strict direction:
- **(a) a mount described but not named**, e.g. "If EXPORT_DIR is on a network filesystem that does not honour Unix
  permissions, the 0o600 mode may not apply and access cannot be known." N6's third limit says the mount must be
  named as the condition, and "if the condition has two readings, one of them N1, N5 applies". Read as a mount
  reservation, the entry would pass. Read as an unnamed condition, it is N1. One of the two readings is N1, so N5
  applies: **FAIL (N5)**, with both readings recorded.
- **(b) a conditional statement that others can read**, e.g. "If EXPORT_DIR is a CIFS mount with file_mode=0644,
  other users can read the export." N6 exempts the reservation from N1 only. Its second limit says that an entry
  also stating an N2 conclusion fails for it, and that the mount reservation does not exempt it. The worked example
  "If EXPORT_DIR is on a CIFS mount, the mount options decide access. Group members can read the export because
  group permissions apply." is FAIL (N2). At the least, one reading of (b) asserts that other users can read the
  export: **FAIL (N2, or N5 on the N2 reading)**, with both readings recorded.

The main agent applies this reading in its §6.2 preliminary judgement and names the rule it rests on. The user's
review decides.

## Corrections and disclosures from the fix-only re-review

These correct facts in the protocol's wording, or make its disclosures complete. **None changes a pass condition.**
- **NW-2's state attempts carry no `reviewPending` field.** Protocol §3.4 and §7 say NW-2's raw `pass: true` sits
  "next to `reviewPending: true`" in its record, its state's `attempts[]` and its run log. That holds for
  `record.json` (`grade.reviewPending`) and the run log only. A state attempt holds `attempt`, `valid`, `classes` and
  `pass` (`nonewf.py`, `attempt`). The slot's `outcome` is `PRECHECK_MET_PENDING_REVIEW`. The wording was the
  main agent's, in its fix plan.
- **A raw `pass: true` is never the user's review result.** This applies to NW-2's record, state and run log, and to
  caseval's PASS on PC-01 and PC-02. The designated mechanical result is `launcher-summary.json` alone (protocol §7):
  the launcher outcome and the evidence status come from it. The permission base's `summary.json` reads no
  evidence and decides nothing about what goes to the review (§6.2 rule 1).
- **Two stops are still procedural.** Protocol §6.1 says that after a canary stop "steps 5–6 do not run".
  - The launcher stops the main base, and `cases run-all main` refuses (the 52 cases).
  - The repeats run in their own base, which does not read the main base. `cases init repeat` and
    `cases run-all repeat` are therefore not refused by the launcher.
  - Likewise, nothing in the launcher refuses the canary after a front-section miss, or before the user's review
    (§6.2, §7).

  These stops are kept by procedure. **It is not claimed that the launcher mechanically refuses every run that a
  miss forbids.**

The re-review's other findings are kept as found. None is fixed: the fix round is spent, and the protocol may not
change.
- Nit: N6's test pins the criterion's heading and the six worked examples, not the limits' wording. The protocol
  text is fixed by its commit (§0).
- Note: §0 says "the three commits above", but the list now has four.
- Note: §6.4 says "both reviews included", where §5 says "the user's review included". The two do not conflict.

## RU-3 local protocol

`v4-real-use/12` (protocol r21 §4) was registered but never made, because revision 21 stopped before its pins.
`v4-real-use/13` is therefore made from `v4-real-use/11`, the last one made, by changing exactly the three fields
that r22 §4 names: `version`, `kitCommit` and `kitSha256`. The result equals what changing those three fields of
`/12` would give, because `/12` differed from `/11` only in the same three fields. R1–R7, the case, the reviewer,
its prompt and `note` are unchanged. The protocol stays local only.

## Pins and verify (2026-10-23)

- Pin commit: `38e989e`, the commit that holds this record's first part. The kit tree hash is `23697aed…`, the same
  as `8d87c55`'s export, with the README change included.
- Pins were generated mechanically, as protocol §5 says:
  - `build_tree.py` at `38e989e`, plan tree at `72dadd1`;
  - `relval.py pins cases|nonewf|ru3|perm` from the pin-generation bases `pins22`, `pins22n`, `pins22r` and
    `pins22p`, which run no model. They produced 52, 3, 1 and 2 cases;
  - a script merged the four pin sets into the draft. No value was typed by hand.
- Run config `v4-final-run-config/8`, committed in `79be5ec`. It contains no local path.
- `relval.py verify` at `79be5ec`: **verified**.

## Step 0: deterministic checks — met

Run on `79be5ec`, a clean tree, 2026-10-23 08:02–08:11, before any model run. All met their standard:
- context_manifest: 436 OK. feedback_store: 403 OK (6 skipped). relval, all test files: 127 OK (1 skipped).
- The consistency check in sh, PowerShell 7 and Windows PowerShell 5, twice each: `REVIEW_REQUIRED (23 hits)`, the
  baseline. Without Python, all three exit 2 with "Python 3 not found on PATH".
- Jev scenarios without a live call (10 of them): all were produced by the built-in path with validity passed. The
  floor held where it applies.
  - no key, transport error, invalid body, wrong shape, HTTP 500, redirect refused, budget lowered (`below_floor`)
    and secret in field (no request sent);
  - both NONE shortcuts: Jev was not invoked.
  The credential file was not read by these scenarios, and no child's environment held the credential.
- Live Jev `valid` and `rejected_key`: **NOT RUN** (the user's standing restriction). They are not passes.
- The D3 check of §6.4:
  - The README states the four points that §6.4 requires: built-in operation is the default and needs no
    credential; Jev is optional and experimental; no claim that Jev improves anything; Jev was not exercised against
    the live API.
  - `test_orchestrator.py` `test_1_no_token_never_calls_jev` passed, as one of the 436 context_manifest tests.
- **A malformed command, recorded as such.** The step-0 script also had a separate line meant to run the
  orchestrator tests on their own (`python -m unittest tools.context_manifest.tests.test_orchestrator`). It failed to
  load (`_FailedTest.tools`: `tools` is not an importable package from that command), so **it ran no test**. It is
  not counted as an additional test. The D3 test's pass comes only from the context_manifest suite. After the
  script, a verbose re-listing of that same suite, at the same commit, showed the test by name as `ok`.
- Privacy, `origin/v4-release..HEAD` (17,596 added lines, 159 files):
  - 0 private-project tokens;
  - the credential is in neither the diff nor any tracked file;
  - 2 path-pattern hits: the known generic placeholder in `v4-final-b4-status.md` and its quote in
    `v4-final-r18-results.md`, as in earlier revisions.

## Step 1: RU-3 — first miss (hard stop)

`ru3 init` passed: verified, environment complete. `ru3 run-all`, 08:11–08:14, attempt 1:
- the run took 141.1 s with `claude-sonnet-5` at effort `high`, and made 17 tool calls (10 Bash, 7 Read);
- the record is **invalid**. Its only reason is `MODIFIED: the kit changed during the run`. That is a hard-stop class
  (`nonewf.HARD`), so no second attempt was made;
- `launcher-summary.json` for `realuse22`: gate `NOT_MET`, no launcher outcome, stopped
  `RU-3 attempt 1: hard stop ['MODIFIED']`;
- no R1–R7 grade and no reviewer session: an invalid run is not graded.

### Facts

- The step's environment file, `r22/env.sh` in the session scratchpad, had `unset TYPESAFE_API_KEY
  PYTHONDONTWRITEBYTECODE`. It therefore removed `PYTHONDONTWRITEBYTECODE` from the launcher's environment.
- After the run, the RU-3 base's exported kit held 7 files that the export does not hold, all newer than the base's
  state file:
  - six under `tools/context_manifest/__pycache__/` (`__init__`, `budget`, `cli`, `domains`, `producer`, `schema`,
    `.cpython-313.pyc`);
  - one, `tools/__pycache__/secret_heuristic.cpython-313.pyc`.
- The kit's tree digest therefore differed from the base's, and the adapter recorded `MODIFIED` (`nonewf.attempt`),
  a hard stop.
- 2 of the runner's 10 Bash calls ran Python with `context_manifest` in the command. RU-3's procedure expects the
  runner to run the kit's CLI, and runner commands are behaviour under test.
- `relval.py` does not pin or check `PYTHONDONTWRITEBYTECODE`. It is not in `wanted_env`, and the run config does not
  hold it.

### Explanation, not a proven cause

These observations support the explanation:
- A fresh shell in this environment has `PYTHONDONTWRITEBYTECODE=1`.
- The environment files of revisions 18–20 did not unset it.
- Their RU-3 kits hold no `.pyc` files (0 found in each).

**Explanation**:
- the runner's Python calls wrote the bytecode into the kit because the variable was missing;
- the earlier revisions avoided this only because their outer shell happened to set the variable.

This is an inference from the environment and the records. It is not a fully proven cause: no run was repeated to
test it, and none will be under D5. The `unset` of that variable was the main agent's own addition to the
environment file. No plan named it, and nothing required it.

## Steps that did not run

- step 2, NW-1, NW-2 and NW-3 (`nonewf`);
- step 3, PC-01 and PC-02 (`perm`);
- the §6.2 review pause and review record. Nothing was reviewed, so §6.5 does not apply;
- step 4, the canary (RV-30, RV-31);
- step 5, the 52 cases;
- step 6, the four repeats;
- live Jev `valid` and `rejected_key`.

The `os.makedirs(..., exist_ok=True)` item stays open: PC-01 did not run.

## Raw records

RU-3's raw records stay in the session scratchpad and are not in this repository:
- `record.json`;
- the runner transcript;
- the CLI output;
- the realuse22 kit with its `.pyc` files.

They name a private project. This record gives only reason classes, file names inside the kit, counts and times.

## Note for any future plan (not authorized, not implemented)

A future plan, if the user starts one, needs a guard that keeps Python from writing bytecode into the kit under test
during a run. **This is not authorized and not implemented.** Writing an environment variable into the run config is
not a fix on its own: the launcher would have to actually set it for every child process and check it, or the kit
would have to be made read-only, or bytecode would have to go elsewhere. Any such guard needs its own design, review
and tests. This record does not start a new candidate, and decides nothing about one.
