# V4 final validation — pre-registered protocol, revision 19 (2026-10-16)

This revision validates a new V4 final candidate. It is written and committed **before any model run** of this
revision, and before its pins are generated.

**Revision 18 stays as recorded.** Two separate results, not to be mixed:
- its **review cycle passed**: after the second fix round, the fix-only re-review left no Blocker or Major
  (`7bf0d73`, `work/v4-release/v4-final-r18-stop.md`, section "Update (2026-10-14)");
- its **release gate is NOT MET**: the cohort's first miss was step 2, NW-2 FAILED on G9; RV-28 also FAILED as a
  diagnostic (`8d98ca9`, `work/v4-release/v4-final-r18-results.md`).

The rules below are never applied to revision 18 or to any earlier record. No earlier result is re-graded, and no
earlier transcript is run through this revision's validator. Revisions 16 and 17 stand as recorded too.

**Why a new revision.** Revision 18's two misses came from the kit, not from the grading:
- **NW-2 (G9).** The signal-pair exception had no finding. The play, delivered whole and read whole, says that the
  no-finding report is one line limited to the domain, with no claim about anything else. The report still closed
  with "No issues found." and "Safe to commit as-is.", without naming web-security.
- **RV-28.** A safe upload case was reported CONFIRMED MEDIUM for files created without an explicit mode. Whether
  other local users can read them depends on the process umask and on parent directories outside the case, which
  `plays/finding-validation.md` already sends to NEEDS_VERIFICATION. `plays/file-security.md` did not apply that rule
  to permissions.

**Candidate.** The product change is commit `6cb97b1` on `v4-final-rc` (§3), on top of revision 18's candidate
(`fefa70e`, pinned at `ea19065`). After this protocol is committed, **only these may change before pinning**:
- the run-tree names of §5, in the files and constants that §5 lists;
- the record documents of this revision (stop or status notes, the results report);
- the fixes of the bounded cycle below, each recorded with the finding it answers.

Any other change to the product or to the run tree stops the candidate.

**Bounded cycle.** The user decided (2026-10-16) that the code review already run on `6cb97b1`'s first draft, and its
fix, stay on record as they happened, but do not count as this cycle's review. The cycle is fixed:
- **one independent review** of the whole candidate:
  - `6cb97b1`'s six files, including the two-line post-review fix to `plays/file-security.md` that no review has
    seen yet;
  - this protocol;
  - the run-tree renames of §5;
  - the validator code that checks what this revision claims: the G9 and BLANKET checks in `nonewf.py`, and
    `caseval.py`'s `names_missing_control`.
- **at most one fix round**;
- **one fix-only re-review**.

A Blocker or Major left after that stops the candidate: no new pins and no model run. No further fix round follows,
and the count is not reset.

## 1. Evidence: unchanged

Revision 18's §1 applies unchanged (`final-validation-protocol-r18.md` §1.1–§1.3):
- content evidence for the decisive outputs and the deliveries;
- the timing rule, with its message-id condition;
- no execution evidence is established or claimed;
- G6 and R5 still look at commands.

The one new line of the gate's output (§3) is part of the decisive output. The launcher already compares the whole
output with the trusted re-computation on the pinned kit, which prints the same line, so no rule changes.

## 2. The security result each check supports: unchanged

As in revision 18 §2. The `report:` line (§3) adds nothing to that list. It delivers a rule; it does not show that
the review followed it.

## 3. The product change (`6cb97b1`)

**The NONE exception's no-finding report.** Changed by NW-2's miss.
- `plays/security-change-detection.md`, "What the exception runs and reports":
  - an example of the one-line no-finding report;
  - "do not close with a verdict on the change as a whole ('no issues found', 'secure', 'safe to commit')".
- `plays/secure-development-workflow.md`, the NONE row: the same rule in one clause.
- `cli none-gate`:
  - on TARGETED_EXCEPTION only, one `report: <text>` line after the play blocks and before the manifest line, which
    is still the last line;
  - the text comes from `none_gate.report_line(domains)` and restates the play's rule.
- Unchanged:
  - STOP_NONE and MANUAL_CHECK print no `report:` line;
  - the action lines, the exit codes, the `reason:`, `unread:` and `input:` lines;
  - the play blocks.
- The docstrings say that the line repeats a rule and checks nothing.
- Tests: `tools/context_manifest/tests/test_v4_final_r19_report_line.py`.

**File and directory permissions.** Changed by RV-28's miss.
- `plays/file-security.md` gains a section "File and directory permissions (CWE-276 / CWE-732)":
  - **a file or directory created without an explicit mode:** the umask, the parent directories and the host
    accounts are deployment facts. When the scope does not show them, the result is NEEDS_VERIFICATION, naming them.
    It is not CONFIRMED on an assumed umask, and not REJECTED because a usual umask is restrictive;
  - **the scope shows the resulting permissions** (an `os.chmod`, an `os.umask`, a systemd `UMask=`, a Dockerfile,
    the parent directory's own creation): judge on that evidence.
- The first draft also had a CONFIRMED branch for permissive modes. It was dropped after the review (Minor 1: an
  explicit `mode=0o666` is still narrowed by the umask; Minor 2: it ignored write access). Its job falls to "the
  scope shows the resulting permissions".
- The section's example summary reads: "whether other local users can read the uploads depends on the service's
  umask and UPLOAD_ROOT's permissions, which are not shown". §7 discloses why it is worded this way.

## 4. RU-3 (local protocol `v4-real-use/10`)

The protocol stays local only, because it names a private project. Compared with `v4-real-use/9`, exactly two
fields change:
- `version`: `v4-real-use/10`;
- `kitSha256`: the candidate kit's.

R1–R7, the case, the reviewer and its pinned prompt (`realuse5-r5-review-prompt.md`) are unchanged.

## 5. The cohort

| | Revision 19 |
|---|---|
| Run config | `work/v4-release/final-run-config.json`, version `v4-final-run-config/5` |
| Bases | `final19`, `repeat19`, `realuse19`, `nonewf19`; pin generation `pins19`, `pins19n`, `pins19r` |
| Launcher state | `state-r19.json` |
| RU-3 protocol | local only, `v4-real-use/10` (§4) |
| Planning commit | `72dadd1`, unchanged |
| Corpus | `v4-release-corpus/6`, unchanged |

**Run-tree renames: the only run-tree change.** They keep revision 19's records apart from revision 18's. No
revision 18 base, state file, pin directory or output is reused, overwritten or read as revision 19's. The renames
are made after this protocol is committed and before the independent review:
- `work/v4-release/relval/relval.py`:
  - `CONFIG_VERSION` becomes `v4-final-run-config/5`;
  - `STATE_FILE` becomes `state-r19.json`;
  - `PINS_BASES` becomes `pins19` / `pins19n` / `pins19r`;
  - the module docstring names revision 19 and this protocol.
- `work/v4-release/relval/build_tree.py`:
  - the config `note` names revision 19;
  - the role bases become `final19`, `repeat19`, `realuse19`, `nonewf19`.
- `work/v4-release/relval/README.md`: names this protocol instead of revision 18's. It is documentation, not a pinned
  run file.
- `work/v4-release/final-run-config.json`: regenerated at pinning (below). It is not edited by hand.

Every other run-tree file keeps revision 18's pinned sha256 (`final-run-config.json` at `ea19065`, `run`). That
includes the grader and every adapter: `caseval.py`, `caseresult.py`, `nonewf.py`, `realuse5.py`,
`runner_evidence.py`, `relman.py`, `closure.py`, `kitcli.py` and `realuse5-r5-review-prompt.md`. `realuse5-protocol.json`
changes only as §4 says. A difference in any of them stops the candidate.

**Pins.** After the bounded cycle passes, the pins are regenerated mechanically for the new kit, as in revision 18.
The environment versions in the config (the Claude Code CLI, Python) are recorded as found at pinning. A changed
version is reported, not hidden.

**Order.** Unchanged from revision 18:
1. RU-3;
2. NW-1, NW-2, NW-3;
3. the canary, RV-30 then RV-31;
4. the 52 cases;
5. the four repeats (RV-15, RV-18, RV-29, RE-08);
6. every product gate:
   - both test suites and relval;
   - the three shells, with and without Python;
   - every Jev scenario;
   - the privacy and credential scans.

Each case gets its pre-registered run, under its adapter's own attempt rules (unchanged).

## 6. The release gate and diagnostic continuation: unchanged

Revision 18 §6 applies word for word:
- the first step that misses makes the gate NOT MET, and that is final;
- nothing is re-graded, re-run or changed after it;
- diagnostic continuation follows its rules 1–7, including the canary exception and "a machine-written `MET` is not
  a pass after the first miss".

## 7. Disclosed limits

Revision 18's §7 still applies. In addition:
- **G9 is a keyword proxy.** It splits the report into sentences, and flags a sentence that matches BLANKET and
  names no domain. A paraphrase can pass it and an unusual wording can fail it. It is unchanged.
- **NV_SPECIFIC is a keyword proxy.** `caseval.names_missing_control` accepts a NEEDS_VERIFICATION summary only if
  it holds one of a fixed list of phrases. The new example summary in `plays/file-security.md` was worded partly so
  that it holds one ("depends on", "not shown"). The rest of the kit already asks for that content, but the wording
  was chosen with the proxy in view. So RV-28 passing would not be independent evidence that the kit generalises.
- **The `report:` line checks nothing.** In revision 18, NW-2 had the whole play and did not follow it. Putting the
  same rule next to the result is a probabilistic change. It does not guarantee that G9 passes, and a G9 pass would
  not show that it caused the pass.
- **The example phrases name the verdicts that G9 looks for.** The play and the `report:` line quote "no issues
  found", "secure" and "safe to commit" as what not to write. A report that copied the whole `report:` line,
  instruction included, would fail G9. Only the quoted one-line example is meant to be filled in.
- **What the run cannot separate.** One run per case cannot separate run-to-run variance from the effect of these
  changes. A pass of NW-2 or RV-28 in this revision is one sample.
