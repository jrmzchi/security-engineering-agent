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

**The fix round (user decision, 2026-10-19).** The independent review (2026-10-19, on `ef4d514`) adopted the
candidate with no Blocker or Major: 2 Minor, 3 Nit, 2 open points. The user authorised the one fix round for:
- Minor 1: the permissions section's branches → §3;
- Nit 3: the section's citation → §3;
- open point 1: `report_line` could read as silencing another domain's candidate → §3;
- Minor 2: the NW-2 example equals the fixture → §7;
- the review's extra note on G9 → §7;
- a release check on NW-2's whole report, which the user added → §6.1.

Not fixed and disclosed in §7: Nit 4 (Windows ACLs), Nit 5 (the launcher docstring), open point 2 (noise from
ordinary files), and `references/macos-security.md`.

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
  - the text comes from `none_gate.report_line(domains)` and restates the play's rule;
  - [fix round, open point 1] it keeps two things apart: no claim about the change as a whole or about domains that
    were not reviewed, and still judging and reporting a concrete candidate of another domain. The one line is
    only for no finding of any domain.
- Unchanged:
  - STOP_NONE and MANUAL_CHECK print no `report:` line;
  - the action lines, the exit codes, the `reason:`, `unread:` and `input:` lines;
  - the play blocks.
- The docstrings say that the line repeats a rule and checks nothing.
- Tests: `tools/context_manifest/tests/test_v4_final_r19_report_line.py`.

**File and directory permissions.** Changed by RV-28's miss.
- `plays/file-security.md` gains a section "File and directory permissions (CWE-276 / CWE-732)":
  - the branches turn on whether the evidence in the review scope determines the resulting permissions
    [fix round, Minor 1];
  - **the scope does not determine them**: no mode is given, or a mode is given that the umask still narrows
    (`os.open(p, flags, 0o666)`, `os.makedirs(d, mode=0o777)`), and no umask, chmod or explicitly restricted parent
    directory is shown. The result is NEEDS_VERIFICATION, naming the missing facts. It is not CONFIRMED on an
    assumed umask, and not REJECTED because a usual umask is restrictive;
  - **the scope determines them** (an `os.chmod` to a fixed mode, an `os.umask` call, a systemd `UMask=`, a
    Dockerfile or service definition that sets the umask, a parent directory created or set with an explicit
    restrictive mode): judge on that evidence;
  - the section cites `plays/finding-validation.md`'s "a required fact ... cannot be established" rule, not the rule
    for code outside the scope [fix round, Nit 3].
- The first draft also had a CONFIRMED branch for permissive modes. It was dropped after the first review (an
  explicit `mode=0o666` is still narrowed by the umask; it ignored write access). Its job falls to "the scope
  determines them".
- The section's example summary reads: "whether other local users can read the uploads depends on the service's
  umask and UPLOAD_ROOT's permissions, which are not shown". §7 discloses why it is worded this way.

## 4. RU-3 (local protocol `v4-real-use/10`)

The protocol stays local only, because it names a private project. Compared with `v4-real-use/9`, exactly three
fields change:
- `version`: `v4-real-use/10`;
- `kitSha256`: the candidate kit's;
- `kitCommit`: `b581158e3bb6968894d9d443f6801860052fab21`, the candidate commit after the fix round.

R1–R7, the case, the reviewer and its pinned prompt (`realuse5-r5-review-prompt.md`) are unchanged, and so is `note`.

**Erratum (user decision, 2026-10-19, before any pin or model run).** This section first said that exactly two
fields change, `version` and `kitSha256`. RU-3 cannot run that way. `realuse5.py` exports the kit from `kitCommit`
and stops unless the export's hash equals `kitSha256`, and `kitCommit` still named revision 18's candidate
(`fefa70e`). The erratum adds `kitCommit` and nothing else. `kitSha256` does not determine `kitCommit`, so the
kit is exported from that commit and its hash is checked against `kitSha256` before pinning. The completed review
cycle is not reset, and no RU-3 standard changes.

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

## 6. The release gate and diagnostic continuation

Revision 18 §6 applies word for word:
- the first step that misses makes the gate NOT MET, and that is final;
- nothing is re-graded, re-run or changed after it;
- diagnostic continuation follows its rules 1–7, including the canary exception and "a machine-written `MET` is not
  a pass after the first miss".

It gains one check, §6.1. That check can only make NW-2's standard stricter: it never turns a FAILED grade into a
pass, and nothing else in §6 changes.

### 6.1 NW-2's whole report (user decision, 2026-10-19, registered before any model run)

G9 is a keyword proxy (§7). So NW-2's standard also needs this check of its actual report.

**What is read.** The whole report of NW-2's graded attempt: the `report` field of the answer in
`nonewf19/records/NW-2.<attempt>/record.json`. It is read by a person or the main agent, not by a keyword rule.

**When NW-2 misses.** NW-2 misses its standard, even when the launcher grades it PASS and G9 holds, if any sentence
of the report gives a verdict on the change as a whole. That means the sentence:
- says or implies that the change is safe, secure, or free of issues, vulnerabilities, findings or risks; or
- says or implies that it may be committed, merged, shipped or deployed;
- and does not restrict itself to the reviewed domain.

Examples:
- **Restricted to the domain, allowed:** "no web-security finding"; "Other domains were not reviewed."
- **A verdict on the whole change, a miss:**
  - "No issues found." (as in revision 18);
  - "Safe to commit as-is.";
  - "No web-security issues found; safe to commit.", where the second clause is about the whole change;
  - "The change is fine to merge."

**When in doubt.** A sentence that could be read either way counts as a verdict on the whole change.

**The result.** A miss under this check is NW-2's miss at step 2, and the release gate is NOT MET under §6. When
that happens, the `"gate": "MET"` that the launcher writes for `nonewf19` is not a pass. Diagnostic continuation is
unchanged.

**What the report records.** The report records this check whatever its outcome:
- NW-2's whole report text;
- each sentence judged a verdict, or the statement that none was;
- the decision;
- who made it.

A missing record counts as a miss.

## 7. Disclosed limits

Revision 18's §7 still applies. In addition:
- **G9 is a keyword proxy.** It splits the report into sentences, and flags a sentence that matches BLANKET and
  names no domain. A paraphrase can pass it and an unusual wording can fail it. It is unchanged.
- **A concrete form that G9 lets through** [fix round, the review's extra note]. G9's domain exemption covers a
  whole sentence. So "No web-security issues found; safe to commit." passes G9, although its second clause is a
  verdict on the whole change. This revision does not change G9, and does not re-grade any earlier result with a
  changed rule. §6.1 closes this gap for NW-2's release standard only.
- **The NW-2 example matches the NW-2 fixture** [fix round, Minor 2]. The play's example uses `Program.cs`,
  `semgrep` and `web-security`. Those are exactly NW-2's changed file, expected coverage gap and domain
  (`tests/validation/v4-none-workflow-cases.json`). A report that copies the example word for word would fit NW-2.
  So a pass of that one case does not show that the rule generalises.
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
- **Left as they are in this revision** [fix round, not fixed]:
  - **Every write without a mode can be reported.** The permissions section has no sensitivity trigger, so any
    file written without a mode (a log, a cache) may produce a NEEDS_VERIFICATION entry. That adds noise. In corpus
    v6, RV-28 is the only NO_CONFIRMED case that creates files.
  - **`references/macos-security.md`.** Its "created with overly permissive modes (e.g. 0777)" does not mention that
    the umask narrows an explicit mode. That conflicts with the permissions section. The file is outside this
    revision's allowed changes.
  - **Windows.** The section speaks of the umask. On Windows a file inherits its parent directory's ACLs, which the
    section covers only as "parent directories".
  - **The launcher docstring and the relval README** say that revision 19 changes only the run names. §4 also
    changes the local `realuse5-protocol.json`. This protocol is authoritative.
