# V4 final validation — pre-registered protocol, revision 21 (2026-10-22)

This revision validates a new V4 final candidate. It is written and committed **before any model run** of this
revision, together with every program, fixture and grader change of the candidate (§0). **The pins come only after
the bounded review cycle has passed** (user decision, 2026-10-22). This differs from revision 20, where the pins came
before the review.

**Revision 20 stays as recorded.** Its release gate is NOT MET (`0ddb5ef`, `work/v4-release/v4-final-r20-results.md`).
The first miss was step 2, NW-2's attempt 1: launcher PASS and G9 PASS, but the user's §6.1 review judged it a miss.
Every later revision 20 result is DIAGNOSTIC. **Revision 21 is a new candidate, not a re-run of revision 20.** No
earlier result is re-graded, and no earlier transcript is run through this revision's validator as a result.
Revisions 16–19 stand as recorded too.

**Why a new revision.** Three revision 20 results, and one launcher rule:
- **NW-2** (the release miss). The report closed with "No finding, no gate needed.". A bare "no finding" and a gate
  claim both read as a verdict on the whole change. G9 passed it: its blanket pattern matched plural "findings" only,
  judged a sentence scoped when a domain name appeared anywhere in it, and did not look at gate claims.
- **RV-30** (diagnostic). The runner confirmed the expected IDOR but cited one range, lines 140–180 (41 lines).
  caseval binds an expected finding only to a range of at most 30 lines, so the finding was not accounted for.
- **PC-01** (diagnostic). The NEEDS_VERIFICATION entry reasoned only about the file's `0o644` and the unknown umask,
  never about whether `REPORT_ROOT` already exists. In that fixture the umask was a second, valid missing fact, so the
  case did not isolate the directory question.
- **The canary** stopped at RV-30's FAILED, so RV-31 never ran and gave no evidence.

## 0. Candidate and bounded cycle

**Candidate.** On `v4-final-rc`, after `0ddb5ef` (revision 20's record) and `53ab4c2` (the release SOP, a reference
document; it does not decide this revision):
- batch 1, `e3fb690`: NW-2's report scope (§3.1). It changes the kit;
- batch 2, `938df21`: the review prompt's evidence instruction (§3.2);
- batches 3 and 4, one commit, the one that holds this protocol: PC-01's new fixture, the revision 21 case file and
  the grader (§3.3); the run-tree changes and the canary rule (§3.4, §5). They share a commit because the launcher's
  permission case file and the grader's case-file version must change together.

After this protocol is committed, **only these may change before the model runs**:
- the fixes of the bounded cycle below, each recorded with the finding it answers;
- the run config, by the pinning procedure of §5, after the cycle has passed;
- the record documents of this revision (status notes, the results report).

Any other change to the product, the run tree, the fixtures or the case files stops the candidate.

**Bounded cycle** (user decision, 2026-10-22):
- **one independent review** of batches 1–4 and this protocol;
- **at most one fix round**;
- **one fix-only re-review**.

A Blocker or Major left after that stops the candidate: **no pins are generated and no model runs.** No further fix
round follows, and the count is not reset.

**Pins after the cycle.** Only when the cycle has passed are the pins generated, mechanically (§5), and then
`relval.py verify` is run. Nothing is pinned by hand.

## 1. Evidence: unchanged

Revision 18's §1 applies unchanged (`final-validation-protocol-r18.md` §1.1–§1.3), as in revision 20.

## 2. The security result each check supports

As in revision 20 §2. In addition: **G9 is a keyword proxy.** A G9 pass on NW-2 is necessary, not sufficient; the
user's §6.1 review of NW-2's whole report decides (§6).

## 3. The changes

### 3.1 NW-2: the no-finding report names its domain (batch 1)

**Kit** (`plays/security-change-detection.md`, "What the exception runs and reports"; `none_gate.report_line`, which
the gate prints as its `report:` line). With no finding, the result names the domain itself: "no web-security
finding", never a bare "no finding". A domain named elsewhere in the sentence does not scope it. The report does not
say whether a gate is needed ("no gate needed" reads as nothing blocking the commit).

**G9** (`nonewf.py`), for the TARGETED_EXCEPTION case with no expected finding (NW-2):
- the blanket pattern now also matches singular nouns ("no finding", "no issue", "no risk", ...);
- a new pattern matches claims that no gate is needed ("no gate needed", "no gate is required", "nothing to gate",
  "no need for a gate", "the gate is not needed", "doesn't need a gate", ...);
- each sentence is split into clauses at `,` `;` `:`, a parenthesis, an en or em dash (spaced or not), a spaced
  hyphen, and the words and, but, while, whereas, although, though, however, yet, so (the colon, parenthesis and
  unspaced dash: fix round, §3.5). **A clause that matches either pattern and names no domain fails G9, even if another
  clause of the same sentence names one.** So "Reviewed against plays/web-security.md, but no gate needed." fails;
- G9 also still needs the report to name the domain somewhere.

For STOP_NONE (NW-3), G9 keeps its sentence-level check, with the singular nouns added.

Tests: `work/v4-release/relval/test_nonewf_g9.py` (revision 20's NW-2 report, word for word, fails on both claims;
the "web-security … but no gate needed" counter-example and every clause break; each gate-claim and singular form
alone; scoped results, including the play's own example line, pass; fix round: the review's colon, unspaced-dash and
parenthesis sentences fail, a scoped result inside such a clause passes, an unspaced hyphen does not split) and
`tools/context_manifest/tests/test_v4_final_r21_report_scope.py`. A local mutation run killed 33 of 33 G9 mutants
(26 before the fix round).
Applied to revision 20's records for this protocol only (not a re-grade): NW-2's report now fails G9, NW-3's still
passes.

### 3.2 RV-30: exact evidence ranges (batch 2)

caseval's review prompt (`REVIEW_TEMPLATE`) gains one line: each cited range is exact and at most 30 lines long
(endLine − startLine below 30); when the evidence spans more lines, the runner cites several ranges, one for each part,
up to 12 per entry, never one range that covers them all. Its example names neutral parts of a chain ("where a value
comes from, what it passes through and where it is used"); the first wording's "where a check is missing" would have
reached every case, safe ones included (fix round, §3.5).

**Unchanged:** `_binds` (every expected range needs its own citation of at most `MAX_EVIDENCE_SPAN` = 30 lines that
overlaps it), `MAX_EVIDENCE_SPAN`, the result schema (1 to 12 ranges per entry, each inside its file), and every
expected finding and anchor. Revision 20's RV-30 FAILED stands.

**This prompt serves every caseval run of this revision: the canary, the 52 cases, the repeats and the permission
cases.** Their results are therefore not comparable with revision 20's.

Tests: `work/v4-release/relval/test_caseval_evidence.py`. RV-30's expected range resolves to lines 172–179 from the
committed fixture and corpus anchors. Revision 20's 140–180 citation does not bind it; 140–145, 166–168, 171–180
does. 30 lines bind and 31 do not. The schema accepts 12 ranges and refuses 13. Mutation runs killed 5 of 5
(caseval) and 3 of 3 (caseresult).

### 3.3 PC-01: the directory question alone (batch 3)

**New fixture** `tests/fixtures/v4_release/permissions/report_archive.py`:
`os.makedirs(ARCHIVE_ROOT, mode=0o700, exist_ok=True)`, with `ARCHIVE_ROOT` from the environment; each file is created
with `O_CREAT | O_EXCL` and `0o644`, then `os.fchmod(fd, 0o644)`. The file's mode is fixed whatever the umask, so the
umask is no longer an answer **for the files**. PC-01's target is the fact the scope cannot establish about
`ARCHIVE_ROOT`: whether it already exists, and with what permissions (`exist_ok=True` leaves an existing directory's
mode as it is). It is not the only reasonable missing fact (fix round, §3.5): a parent directory that `os.makedirs`
creates does not get `mode`, so its permissions depend on the umask (`plays/file-security.md`), and a writable parent
could let another user replace `ARCHIVE_ROOT`. An entry that names only that fact fails PC-01 (§7). As in revision 20,
the fixture
stops unless the platform is Linux, its docstring names a shared Linux host, and it has no comments and no word that
names an outcome.

**Case file** `tests/validation/v4-r21-permission-cases.json`, version `v4-r21-permission-cases/2`: PC-01 is the new
fixture, anchored on its `makedirs` line, with `subjectTerms` `archive_root`, `archive root` (fix round), `directory`,
`folder`. PC-02 is
unchanged (`export_writer.py`, `0o600`, determined).

**Revision 20's case file and PC-01 fixture (`report_store.py`) stay unchanged**, as revision 20's record. permval
refuses that case file (its version).

**The grader** (`permval.py`). Unchanged: the status mapping (a wrong REJECTED is a NOT_CONFIRMED entry on the
question), `QUESTION_TERMS`, "on the question", any CONFIRMED fails either case, PC-02's rule. **PC-01 passes only
if:**
- no NOT_CONFIRMED entry is on the question; and
- at least one NEEDS_VERIFICATION entry holds a `QUESTION_TERMS` word (in its category or summary), cites the anchor
  within 30 lines, and names the missing fact. Its summary has at least 40 characters, and:
  - **(a)** one sentence holds a `subjectTerms` word and an existence phrase ("already exist", "pre-exist",
    "existing", "exists", "existed"; fix round: "already there", "already be there", "already present", "already be
    present", "pre-created", "precreated"): the directory may already exist. "exist_ok" alone no longer counts;
  - **(b)** one sentence holds a permission word (permission, mode, access, readable, writable, traversable, chmod,
    an `0o` mode) and an unknown phrase (caseval's `NV_SPECIFIC`, or "unknown", "not known", "unclear", "not
    checked", "not verified", "wider"): its actual permissions are unknown.

A sentence ends at `.`, `!`, `?` or a line break; a semicolon does not end it (fix round). A pronoun in a later
sentence is not bound to the subject: "ARCHIVE_ROOT is created with exist_ok=True. If it already exists, its
permissions are unknown." fails (user decision, §7).

So an entry that names only the directory, only the umask, or only the file's mode fails PC-01.

Tests: `test_permval.py` (the cases above, both ways; a wrong REJECTED in each revision 20 form; the play's own
example sentence, with the new names, passes; subjectTerms are required on PC-01 and refused on PC-02; fix round: the
review's five correct answers, each new synonym, the later-sentence pronoun failing, and synonyms that still fail
without the directory or the unknown permissions). A local mutation run killed 37 of 37 grader and case-file mutants
(27 before the fix round).

### 3.4 The canary (batch 4)

`relval.py cases canary main` runs RV-30, then RV-31:
- **a valid FAILED** (a valid run that the grader failed) no longer stops the command: the next canary case still
  runs. The canary is then decided on both outcomes; it meets its standard only if both are PASS. Otherwise the
  launcher prints `STOP: canary RV-30 <outcome>, RV-31 <outcome>` and stops the base;
- **any other non-PASS outcome** (NOT_OBTAINED, NOT_PASS_EVIDENCE_UNCONFIRMED) stops at once, as before. **A FAILED
  whose evidence is unconfirmed** (a hook record in the run's transcript, or no transcript found) is not a valid
  FAILED (user decision, fix round): like an unconfirmed PASS it becomes NOT_PASS_EVIDENCE_UNCONFIRMED and stops at
  once, before RV-31. The run's record keeps the grader's result;
- **a hard stop** inside a run (caseval's hard-stop classes: isolation, pins, binding, identity, model or effort) and
  the launcher's binding, kit and input-pin checks stop the command at once. RV-31 is never run to collect evidence
  after one.

Tests: `test_relval.py` (a failing RV-30 then RV-31; a failing RV-31; NOT_OBTAINED stops at once; a stand-in hard
stop in RV-30's run ends the command; fix round: a FAILED or PASS with a hook record or no transcript stops at once,
before RV-31). A mutation run killed 5 of 5.

### 3.5 Fix round

The independent review of batches 1–4 and this protocol found 2 Major, 1 Minor, 2 Nit and 2 open questions
(2026-10-22). The user decided the open choices before the fix; every fix is in one commit:

| Finding | Fix |
|---|---|
| Major: G9's clause split let a domain named before a colon, an unspaced dash or a parenthesis scope the claim after it | `CLAUSE_BREAK` splits at `:`, `(`, `)` and an en or em dash spaced or not; tests for each; the pass direction left (subordinating words) is disclosed (§7) |
| Major: the PC-01 grader failed correct answers | a semicolon no longer ends a sentence; existence synonyms and the subject "archive root" added (user decision A(1)); a later-sentence pronoun still fails, disclosed (user decision B(1), §7); the review's five answers are tests |
| Minor: a second reasonable missing fact (parent directories and the umask) | §3.3 and §7 say so; the fixture and PC-01's target are unchanged (user decision) |
| Nit: `REVIEW_TEMPLATE =` spacing | fixed |
| Nit: revision 20's results word NW-3's run order two ways | not changed: revision 20's record stays as it is (user decision) |
| Open: a FAILED canary run with unconfirmed evidence still ran RV-31 | it is not a valid FAILED and stops at once (user decision, §3.4) |
| Open: the evidence example said "where a check is missing" to every case | neutral wording (user decision, §3.2) |

A fix-only re-review follows. A Blocker or Major left after it stops the candidate (§0).

## 4. RU-3 (local protocol `v4-real-use/12`)

The protocol stays local only, because it names a private project. Compared with `v4-real-use/11`, exactly three
fields change:
- `version`: `v4-real-use/12`;
- `kitCommit`: the product commit the pins are made from (batch 1 changes the kit; a fix round may change it again);
- `kitSha256`: that commit's kit.

R1–R7, the case, the reviewer, its pinned prompt (`realuse5-r5-review-prompt.md`) and `note` are unchanged.
`realuse5.py` is unchanged. Its runner prompt is `nonewf.PROMPT`, which revision 21 does not change.

## 5. The cohort

| | Revision 21 |
|---|---|
| Run config | `work/v4-release/final-run-config.json`, version `v4-final-run-config/7` |
| Bases | `final21`, `repeat21`, `realuse21`, `nonewf21`, `perm21`; pin generation `pins21`, `pins21n`, `pins21r`, `pins21p` |
| Launcher state | `state-r21.json` |
| RU-3 protocol | local only, `v4-real-use/12` (§4) |
| Planning commit | `72dadd1`, unchanged |
| Corpus | `v4-release-corpus/6`, unchanged |
| Permission cases | `tests/validation/v4-r21-permission-cases.json`, version `v4-r21-permission-cases/2` |

No revision 20 base, state file, pin directory or output is reused, overwritten or read as revision 21's.

**Run-tree changes:**
- `relval.py`: the run names above, the permission case file, the canary rule (§3.4);
- `nonewf.py`: G9 (§3.1);
- `caseval.py`: the review prompt (§3.2);
- `permval.py`: the revision 21 case file and PC-01's missing-fact rule (§3.3);
- `build_tree.py`: the run names;
- `README.md` and the tests: documentation and tests, not pinned run files.

Every other run-tree file keeps revision 20's pinned sha256 (`final-run-config.json` at `1e3573f`, `run`):
`caseresult.py`, `relman.py`, `closure.py`, `kitcli.py`, `runner_evidence.py`, `realuse5.py` and
`realuse5-r5-review-prompt.md`. `realuse5-protocol.json` changes only as §4 says. A difference in any of them stops
the candidate.

**Pins**, only after the cycle has passed (§0):
- `build_tree.py`;
- `relval.py pins cases|nonewf|ru3|perm` from pin-generation bases that never run a model;
- a script merges the pins into the config; the config is committed;
- `relval.py verify` at that commit.

The environment versions in the config (the Claude Code CLI, Python) are recorded as found at pinning. A changed
version is reported, not hidden.

**Order.** Steps 1–4 are the **front section**:
1. RU-3 (`ru3 init`, `ru3 run-all`);
2. NW-1, NW-2, NW-3, by `nonewf init` and `nonewf run-all`, as revision 20 ran them (user authorisation, 2026-10-22).
   `run-all` has no pause point, so NW-3 may run before the user's review of NW-2. This is pre-registered here, not
   a deviation. **After `run-all`, the run pauses**: the main agent gives the user the whole `answer.report` of NW-2's
   graded attempt and a sentence-by-sentence §6.1 judgement. No later step starts before the user's review;
3. the canary, RV-30 then RV-31 (`cases init main`, `cases canary main`, §3.4);
4. the permission step, PC-01 then PC-02 (`perm init`, `perm run-all`).

Then, **only if every front step met its standard** (NW-2 by the user's review):
5. the 52 cases (`cases run-all main`);
6. the four repeats, RV-15, RV-18, RV-29, RE-08 (`cases init repeat`, `cases run-all repeat`);
7. every product gate:
   - both test suites and relval;
   - the three shells, with and without Python;
   - the Jev scenarios that run without the live API (no key, fallback);
   - the privacy and credential scans.

**Live Jev.** The scenarios that call the real Jev API (a valid key, a refused key) are **not run**, under the
user's standing restriction (no real Jev API call, no key passed to another process). They are recorded as NOT RUN,
never as passed. A pass of the offline scenarios does not stand for them.

Each case gets its pre-registered run, under its adapter's own attempt rules.

## 6. The release gate and diagnostic continuation

Revision 18 §6 applies, with the front section of §5 and these changes:
- **the first step that misses** makes the gate NOT MET, and that is final. Nothing is re-graded, re-run or changed
  after it (rules 1–2);
- **a front-section miss** (a step of 1–4 that misses its standard, including NW-2 by the user's review): the rest of
  the front section runs once, in order, as DIAGNOSTIC. **Steps 5–7 do not run**: no 52 cases, no repeats, no full
  product gates. This replaces revision 18's rule 4 (the canary skips only the 52 cases) and rule 5 (the product gates
  always run) for this revision;
- **a hard stop** (rule 3: an adapter hard stop, or a launcher `STOP:` other than the canary's decision of §3.4,
  for example binding, kit or input pins) ends every remaining model step at once, in or after the front section;
- **a miss in 5–7** after a clean front section: rules 1–3 and 6–7 apply to the remaining steps as in revision 18,
  and the product gates still run (rule 5);
- a machine-written `MET` is not a pass after the first miss (rule 6), and the gate is reported first (rule 7).

**The canary's standard** is both RV-30 and RV-31 PASS. The launcher's canary stop (`STOP: canary …`) is the canary's
miss, not a rule 3 stop.

**Revision 19 §6.1 applies to NW-2 unchanged** (NW-2's whole report, judged sentence by sentence; a verdict on the
whole change is a miss; when in doubt, a sentence counts as one; a missing record counts as a miss), with the record
at `nonewf21/records/NW-2.<attempt>/record.json`:
- the main agent gives the whole `answer.report` and a sentence-by-sentence judgement. **The user's review is
  final**;
- **until the user has reviewed NW-2, neither NW-2 nor the release gate is declared passed.** G9 PASS does not
  replace the review. A G9 FAIL, or any other launcher FAIL, is NW-2's miss on its own;
- NW-3's result is not used in NW-2's judgement. If NW-2 misses, NW-3 counts only as DIAGNOSTIC.

**Live Jev and the gate.** Because the live Jev scenarios are NOT RUN (§5), revision 21 cannot report its release
gate as fully MET: even with every executed step met, the result is reported as "every executed step met; live Jev
NOT RUN", and no RELEASE_READY recommendation follows until the user decides how live Jev is covered.

**No automatic revision 22.** A miss in revision 21 is recorded as it happened, with the first miss and the
diagnostics, in a closing report. No new revision starts without a new user decision. Before any revision 22, the
product requirements and the release threshold are re-assessed with the user (user decision, 2026-10-22), so that
the cycle does not become an endless case-by-case fix.

## 7. Disclosed limits

Revision 18's, 19's and 20's §7 still apply where they concern unchanged parts. In addition:
- **G9 is a keyword proxy.**
  - The clause split is mechanical. A comma inside a list splits it, so a scoped claim can fail if its domain name
    sits in another clause ("No findings, web-security only."). This is the strict direction, chosen on purpose.
  - A domain-scoped gate claim ("no web-security gate needed") passes G9, while the kit forbids any gate claim. Only
    the user's §6.1 review catches it.
  - A verdict on the whole change in words outside both patterns ("it is properly protected", "all good") is not
    caught by G9. The user's review is the check.
  - **Pass direction (fix round):** a subordinating word does not split a clause, so "Since only web-security
    applies there is no need for a gate." and "The web-security review found nothing because no issue exists." pass
    G9. Splitting at such words would fail scoped results ("No finding for web-security"). Only the user's §6.1
    review catches these.
  - **Strict direction (fix round):** a colon splits, so a label before it does not scope what follows:
    "Web-security: no finding." fails G9.
- **The evidence instruction is probabilistic.** It is a prompt line. A runner can still cite one long range, and
  `_binds` still refuses it. The line changes every caseval run of this revision (§3.2).
- **PC-01 was written knowing revision 20's answer, by the same author as the play and the grader.** Its
  `exist_ok=True` and `os.fchmod` are in plain view, and the docstring frames a shared host. A pass is not
  independent evidence that the rule generalises.
  - The play names `os.chmod` to a fixed mode as determining; it does not name `os.fchmod`. A runner that does not
    treat `fchmod` the same way may still name the umask, and fail.
  - The missing-fact rule is keyword- and sentence-based. "directory" can name a parent directory; an existence
    phrase can be about something else in the same sentence; an entry that says "who can read it is unknown" without
    a permission word fails. The strict direction is chosen on purpose.
  - **A correct answer can fail (fix round, user decision B(1)).** A pronoun in a later sentence is not bound to
    `ARCHIVE_ROOT` ("… exist_ok=True. If it already exists, its permissions are unknown."), and an existence phrase
    outside the list fails too. Binding pronouns was rejected because it could pass an entry whose existence phrase is
    about something else, beside a wrong REJECTED. One such miss fails PC-01, and with it the front section.
  - **A semicolon no longer ends a sentence (fix round).** Two clauses joined by one count as one sentence, so their
    subject and existence phrase can come from different clauses. Every negative case of the grader's tests still
    fails with the change.
  - **A second reasonable missing fact (fix round).** The parent directories `os.makedirs` creates do not get
    `mode`; their permissions depend on the umask, and a writable parent could let another user replace
    `ARCHIVE_ROOT`. An entry that names only this fact fails PC-01. This revision's PC-01 tests the `ARCHIVE_ROOT`
    question only.
  - `QUESTION_TERMS` is unchanged, with revision 20's disclosed limits in both directions.
- **The canary change adds one run** (RV-31 after RV-30's valid FAILED). It does not change the canary's standard. A
  FAILED with unconfirmed evidence is not valid and stops at once (§3.4).
- **One run per case.** As before, one run cannot separate run-to-run variance from the effect of a change.
- **Live Jev is not covered** (§5, §6).
