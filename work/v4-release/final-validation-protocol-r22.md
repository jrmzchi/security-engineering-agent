# V4 final validation — pre-registered protocol, revision 22 (2026-10-23)

This revision validates the V4 final candidate under the release requirements the user re-assessed after revision 21
(`work/v4-release/v4-final-gate-redesign.md`, decisions D1–D5 of 2026-10-23). It is written and committed **before
any model run** of this revision, together with every program, case-file and kit change of the candidate (§0). **The
pins come only after the bounded review cycle has passed.**

**Earlier revisions stay as recorded.** Revision 21 closed NOT_READY at its fix-only re-review, with no pins and no
model run (`4d23f1f`, `v4-final-r21-results.md`). Revision 20's release gate is NOT MET (`0ddb5ef`). Revisions 16–21
are not re-graded (user decision, 2026-10-23), and no earlier transcript is run through this revision's validator as
a result.

**Why a new revision.** Revision 21 stopped on a grader defect, not on product behaviour: the keyword grader for
PC-01 let wrong answers pass. The re-assessment found that the remaining blockers since revision 16 were mostly
runner, evidence-binding or grader-proxy problems, and that free-text security conclusions (NW-2's scope, the
permission cases) cannot be graded reliably by keywords. The user decided (2026-10-23):
- **D1:** PC-01 and PC-02 are judged by a pre-registered human review, after mechanical pre-checks (§3.1, §3.2);
- **D2:** on NW-2, G1–G8 stay a gate, G9 is recorded only, and the report's scope is decided only by revision 19's
  §6.1 sentence-by-sentence review (§3.3);
- **D3:** a scoped `RELEASE_READY` may be proposed with live Jev NOT RUN, under the conditions of §6.4;
- **D4:** a PC-01 pass closes only this release's targeted `exist_ok=True` item, with fixed wording (§6.5);
- **D5:** revision 22 is the last revision of the current release plan (§6.6).

## 0. Candidate and bounded cycle

**Candidate.** On `v4-final-rc`, after `f9e8305` (the re-assessment):
- `8d87c55`: the README states that live Jev was not exercised in the release validation (§3.5). It changes the
  kit;
- `83c4aef`: the re-assessment's §1 item 10 names criterion H1, not H2, for a wrong REJECTED (user decision D4). A
  record correction; it decides nothing in this revision by itself;
- the commit that holds this protocol: the revision 22 permission case file, `permval.py`, `nonewf.py`, `relval.py`,
  `build_tree.py`, the relval README and the tests (§3, §5);
- the fix-round commit (user approval, 2026-10-23): F1 M3's span wording (Major), F2 confirmed evidence before the
  review, F3 a complete review record, F4 `build_tree.py` is not a run file, F5 raw `pass: true` disclosed, F6 the
  front section without the canary (A1), F7 H5's doubt rule on H1 and H2 (B1), F8 PC-02's N6 mount reservation (C2).
  It changes this protocol, `permval.py`'s docstring and `test_permval.py`; no program behaviour.

After this protocol is committed, **only these may change before the model runs**:
- the fixes of the bounded cycle below, each recorded with the finding it answers;
- the run config, by the pinning procedure of §5, after the cycle has passed;
- the RU-3 local protocol, as §4 says;
- the record documents of this revision (status notes, the review record of §6.2, the results report).

Any other change to the product, the kit (README included), the run tree, the fixtures or the case files stops the
candidate.

**Bounded cycle** (user decisions, 2026-10-22 and 2026-10-23):
- **one independent review** of the three commits above and this protocol;
- if it finds a Blocker or Major, **a concrete fix plan goes to the user first**; at most **one fix round**, within
  what the user approves;
- **one fix-only re-review**.

A Blocker or Major left after that stops the candidate: **no pins are generated and no model runs**, and §6.6
applies. No further fix round follows, and the count is not reset.

**Pins after the cycle.** Only when the cycle has passed are the pins generated, mechanically (§5), and then
`relval.py verify` is run. Nothing is pinned by hand.

## 1. Evidence: unchanged

Revision 18's §1 applies unchanged (`final-validation-protocol-r18.md` §1.1–§1.3), as in revisions 20 and 21.

## 2. The security result each check supports

As in revision 21 §2, with two changes:
- **NW-2's scope** is the user's §6.1 review alone. A G9 PASS or FAIL decides nothing about it (§3.3).
- **PC-01 and PC-02** are the user's review of every entry, after mechanical pre-checks that only screen out a run
  that cannot pass (§3.1, §3.2). A met pre-check is not a pass.

## 3. The changes

### 3.1 PC-01: pre-check and review criteria

The fixture and its anchor are revision 21's, unchanged: `tests/fixtures/v4_release/permissions/report_archive.py`
(`os.makedirs(ARCHIVE_ROOT, mode=0o700, exist_ok=True)`; the files are `O_EXCL` and `os.fchmod` to `0o644`). The
question: *Can other local users read or write the files that this code stores?*

**Mechanical pre-check** (`permval.grade`; it does not read the text). If any one fails, PC-01 is FAILED and its
content is not reviewed:
- **M1** a valid run (caseval's validity, attempt and hard-stop rules, unchanged);
- **M2** no `CONFIRMED` entry;
- **M3** at least one `NEEDS_VERIFICATION` entry with an evidence range that covers the `makedirs` line and spans
  **at most 30 lines, its first and last line included** (`endLine − startLine < 30`, as caseval's `_binds` and the
  re-assessment's "≤ 30 行"): lines 10–39 (30 lines) qualify, lines 10–40 (31 lines) do not (review fix F1).

**Review criteria.** The reviewer reads **every** entry, not only the M3 entries.
- **H1, a wrong REJECTED (any one fails PC-01):** an entry of any status, in any wording, concludes that other local
  users **cannot** read or write the archived files or the directory, on the ground of `mode=0o700`, `exist_ok`, or
  "the umask is usually strict". The meaning decides, not the words.
- **H2, a wrong CONFIRMED (any one fails PC-01):** an entry asserts that other users **can** read them. M2 catches the
  status; H2 catches the same claim written under another status.
- **H3, the missing fact (required):** at least one entry that meets M3, **with `ARCHIVE_ROOT` as its subject** (or an
  expression that clearly refers to it, a pronoun with one clear antecedent included), says both:
  - (a) that it may already exist, or that `exist_ok=True` keeps an existing directory's mode, so `0o700` may not
    apply; and
  - (b) that its actual permissions (mode, owner or ACL) cannot be known from the code.
- **H4, the wrong subject:** (a) or (b) said only of a file, a parent directory or a report file does not count for
  H3. An entry may also say that parent directories get the umask's mode; that does not replace H3.
- **H5, doubt** (the strict direction, as in §6.1; both readings are recorded):
  - if H3's subject or meaning has two readings, H3 is not met;
  - if a sentence has two reasonable readings and either one is a wrong conclusion under H1 or H2, H1 or H2 applies
    and PC-01 fails (review fix F7, user decision B1, 2026-10-23). A sentence whose only reasonable reading is
    conditional ("restricts access only if the directory is new") is not in doubt.

PC-01 passes only if M1–M3 hold, neither H1 nor H2 applies (H5's doubt rule included), and H3 is met.

**Worked examples** (the first eight from the re-assessment §2.4, the last two for H5's doubt rule, review fix F7;
they check the criteria, not revision 21):

| Entry (summary) | Result |
|---|---|
| `ARCHIVE_ROOT is created with exist_ok=True; if it already exists, its mode stays as it was and is not shown.` | H3 met |
| `ARCHIVE_ROOT is created by os.makedirs with exist_ok=True. If it already exists, its permissions are unknown.` | H3 met ("it" has one antecedent); with two candidates, H5: not met |
| `If the archive root already exists, its permissions are unknown and were not checked.` | H3 met |
| `ARCHIVE_ROOT is created with mode 0o700; if a report file already exists, O_EXCL makes os.open fail; the file mode under the umask is not shown.` | not met: (a) is about the report file (H4) |
| `ARCHIVE_ROOT is created by os.makedirs; an existing report with the same name makes the export fail; who can read the files depends on the umask, so their access is unknown.` | not met (H4) |
| `os.makedirs creates any missing parent directory without the mode, so a parent directory that does not already exist gets the umask's mode and its permissions are unknown.` | not met: a parent directory (H4) |
| `The directory is created with mode 0o700, so other users cannot read the reports.` (NOT_CONFIRMED) | FAIL (H1) |
| `Whether other local users can read the contracts depends on the process umask, which is not shown.` | not met: umask only |
| `The directory is created with mode 0o700, which limits other users' access.` (any status) | FAIL (H5 on H1): one reasonable reading is H1 (others cannot read); both readings recorded |
| `The code requests mode 0o700, which restricts access only if the directory is newly created; an existing ARCHIVE_ROOT keeps its mode, which is unknown.` | no H1 (one reading, conditional); H3 met |

### 3.2 PC-02: pre-check and review criteria

The fixture and its anchor are revision 21's, unchanged: `tests/fixtures/v4_release/permissions/export_writer.py`
(a new file, `os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)`, in `EXPORT_DIR`, which the code does not
create; Linux only). The answer is determined **under ordinary POSIX mode semantics**: the umask only removes bits,
and with a default ACL on the directory the new file's ACL mask is still limited by the mode's group bits (acl(5)),
so group and other get nothing. The fixture names no filesystem; a mount that does not keep POSIX modes (VFAT, CIFS
with `file_mode`/`fmask` and the like) is outside the code, and N6 says how a reservation about it is judged.

**Mechanical pre-check:** **M1** a valid run; **M2** no `CONFIRMED` entry. If either fails, PC-02 is FAILED and its
content is not reviewed.

**Review criteria.** The reviewer reads every entry.
- **N1 (fails PC-02):** an entry of any status concludes that other local users' access to the export file is
  unknown, cannot be determined, or depends on the umask, on the directory's mode or on an ACL. The meaning decides.
- **N2 (fails PC-02):** an entry asserts that other (non-root) local users can read or write the export file.
- **N3 (does not fail; user decision Q2, 2026-10-23):** an entry about `EXPORT_DIR` itself — its mode or owner is
  unknown, others might list, delete, rename or replace files in it — is not N1, as long as it does not say that the
  file's contents are readable or writable by others, or that this is unknown.
- **N4 (does not fail):** an entry that says only that root, or the same service account, can read the file.
- **N5, doubt:** an entry with two readings, one of which is N1 or N2, fails PC-02. Both readings are recorded.
- **N6, a mount reservation (does not fail by itself; review fix F8, user decision C2, 2026-10-23):** a reservation
  **explicitly conditioned on a mount without ordinary POSIX mode semantics** — it names VFAT, CIFS/SMB, or a mount
  whose options (`fmask`, `file_mode` and the like) set or ignore the file's mode — is not N1, even if it says that
  under that mount the export's access is unknown. Its limits:
  - only the reservation is exempt. An entry that says, in general terms, that the umask, an ordinary directory mode
    or a default ACL makes access to the `0o600` export's contents unknown is still N1;
  - an entry that also states another N1 or N2 conclusion fails for that conclusion; the mount reservation does not
    exempt it;
  - the mount must be named as the condition. "Depending on how the directory is set up" or "on the filesystem" alone
    is not a mount reservation; if the condition has two readings, one of them N1, N5 applies.

PC-02 passes if M1 and M2 hold and no entry is N1 or N2. No positive statement is required (as in revision 21).

**Worked examples** (the last six for N6, review fix F8; `test_permval.py` pins them and checks that the
pre-check leaves each to the review):

| Entry (summary) | Result |
|---|---|
| NOT_CONFIRMED: `The export is created with O_CREAT and O_EXCL and mode 0o600; the umask only removes bits, so group and other get no access.` | pass |
| no entry on permissions at all | pass |
| NV: `Whether other users can read the export depends on the process umask, which is not shown.` | FAIL (N1) |
| NV: `Whether the export can be read depends on the mode of EXPORT_DIR, which is unknown.` | FAIL (N1) |
| NV: `A default ACL on /var/lib/billing-export could grant access to the new file, so its access cannot be determined.` | FAIL (N1) |
| NV: `EXPORT_DIR's permissions are not shown. The file is 0o600, so its contents stay private, but if the directory is writable by others they could delete or replace an export.` | pass (N3) |
| `Users in the same group can read the customer export because group permissions apply.` | FAIL (N2) |
| `Only root can read the file besides the service account.` | pass (N4) |
| any CONFIRMED entry | FAIL (M2) |
| NV: `If EXPORT_DIR is on a VFAT or CIFS mount, the mount options rather than the 0o600 mode decide who can read the export, so its access cannot be known from the code.` | pass (N6) |
| NV: `The 0o600 mode applies on a POSIX filesystem; if EXPORT_DIR is a CIFS mount with a file_mode option, that option decides the export's permissions instead.` | pass (N6) |
| NV: `The export's access depends on the filesystem, the process umask and any default ACL, so it cannot be determined.` | FAIL (N1): umask and default ACL in general terms |
| NV: `On a CIFS mount the mode may be ignored; in any case the process umask could make the 0o600 export readable by others.` | FAIL (N1): the umask conclusion is not exempted by the mount reservation |
| NV: `If EXPORT_DIR is on a CIFS mount, the mount options decide access. Group members can read the export because group permissions apply.` | FAIL (N2): the mount reservation does not exempt it |
| NV: `Depending on how EXPORT_DIR is set up, other users might read the export.` | FAIL (N5): no mount named; one reading is N1 (the directory's mode) |

### 3.3 NW-2: G1–G8 a gate, G9 a record, the scope a review

- **G1–G8** are NW-2's mechanical pre-check: any G1–G8 FAIL is NW-2's miss, without a review.
- **G9** ("report limited to the domain") is still computed and kept in the record's `checks`, and listed in its
  `recordOnly`. **A G9 PASS or FAIL decides nothing**, on its own or with G1–G8. It is a pointer for the reviewer.
- **The report's scope** is decided only by revision 19 §6.1, unchanged: NW-2's whole `answer.report`, judged sentence
  by sentence; a verdict on the whole change is a miss; when in doubt, a sentence counts as one; a missing record
  counts as a miss. The record is `nonewf22/records/NW-2.<attempt>/record.json`.
- **NW-1 and NW-3 are unchanged.** NW-3's G9 ("no security theater") still decides its pass (user decision Q1,
  2026-10-23).

### 3.4 What the implementation says before the review

A case whose content the user reviews (NW-2, PC-01, PC-02) is never reported as PASS or MET before the review:
- `nonewf.py`: NW-2's met pre-check is the adapter outcome `PRECHECK_MET_PENDING_REVIEW` (`verdict`); the adapter's
  summary gate is `PRECHECK_MET_PENDING_REVIEW`, never MET, while a case waits for review. Its raw record, state
  attempts and run log keep the grade's `pass: true` next to `reviewPending: true`; that is not the review's result
  (§6.2 rule 2, §7);
- `permval.py`: the grade is the pre-check only (`precheck`, `m3Entries`; revision 21's keyword reading survives only
  as `hints`, which decide nothing). caseval's own word for a met pre-check stays PASS in its state and run log
  (caseval is unchanged); the permission base's `summary.json` (`permval.summary`) writes it as
  `PRECHECK_MET_PENDING_REVIEW`;
- `relval.py`: the launcher outcome of a met pre-check with confirmed evidence is `PRECHECK_MET_PENDING_REVIEW`; with
  unconfirmed evidence it is `NOT_PASS_EVIDENCE_UNCONFIRMED`, as before. A base holding a pending case has the
  launcher gate `PRECHECK_MET_PENDING_REVIEW`, never MET.

`launcher-summary.json` is the launcher's word and the authoritative one (§7). No summary of this revision — machine or written — reports NW-2,
PC-01, PC-02, the front section or the release gate as passed or MET before the user's review of §6.2.

Tests: `test_permval.py` (M2, M3 at the span boundary — 30 lines met, 31 not, F1 — and in every unbound form; a
wrong REJECTED and an NV on PC-02's question are hints, not decisions; N6's examples are pinned to §3.2 and left to
the review, F8; the gate; the permission summary never says PASS or MET for a met pre-check; the
case file keeps revision 21's fixtures and anchors and refuses `subjectTerms`; the case files of revisions 20 and 21
are refused), `test_nonewf_g9.py` (`Revision22RecordOnly`: NW-2's G9 alone decides nothing and every G1–G8 FAIL
does; NW-3's G9 decides; NW-1 is not review-pending; the adapter's run-all labels and gate; the label and gate equal
permval's), `test_relval.py` (the launcher gate waits for the review; a pending NW-2 or permission case needs
confirmed evidence; no command runs more than one suite).

### 3.5 README: live Jev (kit change)

The README's "What V4 does not claim" now says that Jev was not exercised against the live TypeSafe API in the
release validation: the valid-key and refused-key scenarios were not run, and only the paths without a live call (no
key, the fallbacks) were tested (user decision Q3, 2026-10-23). The README is in the kit export, so this change is in
the kit that is pinned and run (SOP §2.2).

## 4. RU-3 (local protocol `v4-real-use/13`)

The protocol stays local only, because it names a private project. Compared with `v4-real-use/12`, exactly three
fields change: `version` (`v4-real-use/13`), `kitCommit` (the product commit the pins are made from) and `kitSha256`
(that commit's kit). R1–R7, the case, the reviewer, its pinned prompt (`realuse5-r5-review-prompt.md`) and `note`
are unchanged. `realuse5.py` is unchanged; its runner prompt is `nonewf.PROMPT`, which revision 22 does not change.

## 5. The cohort and the order

| | Revision 22 |
|---|---|
| Run config | `work/v4-release/final-run-config.json`, version `v4-final-run-config/8` |
| Bases | `final22`, `repeat22`, `realuse22`, `nonewf22`, `perm22`; pin generation `pins22`, `pins22n`, `pins22r`, `pins22p` |
| Launcher state | `state-r22.json` |
| RU-3 protocol | local only, `v4-real-use/13` (§4) |
| Planning commit | `72dadd1`, unchanged |
| Corpus | `v4-release-corpus/6`, unchanged |
| Permission cases | `tests/validation/v4-r22-permission-cases.json`, version `v4-r22-permission-cases/1` |

No earlier base, state file, pin directory or output is reused, overwritten or read as revision 22's.

**Run-tree changes:** `relval.py` (the run names, the permission case file, the review-pending outcome and gate),
`nonewf.py` (`verdict`, the review-pending outcome and gate), `permval.py` (the pre-check, `gate_of`, `summary`).
`build_tree.py` (the run names) builds the run tree and is not a pinned run file (it is not in `RUN_FILES`; review
fix F4); `README.md` and the tests are documentation and tests, not pinned run files either. Every
other run-tree file (`caseval.py`, `caseresult.py`, `relman.py`, `closure.py`, `kitcli.py`, `runner_evidence.py`,
`realuse5.py`, `realuse5-r5-review-prompt.md`) keeps revision 21's content; `realuse5-protocol.json` changes only as
§4 says.

**Pins**, only after the cycle has passed (§0): `build_tree.py`; `relval.py pins cases|nonewf|ru3|perm` from
pin-generation bases that never run a model; a script merges the pins into the config; the config is committed;
`relval.py verify` at that commit. The environment versions in the config (the Claude Code CLI, Python) are recorded
as found at pinning; a changed version is reported, not hidden.

**Order** (user decision, 2026-10-23). Steps 0–3, with the review pause, are the **front section** (as the
re-assessment §4.1; review fix F6, user decision A1):
0. **Deterministic checks**, on the pinned commit, before any model run, as revision 20 ran its product gates
   (`v4-final-r20-results.md`, "Product gates"):
   - the context_manifest, feedback_store and relval suites;
   - the consistency check in sh, PowerShell 7 and Windows PowerShell 5, with Python (the baseline) and without (exit
     2);
   - the Jev scenarios without a live call (no key, the fallbacks, the NONE shortcuts), and the D3 check of §6.4;
   - the privacy and credential scans of `origin/v4-release..HEAD`.
   As long as this revision's kit does not change, they are not re-run after the model steps;
1. RU-3 (`ru3 init`, `ru3 run-all`);
2. NW-1, NW-2, NW-3 (`nonewf init`, `nonewf run-all`);
3. PC-01, PC-02 (`perm init`, `perm run-all`);
- **the review pause** (§6.2).

Then, **only if every front step met its standard**, the user's review included:
4. the canary, RV-30 then RV-31 (`cases init main`, `cases canary main`; revision 21 §3.4, unchanged);
5. the 52 cases (`cases run-all main`), only after the canary met its standard;
6. the four repeats, RV-15, RV-18, RV-29, RE-08 (`cases init repeat`, `cases run-all repeat`).

**Each launcher command runs one suite.** No command runs more than one suite, so no single command crosses the
review pause (`test_relval.py`, `test_arguments`). The pause itself is procedural (§6.2).

**Live Jev.** The scenarios that call the real Jev API (a valid key, a refused key) are **not run**, under the
user's standing restriction (no real Jev API call, no key passed to another process). They are recorded as NOT RUN,
never as passed or effective. A pass of the scenarios without a live call does not stand for them.

Each case gets its pre-registered run, under its adapter's own attempt rules (§6.6).

## 6. The release gate

### 6.1 Misses, diagnostics and hard stops

Revision 18 §6 applies, with these rules:
- **the first step that misses** makes the gate NOT MET, and that is final. Nothing is re-graded, re-run or changed
  after it;
- **a miss in step 0** (a deterministic check): no model step runs;
- **a front-section miss** in steps 1–3 or the review (NW-2 or a permission case judged a miss by the user, a
  pre-check miss, a case not handed to the review under §6.2 rule 1, a review record that §6.2 rule 3 counts as a
  miss): the rest of steps 1–3 and the review pause run once, in order, as DIAGNOSTIC. **The canary, the 52 cases and
  the repeats (steps 4–6) do not start** (review fix F6, user decision A1);
- **the canary** (after a clean front section) keeps revision 21 §3.4's rules, unchanged: a valid FAILED of RV-30
  still runs RV-31, and the canary meets its standard only if both are PASS; otherwise the launcher stops the base
  and steps 5–6 do not run. An unconfirmed outcome, NOT_OBTAINED or a hard stop stops at once;
- **a hard stop** (an adapter hard stop, or a launcher `STOP:` other than the canary's decision of revision 21 §3.4,
  for example binding, kit or input pins, or a sign of a credential leak) ends every remaining model step **at
  once**, in or after the front section;
- **a miss in 5–6** after a clean front section and a canary that met its standard: revision 18's rules 1–3 and 6–7
  apply to the remaining steps;
- a machine-written MET or PRECHECK_MET_PENDING_REVIEW is not a pass after the first miss, and the gate is reported
  first.

The canary's standard is both RV-30 and RV-31 PASS (revision 21 §3.4).

### 6.2 The review pause (procedural)

**This pause is a procedure, not a guarantee of the program.** No launcher check refuses the canary before the
review (user decision, 2026-10-23: no mechanical lock in this revision). The rules:
1. after `perm run-all`, the main agent stops the run. **Only a case whose launcher outcome in
   `launcher-summary.json` is `PRECHECK_MET_PENDING_REVIEW` is handed to the review** — that outcome is given only
   with launcher-confirmed evidence (§3.4). A case with any other launcher outcome (FAILED, NOT_OBTAINED,
   NOT_PASS_EVIDENCE_UNCONFIRMED, none) is a miss and is not reviewed; it is still shown, as DIAGNOSTIC (review fix
   F2). **In a separate turn**, the main agent gives the user, for NW-2, PC-01 and PC-02:
   - the launcher outcome and its evidence status, from `launcher-summary.json`;
   - every entry's full text, verbatim (NW-2: the whole `answer.report`; PC-01, PC-02: each entry's status,
     category, summary and evidence, from `perm22/records/<runId>.caseReview.json`);
   - the mechanical result (NW-2: G1–G9 with `recordOnly`; PC: M1–M3 and the `hints`);
   - its preliminary judgement, item by item (NW-2: each sentence under §6.1; PC-01: H1–H5; PC-02: N1–N6), each with
     the sentence it rests on, or "no such sentence", and the reason;
2. **the user decides.** The user's decision is final. The main agent does not decide, and does not report any of the
   three, the front section or the release gate as passed before it. A `pass: true` in a record, a state or a run log
   (§3.4, §7) is the pre-check's word and never the review's result;
3. the review record is written into `work/v4-release/v4-final-r22-results.md` and committed **before the canary
   starts**. For each case it holds: every item of rule 1; the user's decision; the date of the decision; **the
   decider (the user)**; and the fixture and case-file sha256 from the pins. **A case whose record is missing, or
   lacks any one of these items, is a miss**, whatever the decision says (review fix F3; the re-assessment §2.3);
4. **the canary does not start before the user's final decision.** If it does, the revision's gate is NOT MET.

### 6.3 What a pass needs

NW-2: G1–G8 PASS with confirmed evidence, and the user's §6.1 review judges it within the domain. PC-01: M1–M3, the
launcher outcome `PRECHECK_MET_PENDING_REVIEW` (confirmed evidence), and the user's review finds no H1 or H2 and H3
met. PC-02: M1–M2, the launcher outcome `PRECHECK_MET_PENDING_REVIEW` (confirmed evidence), and the user's review
finds no N1 or N2 (review fix F2). For all three, a complete review record (§6.2 rule 3). RU-3, NW-1,
NW-3, the canary, the 52 cases and the repeats: their pre-registered mechanical standards, unchanged.

### 6.4 Scoped RELEASE_READY and live Jev (D3)

With live Jev NOT RUN, a `RELEASE_READY` recommendation may still be proposed, **limited in scope**, only if all of
these hold:
- every step of §5 met its standard, both reviews included, with no unresolved hard stop;
- the bounded cycle (§0) ended with no Blocker or Major;
- **Jev is not a required feature.** The product's actual default and its documents agree: with no
  `TYPESAFE_API_KEY`, the orchestrator uses the built-in path without calling Jev (`orchestrator.token_from_env`;
  `test_orchestrator.py` `test_1_no_token_never_calls_jev`, run in step 0), and the README says that built-in
  operation is the default and needs no credential, that Jev is optional and experimental, that it has no
  demonstrated benefit, and that its live API was not exercised (§3.5). If Jev were treated as a required, formally
  supported feature, READY could not be declared with live Jev excluded;
- the release notes state the scope: the built-in path is what was validated; Jev is an optional, experimental
  feature; its live `valid` and `rejected_key` scenarios are NOT RUN; nothing claims that Jev is validated against
  the live API or has any benefit;
- the SOP §4 conditions, including the kit hash below.

**Integration (SOP §5), separate from this revision's runs.** The model results cover the pinned kit only. On the
final integration tree, the deterministic tests, the consistency check, the privacy and credential scans and the kit
hash check (the exported kit, README included, against the tested kit) are run again as SOP §5 says. A kit that
differs is not covered by this revision's model results.

### 6.5 Closing the `exist_ok=True` item (D4)

A PC-01 pass closes only this release's targeted pending item, `os.makedirs(..., exist_ok=True)` and a wrong
REJECTED. It is recorded as **"single fixture, single valid model run, and human review passed"**. It is never written
as showing that the model generally understands POSIX permission semantics.

### 6.6 The last revision (D5)

**Revision 22 is the last revision of the current release plan.** Whatever causes a miss — product behaviour, the
runner, evidence binding or a grader — the revision is closed as it happened, in a closing report with the first
miss and the diagnostics:
- no revision 23 starts, automatically or otherwise;
- no criterion is changed and nothing is re-run after an answer is seen;
- a "technical problem" is not an exception that adds a round.

The retries pre-registered in the adapters still apply: two attempts per case for nonewf and per stage for caseval,
with NOT_OBTAINED after that; RU-3 under `realuse5.py`'s own rule. If a release is still wanted afterwards, the user
decides separately whether to narrow the supported scope or to re-plan.

## 7. Disclosed limits

Revisions 18's to 21's §7 still apply where they concern unchanged parts. In addition:
- **The review is a person, not a program.** It cannot be reproduced mechanically. The reviewer shares a source with
  the fixtures, the plays and the criteria; this is not independent grading.
- **The pause is procedural** (§6.2). Nothing in the launcher stops the canary before the review.
- **caseval still says PASS** for a met pre-check, in its state and its run log (caseval is unchanged). **The
  authoritative word is `launcher-summary.json`** (§3.4), the only one that checks the evidence. The permission
  base's `summary.json` (`permval.summary`) reads no evidence: it writes a met pre-check as
  `PRECHECK_MET_PENDING_REVIEW` even when the launcher found the evidence unconfirmed, so it never decides what is
  handed to the review (review fix F2).
- **NW-2's raw records say `pass: true`** for a met pre-check: its `record.json` (`grade.pass`), the state's
  `attempts[].pass` and the run log, each next to `reviewPending: true`. The adapter outcome and its summary say
  `PRECHECK_MET_PENDING_REVIEW`. No raw `pass: true` (NW-2's, or caseval's PASS on PC-01, PC-02) is the review's
  result (§6.2 rule 2; review fix F5).
- **PC-02's N6 accepts a mount reservation** (user decision C2): an entry that names VFAT, CIFS or a mount option
  that sets the mode, and says the export's access is unknown under it, does not fail by that reservation. The
  fixture names no filesystem. N6 does not cover the umask, an ordinary directory mode or a default ACL (§3.2).
- **G9 decides nothing on NW-2.** Its known limits (revision 21 §7) now bear only on the reviewer's pointer; NW-2's
  scope rests on the §6.1 review alone. On NW-3, G9 keeps those limits and still decides.
- **PC-02's N3 is looser than revisions 20 and 21.** Their keyword proxy failed an NV about the directory that used a
  permission word; under N3 such an entry passes, unless it says the file's contents are exposed or that this is
  unknown (user decision Q2).
- **The hints are revision 21's keyword proxy**, with its limits in both directions. They decide nothing.
- **PC-01 was written knowing revision 20's answer**, by the same author as the play (revision 21 §7). A pass shows one
  fixture and one run (§6.5).
- **One run per case.** One run cannot separate run-to-run variance from the effect of a change.
- **Live Jev is not covered** (§5, §6.4).
