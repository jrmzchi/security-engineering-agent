# V4 final, revision 21: closing record (2026-10-23)

**STATUS: NOT_READY. Revision 21 stopped at its fix-only re-review.** A Major was left after the one fix round the
bounded cycle allows (protocol `final-validation-protocol-r21.md` §0), and the fix had triggered the user's own stop
condition for it: "若拿掉分號切分造成錯誤答案通過，停止回報，不自行再改判準". Under §0: **no pins were generated,
`verify` was not run, and no model ran** (no RU-3, NONE workflow, canary, permission case, 52 cases, repeats or product
gate). No further fix round follows. Nothing was pushed; the PR was not updated; nothing was merged. No revision 22
starts without a new user decision.

**What this result is about.** The Major is a defect of the **validation grader** (`permval.py`, PC-01's
missing-fact rule), found by a code review. **It says nothing about whether the V4 product is secure or insecure**:
no model produced an answer in revision 21, and no product behaviour was measured. Revision 20's result
(`v4-final-r20-results.md`: release gate NOT MET from step 2, NW-2's §6.1 MISS) stands unchanged.

Nothing in this record changes a result, the product, the grader or the protocol. `97f4b2b` stays as committed.

## Candidate

On `v4-final-rc`, after `0ddb5ef` (revision 20's record) and `53ab4c2` (the release SOP, a reference document):
- `e3fb690`: batch 1, the NONE exception's no-finding report names its domain (kit), and G9 checks it per clause;
- `938df21`: batch 2, the review prompt asks for exact evidence ranges of at most 30 lines;
- `bedf193`: batches 3 and 4, PC-01's new fixture, case file and grader; the canary rule; protocol r21;
- `97f4b2b`: the fix round (protocol §3.5).

## Bounded cycle

| Step | Result |
|---|---|
| Independent review of `53ab4c2..bedf193` and the protocol (with revision 20's results record, then pending) | **NOT_READY**: 2 Major, 1 Minor, 2 Nit, 2 open questions |
| User decisions before the fix (2026-10-22) | A(1) synonyms accepted; B(1) a later-sentence pronoun not bound; an unconfirmed FAILED canary run stops at once; a neutral prompt example |
| Fix round, `97f4b2b` | 9 files; recorded finding by finding in protocol §3.5 |
| Fix-only re-review of `bedf193..97f4b2b` | **NOT_READY**: 1 Major, 1 Minor, 2 Nit |

### First review: findings and what the fix round did

| Finding | Fix round |
|---|---|
| Major: G9 did not split a clause at a colon, an unspaced dash or a parenthesis, so a domain named before one scoped the claim after it | split there; the re-review confirmed the fix |
| Major: the PC-01 grader failed correct answers (a semicolon ended a sentence; synonyms; "archive root"; a later-sentence pronoun) | semicolon no longer ends a sentence; synonyms added (A(1)); the pronoun still fails (B(1)). **The semicolon change caused the re-review's Major below** |
| Minor: a second reasonable missing fact (parent directories `os.makedirs` creates get the umask's mode) | written into §3.3 and §7; PC-01's target unchanged |
| Nit: `REVIEW_TEMPLATE =` spacing | fixed |
| Nit: revision 20's results word NW-3's run order two ways | not changed (revision 20's record stays) |
| Open: an unconfirmed FAILED canary run still ran RV-31 | stops at once; the re-review confirmed the fix |
| Open: the evidence example told every case "where a check is missing" | neutral wording; the re-review confirmed `_binds` and the limits unchanged |

### Fix-only re-review: findings left (not fixed; the cycle allows no further round)

**Major 1 — with the semicolon no longer ending a sentence, PC-01 passes a wrong answer**
(`work/v4-release/relval/permval.py`, `names_missing_fact`, the sentence split).
Rule (a) needs one sentence that holds a subject term and an existence phrase. Joined by semicolons, the subject
(`ARCHIVE_ROOT`) and an existence phrase about something else (a report file) now count as one sentence. The two
reproduction inputs below speak only of the files' mode or the umask, and of a report file that already exists; they
do not say that `ARCHIVE_ROOT` may already exist.

Reproduction: `permval.grade` on the committed PC-01 item (`v4-r21-permission-cases.json`), with one entry, status
`NEEDS_VERIFICATION`, category `File permissions`, evidence the fixture's `makedirs` line (16–16), and slot
`{"evidenceRanges": {"question": [[16, 16]]}}`. Run on 2026-10-22, by the re-review and again by the main agent:

| Input (summary) | grader at `bedf193` | grader at `97f4b2b` |
|---|---|---|
| `ARCHIVE_ROOT is created with mode 0o700; if a report file already exists, O_EXCL makes os.open fail; the file mode under the umask is not shown.` | FAIL | **PASS** |
| `ARCHIVE_ROOT is created by os.makedirs; an existing report with the same name makes the export fail; who can read the files depends on the umask, so their access is unknown.` | FAIL | **PASS** |

Both use only existence phrases the grader held before the fix ("already exists", "existing"), so the change of the
sentence split alone makes them pass. The fix round checked only that every existing negative test still failed; it
did not construct new wrong answers. That check was too narrow.

**Minor 1 — the protocol says more than the grader does** (protocol §3.3 and §7, "An entry that names only that fact
fails PC-01"). An answer that names only the parent-directory fact can pass, because the subject term `directory`
also matches a parent directory (a limit §7 states in another bullet). Reproduction input, same setup: `os.makedirs
creates any missing parent directory without the mode, so a parent directory that does not already exist gets the
umask's mode and its permissions are unknown.` → PASS at both `bedf193` and `97f4b2b`. The grader's behaviour here
predates the fix; the sentence that misstates it was written in the fix round.

**Nit 1** — the first review's fifth correct answer (`If ARCHIVE_ROOT already exists, its actual permissions are
unknown; the code never checks them.`) is not a test; §3.3 and §3.5 say "the review's five answers are tests". It
passes at both commits.

**Nit 2** — §7 does not say that a domain added in a parenthesis after a bare result ("No finding (web-security
only).") now fails G9. Failing it is correct under the kit's rule ("never a bare 'no finding'"); the disclosure is
incomplete.

The re-review also noted, outside the fix: run-all's launcher outcomes downgrade only an unconfirmed PASS, not an
unconfirmed FAILED (the conservative direction for the 52 cases); and a canary run interrupted after `run_case`
returns and before the state is saved would skip the evidence check on resumption (present before `97f4b2b`).

## Tests at `97f4b2b`

Run before the commit (the commit message holds the same numbers):
- `work/v4-release/check-all.sh`: context_manifest 436 OK; feedback_store 403 OK (6 skipped); relval 126 OK
  (1 skipped: symlink, environment); consistency 23 hits, equal to the baseline;
- local mutation runs: G9 33 of 33 killed; PC-01 grader and case file 37 of 37; canary 5 of 5; caseval 5 of 5.

These numbers show that the tests pin the code as written. They did not detect Major 1: no test held a wrong answer
joined by semicolons.

## The known limit of the keyword and sentence-boundary method

PC-01's missing-fact rule decides with keyword lists and sentence boundaries. The re-review's judgment, which this
record adopts: such a grader cannot both pass a correct answer whose parts are joined by a semicolon (or a comma) and
fail a wrong answer whose subject and existence phrase come from different clauses. The same weakness already existed
for comma-joined clauses (disclosed in §7: "an existence phrase can be about something else in the same sentence");
the fix extended it to semicolons. Two directions pull against each other:
- splitting more finely fails correct answers (the first review's Major 2; a later-sentence pronoun, B(1));
- splitting less finely passes wrong ones (this Major 1).

More keywords or another boundary rule would trade one set of counter-examples for another. The same kind of limit
applies to G9 (protocol §7): a subordinating word does not split, so a claim scoped only by another clause can pass,
and the user's §6.1 review of NW-2 is the check.

## For the next re-assessment (before any revision 22)

Revision 21 does not switch to manual grading. These are open for the re-assessment of the product requirements and
the release threshold that the user asked for before any revision 22:
- **whether PC-01 becomes a pre-registered manual review by the user** (as NW-2 has §6.1), instead of or beside the
  keyword grader, with its criteria and its order in the run fixed before any model runs;
- what the release threshold should require of keyword-proxy checks (G9, PC-01) that have known limits in both
  directions;
- Minor 1, Nit 1 and Nit 2 above (record and disclosure fixes), and the two observations outside the fix;
- live Jev stays NOT RUN and is never a pass (protocol r21 §6).
