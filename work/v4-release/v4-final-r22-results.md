# V4 final, revision 22: results record

**STATUS: IN PROGRESS.** Bounded cycle passed. Pins and `verify` follow, then the order of protocol
`final-validation-protocol-r22.md` §5. No model has run in this revision when this section is written.

This file is one of the record documents that protocol §0 allows to change before the model runs. **Nothing in it
changes a pass condition, a criterion, the protocol, a program, a fixture, a case file or an earlier result.** The
§6.2 review record will be added here, and committed, before the canary starts.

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
