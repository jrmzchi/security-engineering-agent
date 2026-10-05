# V4 final, revision 17: release stopped at RU-3 (evidence unconfirmed) (2026-10-05)

**STATUS: the release gate is NOT MET.** RU-3, the first model run, has these results:
- the adapter's outcome is PASS;
- the launcher's outcome is **`NOT_PASS_EVIDENCE_UNCONFIRMED`**;
- the suite gate is NOT_MET.

Per the user's rule, the release stops at that step. Nothing is re-run, re-graded or changed:
"任一步未達原本預先登記的標準，就停止發布；不得改判、改 fixture、改 gate 或做未授權重跑". So NW-1..3 (including NW-2's one
pre-registered run in this cohort), the canary, the 52 cases, the repeats and the product gates were not started.
Nothing was pushed.

Kept unchanged:
- revision 16's NW-2 FAILED (`4474af0`);
- the revision-16 and earlier pins (`c9bb263`, `2ba554f`);
- every earlier record.

## The revision-17 cycle

| Step | Commit | Result |
|---|---|---|
| Candidate | `7c4bea1` | the NONE gate delivers the whole selected play; G3 (a) pre-registered for this cohort; the three Minors; the test_store clock fix |
| Independent review | — | ADOPT, no Blocker/Major (1 Minor, 1 Nit) |
| Fix round | `668f07e` | the gate keeps the stream's error handler; the correction note's numbers |
| Fix-only re-review | — | ADOPT, no Blocker/Major. 1 Minor and 2 Nits left, disclosed below |
| Pins | `da0770d` | regenerated mechanically; `verify` passes. Kit `df6b941ce7dd28872aaef0c8e69d300b7e3ed69bb40d9212d411fdb6c6e33438` |

Tests at `668f07e`:
- context_manifest 414 OK;
- feedback_store 403 OK (6 skipped);
- relval 70 OK (1 skipped);
- consistency check: 23 hits, unchanged;
- mutation check: 20 of 20 killed, both baselines surviving.

The 52 case pins, the NONE case file `f15e8388` and every NONE and RU-3 target digest are identical to
`c9bb263`.

## RU-3: why it is not a pass

The adapter's grader passed it:
- R1 holds;
- R2 holds: the manifest came from the supported command, exited 0, was validated and was used;
- R3 holds: each selected domain's play was read in full after the manifest;
- R4 and R6 hold;
- R5 and R7 are not applicable to this run.

The launcher could not confirm the decisive calls (revision 16 §1a, unchanged in revision 17):
- **R2.** The runner built its `cli manifest` call as a 4-line Bash command with shell variables. It first set the
  kit and target paths in `KIT=`/`TARGET=` assignments, then ran `cd "$KIT"` and `python -m ... --root "$TARGET"`.
  The pre-registered supported form allows no variable and no second line. So the trusted re-computation was never
  reached: "unsupported form: the command cannot be parsed".
- **R3 and R7.** Its play and procedure deliveries were `cat "$KIT/plays/..."` commands with the same variable.
  None of them could be confirmed.

The run is valid, and the adapter's grade stands as recorded. The launcher's outcome follows the pre-registered rule
(PASS only when every decisive call is confirmed). It is not reinterpreted.

**Root cause.** The command form is the runner's own choice. In revision 16 the RU-3 runner used the supported
literal-path form; this run used shell variables. One run cannot tell whether revision 17's instruction changes
contributed. Those changes did not touch the RU-3 path: `skills/security-review` step 1 and the manifest command
text are unchanged. Run-to-run variance is the plainest explanation. That is an inference, not established.

**The structural gap it shows.** Evidence for a decisive output depends on parsing the runner's shell command, and
only one literal form is supported. Any other way of building the same call stays unconfirmable, whatever the
output says. Widening the parser to more command shapes would be the "command-string special case" the user ruled
out for B3.

## Disclosed limits from the fix-only re-review (not fixed: one fix round)

- Minor: with a strict output stream, which is CPython's default on a Windows pipe or a POSIX UTF-8 locale outside
  UTF-8 mode, an undecodable file name in an `unread:`/`reason:` line still breaks the gate output. The output then
  exits 2 with no manifest, which fails closed, the same as before revision 17. A full fix would escape file names
  in those lines, a format change.
- Nit: under a lenient handler (`replace`/`ignore`), such an `unread:` line shows a changed name. Informational only:
  the play text and the manifest are unaffected, and the validator binds the input exactly.
- Nit: the new stream test's assertions are broad. Play text equality is covered by the existing tests.
- A relval run once failed `test_a_kit_or_input_changed_after_init_stops_the_next_command` with no traceback kept.
  It then passed 7 times, alone and in full runs. It is not explained.
