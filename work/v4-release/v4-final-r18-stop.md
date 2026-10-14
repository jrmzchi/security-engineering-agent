# V4 final, revision 18: candidate stopped at the fix-only re-review (2026-10-08)

**STATUS: the release gate is NOT MET.** Revision 17's NOT MET (`8b3230b`) stands unchanged. The revision-18
candidate did not pass its bounded cycle: the fix-only re-review left one **Major**. By the pre-registered rule
(`final-validation-protocol-r18.md`, "A Blocker or Major left after that stops the candidate"), the following did not
happen:
- no pins were generated;
- no model ran (no RU-3, NW, canary, 52 cases or repeats);
- the release product gates were not run as a release step.

Nothing was pushed. Revision 17 was not re-graded, and no revision-17 transcript was run through the new validator.

## The cycle

| Step | Commit | Result |
|---|---|---|
| Candidate | `699567a` | content evidence (protocol revision 18); `input:` line in the decisive CLI outputs |
| Independent review | — | no Blocker or Major; 4 Minor, 1 Nit, 1 open point. It judged content evidence sufficient for the claims of §2 |
| Fix round | `6ff7f4a` | the four Minors, the Nit, and the open point ("after" by transcript position, `nonewf.issued_after`) |
| Fix-only re-review | — | items 1–5 fixed; **the open-point fix does not achieve its aim: Major** |

Tests at `6ff7f4a`:
- context_manifest 423 OK;
- feedback_store 403 OK (6 skipped);
- relval 71 OK (1 skipped);
- consistency check: 23 hits, unchanged;
- mutation check: 31 of 31 killed, with both baselines surviving.

The mutation check could not catch the Major: no fixture had the transcript order that triggers it.

## The Major

`issued_after(evs, j, i)` treats a call as "after" an output when its tool_use comes later in the transcript than
that output's tool_result. Claude Code 2.1.282 runs tools while it is still streaming. So the calls of one assistant
message, which the model wrote before it saw any result, can be recorded interleaved:

> use A, result A, use B (same `message.id`)

Call B then counts as issued after A's output, although it was not. Verified by the reviewer and checked again here
on a pre-revision-17 runner transcript, `rel11/nonewf/records/NW-1.1`. There, the calls of message `…kR1nD5bV` are
recorded as use, result, use, result. Both orders occur in the same transcript, so the outcome depends on a race.

So R3, G3 (b) and the launcher's `need_any` can still count a play read issued in parallel with the manifest or gate
call. Protocol §1.1 states the opposite ("is never 'after' it"). The fix is stricter than the issue order used in
revisions 16 and 17, so it is not a regression, but it does not deliver what §1.1 claims.

**The fix the reviewer proposes (not done here: no further fix round is authorised).**
- Record each tool_use's assistant `message.id`.
- Require that call j comes from a different assistant message than call i, as well as after i's result.
- Add a fixture with the interleaved order, and a mutant that drops the `message.id` condition.

The reviewer estimates about ten lines.

## Also left (not fixed)

- Nit: under §6, after a canary stop, a further command on the stopped main base prints `STOP: this validation
  already stopped`. Read literally, rule 3 would treat that as a stop that ends the repeats. Rule 4 already says that
  run-all does not start.
- `nonewf.gate_calls`'s docstring still says "naming exactly that one file" (the code accepts a path ending with the
  file name).
- Existing behaviour, outside the scope of this revision:
  - a repeated tool_use id in `nonewf.events` overwrites the earlier one;
  - `realuse5.build_bundle` numbers calls before denied calls are filtered, and the grade numbers them after.
- Open point: the re-review did not confirm the write order of a headless (`-p`) runner. The proposed `message.id`
  fix is correct under either order.

## Kept and recorded

- `pending-review.md` asks the user for the next decision.
- The backlog item 7 resolution (feedback_store intermittent test) is recorded in `v4-final-backlog-audit.md` and is
  independent of this stop.

## Update (2026-10-14): second fix round, cycle passed

The stop above is kept as recorded. Afterwards the user authorised one further fix round for the Major and the two
findings recorded with it, followed by one fix-only re-review; a Blocker or Major left after that stops the candidate
and no further round follows (protocol r18, "Second fix round"). At that point no pin had been generated and no model
had run.

| Step | Commit | Result |
|---|---|---|
| Second fix round | `fefa70e` | `issued_after` also requires both assistant `message.id`s, present and different (fail-closed); interleaved-order fixtures; the §6 rule 4 Nit; the `gate_calls` docstring |
| Fix-only re-review | — | ADOPT, no Blocker or Major. 1 Nit left, not fixed (below) |

Tests at `fefa70e`: context_manifest 423 OK; feedback_store 403 OK (6 skipped); relval 73 OK (1 skipped); consistency
check 23 hits, unchanged; mutation check (scratch) 8 of 8 killed, baseline surviving.

Left, disclosed:
- Nit: the `gate_calls` docstring says `described_argv` checks the accepted path; only the launcher's `verify_case`
  checks the first good output's file under the pinned target.
- Extra finding: `nonewf.events` does not filter `isSidechain` entries. No effect on this cohort: the runners have no
  Task tool.
- The re-review scanned local transcripts and found every tool_use with a `message.id`, and no case where a call of
  another message was recorded before the earlier call's result.

So the cycle passed. Per §5 the pins are regenerated mechanically and the cohort runs; its outcome is recorded in its
own file.
