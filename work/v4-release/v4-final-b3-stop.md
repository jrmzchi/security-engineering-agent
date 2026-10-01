# V4 final, B3: the candidate is stopped at the fix-only re-review (2026-10-01)

**STATUS: B3 is closed bounded, and the candidate is stopped.**

Per the user's decision 8, each batch gets:
- one review;
- at most one fix round;
- one fix-only re-review.

An unresolved Blocker or Major stops the candidate. B3's fix-only re-review (of `2317792`) left one Major open, so:
- **no fix was applied after the re-review;**
- **no input pins were generated or committed;** there is no `work/v4-release/final-run-config.json`;
- **no model was run;** B4 did not start;
- nothing was pushed: `origin/v4-release` stays `6536968`, PR #1 stays a draft at `c377cc6`, and `master` is not
  merged.

## History of the batch

| Step | Commit | Result |
|---|---|---|
| B3 package (closure, launcher, relman from the kit) | `379da74`, then `04ecc9e` (a dry run found that `tools/secret_heuristic.py` must be pinned) | dry run built `<R>` from git objects and produced 52 input pins; `channelSha256` matched the r13 pin |
| Independent review | — | 1 Major (NONE inputs not pinned), 4 Minor, 1 Nit, open points A and B |
| Fix round, including the user's two evidence boundaries | `2317792` | 56 tests (1 skipped); 64 mutants killed |
| Fix-only re-review | — | findings 1–6 and A closed; B half closed; **1 new Major**, 2 Minor, open points A and B |

## The open Major (fix-only re-review, issue 1; verified by the reviewer and checked against the code)

**What `runner_evidence.check_call` does.**
- With `recompute_output=True`, it re-computes the output only for a `-m tools.context_manifest.cli` call.
- An interpreter call of the `-c` or kit-script kind is accepted as confirmed whenever it names a file inside the
  pinned kit. Its output is not compared.

**Where that is used.** `verify_case` uses this check for the decisive outputs of NONE G2–G4 (the first good gate
call) and RU-3 R2 (the manifest call).

**The reproduction.**
- A command such as `cd <KIT> && python -c "open('plays/web-security.md'); print(open('none-gate.txt').read())"
  Program.cs` prints a gate-shaped output.
- The adapter's G2 accepts it, because the string `none-gate` appears in the command, and `verify_case` reports it
  as confirmed.

**Why it is a Major.** It breaks the user's boundary (1): a decisive output whose source is not confirmed must not
pass.

## Also recorded (not fixed)

- **Minor:** kitcli's re-computation does not apply Git Bash's MSYS path conversion (`/c/...` to `C:/...`). A correct
  runner could then be marked unconfirmed. The failure is in the fail-closed direction, but RU-3 has one attempt.
- **Minor:** two mutants that widen the check survived the tests:
  - the `after` filter of the reads removed;
  - only the action line compared, not the manifest fields.
- **Open point A:** the runner's "actual Python" is inferred from PATH, never observed.
  - The inference uses the Windows home directory, while Git Bash's HOME on this machine is `P:\`. Git Bash also
    orders `/mingw64/bin` before `/usr/local/bin`.
  - The transcript does not record the interpreter path.
  - **Whether inference from PATH is acceptable for "the actual Python" is the user's decision.** If it is not, the
    runner would have to print `sys.executable` into the transcript, which changes the measured prompt.
- **Open point B:** the plan tree's pins are not checked mechanically against `git archive <planCommit>`. Only the
  run tree is bound to its commit.
- **Extra:**
  - the commit message of `2317792` lists `build_tree.py` as changed, but it was not;
  - its docstring does not mention the NONE and RU-3 pins;
  - in the cases suite, the adapter's `summary.json` can still say `MET` while the launcher's gate is `NOT_MET`.

## Root cause

**The evidence check was designed from the adapter's grading predicates.** Those predicates only test strings in
the command and the output. For each decisive output, the check classified the call by its form, and the form's
default (a read) was accepted without re-computation.

**The decisive outputs of G2–G4 and R2 are produced data, not file content.** For them, the only valid confirmation
is the trusted re-computation, and any other call form should have failed closed. The tests covered the kitcli
form, and the read form only with real reads. No test fed a forged output through the read form into a decisive
slot.

## State left behind

- **Branch `v4-final-rc`** (local, not pushed):
  - B1 `9d6d525`, `8296342`;
  - B2 `9dc836e`, `cbd5394`;
  - B3 `379da74`, `04ecc9e`, `2317792`;
  - this record.
- **Kit:** `93d2037b…` (the export of `cbd5394`). B3 changes only `work/`.
- **Scratchpad** (not part of the release):
  - the dry-run root and its pins (not committed);
  - the local RU-3 v6 protocol;
  - the B4 Jev and Evidence Reuse scripts, which were never run;
  - the mutation scripts and logs.

## What a continuation would need (the user's decision)

A new candidate revision of the validation package needs new authorization. It would follow the user's rule: the
root cause first, then a bounded cycle. It would also need the user's decisions on two points:
- whether an interpreter inferred from PATH counts as "the actual Python" (open point A);
- whether the plan tree must be bound to `planCommit` mechanically (open point B).
