# V4 final, B4 stopped at its fix-only re-review: an unresolved Major (2026-10-05)

**STATUS: B4 stopped. No new release-pass conclusion. No new pins, no model run, nothing pushed.**

B4's bounded cycle was one independent security review (`be8a820`, `v4-final-b4-status.md`), one fix round
(`76a4e1a`) and one fix-only re-review. The re-review left one Major, so the cycle stops here, per the user's rule:
"若仍有 Blocker 或 Major，停止，不產生新的發布通過結論". The fix round is not extended with a second round.

Kept unchanged: the B3 revision 15 stop record (`23700c1`), the revision 16 pins (`2ba554f`, kit `93d2037b…`), the
B4 status record (`be8a820`) and every earlier result. The fix-round candidate's kit export (`76a4e1a`) hashes to
`6a844abb41dac33bc36e7912d61b8eb2e275abc80ec83dbec79e9269dcb9f75e`; it was never pinned.

## The fix round (`76a4e1a`)

Each of the user's six decisions of 2026-10-05 was implemented. The re-review judged five of them, and the
directory/junction half of decision 3, to be correct:

- 2: Evidence Reuse is not provided. `decide_reuse()` refuses every record unread. `produce_manifest()` refuses any
  `reusable_records`. The procedures and documents say so. No flag, argument or environment path enables reuse.
- 3 (in part): a lock path that is a directory, junction or other non-regular object degrades the store.
- 4: the caller-adjusted reviewBudget is a gate; any lower Jev answer is `below_floor`.
- 5: redirects are refused; the secret heuristic covers GitHub, Slack, JWT, Azure key and PGP shapes.
- 6: the signal floor and the dependency-coverage check are linear.

Tests: context_manifest 405 OK; feedback_store 390 OK (2 skipped); relval 65 OK (1 skipped); consistency 23 hits,
the same as before; 28 of 28 mutants of the new code killed.

## The unresolved Major: decision 3 is incomplete

**Root cause.** The fix tests the lock paths by object type: a lock path that is "not a regular file" degrades the
store. That type rule assumes that a regular file is an ordinary lock, which ages out and is broken. It does not
hold for the breaker marker. `_break_stale_lock()` never removes a leftover `<lock>.break` automatically
(store.py: "A marker left behind by a crash is never broken automatically"). While one exists, the stale lock it
guards can never be broken.

**Failing scenario (reproduced by the reviewer and again by the author).** Commit four regular files to the target
repository: `.security/feedback.json.lock`, `.lock.break`, `.quarantine.lock` and `.quarantine.lock.break`.
- `load()` then reports ok, not degraded.
- `invalidate_contradicted(["r1"])` raises `StoreError`, because the lock cannot be taken.
- `load()` still reports ok. `r1` is not STALE, and there is no quarantine marker.
- Without the two `.break` files, the same invalidation succeeds and `r1` becomes STALE.

This is the same failure as the original Major 2, through regular files instead of directories.

**Release-path impact.** None that can be exploited in this release. Because of decision 2, no record is ever
reused. The Major breaks the guarantee that decision 3 asked for in the retained store code.

**Why the decision's wording falls short (the re-review's note on the requirement).** "A directory or other
unexpected object" is a type rule. The defect is any state that permanently blocks taking the lock while `load()`
does not know. A leftover regular-file `.break` is such a state.

A second gap remains even with every lock-path check: when `invalidate_contradicted()` cannot write even the
quarantine, it leaves no durable trace of the failure. With reuse off this is acceptable; a future trust model for
reuse has to address it.

## Other re-review findings (not fixed: the cycle is closed)

| # | Severity | Finding |
|---|---|---|
| 2 | Minor | `plays/review-budget.md` (the call-site table under "The single entry point") still says Jev may go below the caller-adjusted result under SKILL.md step 1's "named-Factor/confidence rule", a rule this fix round removed. Documentation only; the code enforces the gate. Confirmed by the author |
| 3 | Nit | The `review_budget` question gives Jev the caller-adjusted budget for the floor sensitivity. The gate compares against the budget for the sensitivity Jev declares. So a Jev that raises sensitivity and answers the stated budget falls back. This errs to the safe side |
| 4 | Nit | On POSIX, a `.security` that is a regular file makes the lock-path `lstat` raise `NotADirectoryError`. `load()` then degrades with a misleading reason. Inferred; not run on POSIX |
| extra | — | The verbatim validation-procedure block still says "a Feedback record for it covers exactly that path". README's limitation list says a diff "turns Evidence Reuse off for that run". SKILL step 2 lost its "do not auto-heal a degraded store" note; `store.write()`'s hash check still blocks this in code |

## What needs a decision

Whether, and how, a new bounded cycle starts for B4. The possible fix for the Major is about one line: `load()`
degrades while any `.break` marker exists, whatever its type, because a legitimate marker lives only milliseconds.
That fix would be a second fix round, which this cycle does not allow.
