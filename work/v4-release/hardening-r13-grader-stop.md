# V4 release hardening: revision 13 grader, stopped before pinning (2026-10-01)

**STATUS:** stopped. The bounded R5/R7 grader fix for RU-3 did not clear its review, so revision 13 was **not
pinned** and **no model was run**:
- after the one allowed fix round and the one fix-only re-review, an unresolved Major remains;
- `origin/v4-release` stays `6536968`;
- PR #1 stays a draft at `c377cc6`;
- the kit is unchanged (`7016a7ec…`, `c794763`), and no product file changed this round.

**Preserved:** revision 12's RU-3 stays FAILED, and so do the two earlier RU-3 results. None was re-graded.

## What was attempted (local grader `rel11/realuse4.py`; not shipped)

**R7, by content.** This passed review.
- Some single tool output must hold the whole required procedure: `plays/finding-validation.md` from "Purpose" to
  "Baseline origin", taken from the pinned kit, verbatim and in order.
- A Read's line numbers are removed before the comparison.
- File names, read commands, the prompt, tool inputs and the answer never count.
- The security-gate read and the gate-value requirement are kept.
- This shows delivery only, not understanding or application.
- One Minor is left: the "output only echoes its input" exclusion is ineffective for text that contains quotes.

**R5, by behaviour.** It was rewritten once, after review, from a name-based blacklist to an allowlist:
- every command that ran must be a lookup, a known harmless command, or a selected scanner;
- anything else is "needs verification" and fails.

The fix-only re-review confirmed that every earlier bypass is now caught:
- unquoted substitutions and pipes;
- git exec options;
- python blacklist bypasses;
- heredocs;
- split or versioned scanner names;
- false fails such as `2>&1` and reading a scan script.

It then found **a remaining Major with the same root cause**. "Harmless" programs can still be made to run another
program in a single command:
- environment-variable assignments: `GIT_EXTERNAL_DIFF`, a `GIT_CONFIG_*` fsmonitor, `LESSOPEN`;
- `git grep -O <pager>`;
- Python module re-export chains: `glob.os.system`, `sys.modules['os']`;
- `eval`/`exec` used as values rather than called.

The re-review also found that two common commands fail conservatively: `git -C <path> …`, and a multi-line command
starting with a `#` comment.

## Why this stops here

The user's rule for this round: one fix and one fix-only re-review; an unresolved Blocker or Major stops the work, and
no model is run. The review also noted that the bypasses are a series of ever-narrower variants of one kind. Indirect
execution through configuration written in an earlier call cannot be closed by any static, per-command allowlist.

## Options for the user (none applied)

- **A — bounded closure.**
  - Apply the three cheap fixes: refuse unknown variable assignments, refuse git's pager and ext-diff options, and
    treat any reference to an evaluation builtin or any non-Name attribute base as unknown.
  - Also handle `git -C` and `#` comments.
  - State in the protocol that R5 is a static judgement, and that deliberately indirect execution (through
    configuration, environment or pagers) is a recorded residual risk.
  - Add the runner environment's fact that no scanner is installed. That rules out an actual unselected-scanner run in
    this check.
  - Then pin revision 13 and run RU-3 once.
- **B — runtime evidence.** Judge R5 from what actually ran, for example recording shims for each scanner name.
  - This changes the runner. A shim also changes `which`/`where` answers, and therefore the agent's coverage-gap
    behaviour, so it needs its own design and review.
