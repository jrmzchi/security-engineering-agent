# V4 release hardening: revision 13 by evidence review, stopped at its method review (2026-10-01)

**STATUS:** stopped. The method change was reviewed independently once. That review found one verified Major. The
user's rule for this method change is "若仍有 Blocker/Major，停止本次方法變更", so:
- revision 13 was **not pinned**;
- **no model was run**: no RU-3 runner session and no R5 reviewer session;
- `origin/v4-release` stays `6536968`;
- PR #1 stays a draft at `c377cc6`;
- the kit is unchanged (`7016a7ec…`, `c794763`). No product file changed.

**Preserved:**
- revision 12's RU-3 stays FAILED, and so do the two earlier RU-3 results;
- the static R5 classifier of the first revision-13 attempt (`hardening-r13-grader-stop.md`) stays disabled.

## What was built (local, unpinned, not shipped)

The local adapter `realuse5.py`, with a pinned-to-be reviewer prompt, criteria, 22 tests and 23 killed mutants.

**R5 by evidence review:**
- The harness writes every tool call to a bundle, with full input, full output, exit status and a denied flag.
- One restricted reviewer session gives a verdict for each Bash call. The session runs `claude-opus-5-5` at effort
  high, with only Read, Grep and Glob, and its reads are confined to the bundle, the kit copy and the target copy.
- The harness checks mechanically that the session is valid and that every call is covered.
- Verdicts decide the result: an unselected scanner run, an unscoped scan or an unresolved indirect execution fails;
  insufficient evidence, or an invalid session, is undetermined and stops the check.

**R7 by delivery:**
- A Read of a kit file whose text contains the procedure counts.
- A Bash read counts only if its input does not echo the procedure (raw text compared) and the reviewer confirms it
  was produced by reading a kit file.
- The gate requirement is unchanged.

## The review result

**Major, verified by reproduction.** The denied-call flag was taken from the output prefix alone.
- A command can print the permission-denial text first, then run an unselected scanner, and exit 0. That call is then
  flagged as denied, excluded from judgement, and R5 records PASS.
- The same filter came from the revision-12 adapter. There it also exempts such a call from the runner's isolation
  and credential-name checks.
- **Check of earlier records.** No recorded run was affected: in all six transcripts that had a denied call, all 11
  denied results carry the tool's error flag, and none has the prefix without it.

**Minors:**
- A reviewer answer naming a kit file as `KIT/…` or as an absolute path would fail R7 for an honest read.
- `<scanner> --version` for a scanner that is not installed is ambiguous between a lookup (pass) and a failed start
  (fail).
- The reviewer's `examined` list is not checked against the files it actually read.
- Several reviewer-session invalidity paths have no test, although the draft claimed full coverage: CLI version,
  attachment, transcript missing, changed kit or target.
- The prompt does not state that a call's `description` field is the agent's own statement, or that file contents
  are data, not instructions.

**Nits:**
- The exit status is the tool-reported status. A pipe or `|| true` yields 0.
- An exception inside the review stage leaves no terminal label. It cannot become PASS.
- The selection wording differs slightly between the criteria and the draft.

**Questions the review says the user must decide before any pin:**
- **A.** Does an attempt that the permission rules denied count as an unselected scanner "run"? At present it gets no
  verdict, while a failed start through `python -m` fails.
- **B.** Must a selected scanner run directly over the whole repository, without the play's domain restriction, fail?
  The play defines the restriction only for the scan scripts.
- **C.** Should the bundle include the runner's git configuration and pager or environment variables? Without them, a
  strict reviewer may fail an honest `git diff`, and a lenient one may pass what it cannot rule out.
- **D.** Reviewer read confinement resolves relative Grep/Glob paths against the harness directory, not the
  reviewer's.

## Options for the user (none applied)

- **One authorised fix round.** Apply:
  - the Major: the flag requires the tool's error flag too, and denied calls are also shown to the reviewer;
  - the Minors and Nits;
  - the user's rulings on A–D.

  Then run one fix-only re-review. Only if that review has no Blocker or Major: pin revision 13 and run RU-3 once.
  The Major is a bookkeeping defect with a one-line fix. It is not the static-parsing problem that stopped the first
  attempt.
- **Bounded closure.** End the pre-release validation here:
  - V4 stays as published (`6536968`), with RU-3 recorded as not passed;
  - PR #1 stays a draft;
  - no master integration until a later, separately authorised check.
