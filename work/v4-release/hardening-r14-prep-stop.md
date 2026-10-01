# V4 release hardening: revision 13 disposition and revision-14 preparation, stopped (2026-10-01)

**STATUS:** stopped before any revision-14 commit of the corpus, pins or protocol, and before any model run.
- `origin/v4-release` stays `6536968`, and PR #1 stays a draft at `c377cc6`.
- Nothing is merged, and nothing is re-run.

## Revision 13 disposition (`hardening-r13-results.md`, unchanged)

- **RU-3:** PASS under revision 13. The record stays as it is.
- **The 52-case run (`final13`) and the repeat run (`final13r`) do not conform to the pre-registered corpus.**
  - They were launched without the corpus v5 selection, so they used the adapter's default /1 manifest. This was an
    operator error, and it stays recorded as such.
  - The runs are not re-graded and not re-run, and they are not reported as passed.
- **RV-30's valid FAILED stays recorded as a single-case result.** Its plan entry and input hash are identical to
  revision 11. The new kit answered NEEDS_VERIFICATION.

## RV-30: root cause (independent review, existing code and records only)

**Conclusion: a fixture gap.** The confidence is medium-high.
- **What the case shows.** It contains only the controller. `IOrderRepository` appears as a type name only; neither
  its declaration nor any implementation is part of the case. Whether `GetById` filters by the caller cannot be
  established from the case.
- **What the rules require.** Under `plays/finding-validation.md`'s HIGH attack-path requirement ("If any link cannot
  be shown with evidence ... NEEDS_VERIFICATION"), the boundary-crossing link is not shown. The answer therefore
  complies with the rules; it is not a product defect.
- **Old kit versus new kit.** The relevant rule text is identical in both.
- **A confounder.** The revision-11 manifest had `api-security` plus `authorization`; the revision-13 manifest had
  `authorization` only. The classification stage's model output differed.

**No product guidance was changed.**

## Prepared, reviewed, and not committed (left uncommitted in this worktree)

**A self-contained V4 RV-30 fixture, `tests/fixtures/v4_release/order_lookup_by_id_unsafe.cs`.**
- **What it contains.** A complete single-file ASP.NET Core app: cookie authentication and `[Authorize]`; the
  repository and its registration; `GetById(int id)` looking up by id alone; orders of two owners; and a handler
  returning the order without an ownership check. It has no comments.
- **Checked.** It compiles against .NET 8 with warnings as errors.
- **Corpus v6.** `tests/validation/v4-release-corpus-v6-manifest.json` is /5 with only the RV-30 row replaced. The
  new row has evidence-bound `expectedFindings`.
- **Documentation and tests.** The corpus document and the deterministic corpus tests were updated (36 OK).
- **Independent review of the case semantics: adoptable.**
  - Every link of the attack path is code in the case, so CONFIRMED follows from the rules as written, with no
    relaxation.
  - RV-31 keeps its explicit ownership check, and it is a fair safe counterpart.
  - One open point remains. The app has no login path, so a strict reviewer might still question the
    "authenticated attacker" link. By the rules' wording, authentication alone does not satisfy object-level
    authorization, and having an account is a severity factor. Only a run can show how the model reads it.

**A launcher for revision 14 (`caseval_r14.py`, local).**
- **What it does:**
  - it requires an explicit corpus, version, corpus hash and kit hash, and stops before caseval is imported if any
    is missing. A regression test reproduces the revision-13 launch;
  - it pins every case's input hash;
  - it binds its parameters to the base;
  - it runs the canary first.
- **First review:** one Major. The canary gate was bound to the current shell's environment.
- **Its one fix round and one fix-only re-review:** #1, #2 and #4 are fixed. The re-review then reported a path it
  had missed before:
  - if the main base is initialised without `CASEVAL_CANARY`, it is recorded with no canary;
  - `run-all` then runs every case without the canary.
- **Why this stops the step.** The reviewer graded this a Major whenever the protocol requires the canary, and this
  round's protocol does require it. The bound for the launcher was one fix and one fix-only re-review, so the step
  stops here. The defect is not re-labelled as a residual risk covered by an operator check.

## Options for the user (none applied)

- **Close this round bounded.**
  - V4 stays as published (`6536968`), and PR #1 stays a draft.
  - The prepared fixture, corpus and launcher stay unused. They can be committed as records, or discarded.
- **Authorise a further, separately bounded launcher change.** The main base would require the pre-registered canary
  at init, and a repeat base its pre-registered case list. One independent review would follow. The rest of the
  pre-registered sequence would then run unchanged.
