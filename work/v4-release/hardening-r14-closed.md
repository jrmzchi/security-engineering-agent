# V4 release hardening: revision 14 closed bounded before any model run (2026-10-01)

**STATUS: closed bounded.** The preparation round had one review, one fix round and one fix-only re-review. After that
re-review a Major remained, so, by the user's rule:
- the corpus, launcher, run config and protocol are **not committed**, and no pins are fixed;
- **no model was run** (no canary, no 52 cases, no repeats);
- `origin/v4-release` stays `6536968`, PR #1 stays a draft at `c377cc6`, and `master` is not merged;
- there is no further fix cycle.

## Preserved, unchanged

Revision 13:
- RU-3 PASS;
- the 52-case and repeat runs, recorded as non-conforming because of the wrong corpus (an operator error);
- RV-30's valid single-case FAILED.

All of it is in `hardening-r13-results.md` and `hardening-r14-prep-stop.md`. The kit is `7016a7ec…`, unchanged: no
kit file changed since `c794763`. RU-3 therefore needed no re-run.

## What the round established

**RV-30's root cause: a fixture gap, not a product defect** (independent review).
- The V3 case does not contain the repository whose behaviour decides the attack path's boundary-crossing step.
- NEEDS_VERIFICATION complies with `plays/finding-validation.md`, whose rules were not changed.

**The replacement fixture was reviewed and found adoptable** (left uncommitted:
`tests/fixtures/v4_release/order_lookup_by_id_unsafe.cs`).
- **What it contains.** A self-contained ASP.NET Core app:
  - registration and login, with PBKDF2-SHA256 at 600,000 iterations, a random salt, a constant-time compare, and
    the claim taken from the server-side record;
  - an HttpOnly, Secure, SameSite=Strict cookie, a rate limit, and 401 for an anonymous request;
  - orders owned by their creator;
  - an unfiltered lookup by id;
  - a handler that returns any order without an ownership check.
- **Checked by an offline run, 19 of 19 checks pass** (scratchpad, 127.0.0.1):
  - an anonymous request is refused;
  - garbage under the real cookie name is refused, and so is a tampered real cookie;
  - **user A, logged in normally, reads user B's order.**
- **Deterministic tests:** 37 corpus tests pass, and 10 fixture mutants are killed. RV-31 remains a fair safe
  counterpart.
- **Corpus v6:** the v6 manifest and the corpus document are also left uncommitted.

**The launcher (local, not committed).**
- **Fixed in the fix round:**
  - the lists come only from a committed run config and are also asserted in code;
  - the base uses its own state file;
  - run-all requires the launcher's own canary runs in its run log;
  - the channel library and the CLI version are pinned;
  - command-layer tests were added (27 non-commit tests; 32 mutants killed).
- **Remaining Major (found at the fix-only re-review; it was present from the start and missed in the first
  review):**
  - **The cause.** The manifest producer, `rel11/relman.py`, imports `tools.context_manifest` from the hardening
    worktree's working tree.
  - **What is not checked.** Nothing binds that working tree to the pinned product commit: no `rev-parse` against
    it, and no clean-tree check.
  - **The effect.** If the worktree has uncommitted changes, is on another branch, or `RELVAL_RELEASE_REPO` names a
    different worktree, every case's authoritative manifest would come from unpinned code, while every pin still
    matched.
  - **Status.** It is not re-labelled as residual risk, and it is not fixed in a further cycle.
- **Also open:** one Minor. A direct `caseval.py init` inside a launcher base could still start model runs before
  the launcher stopped the base. It fails closed, but it wastes the base.

**The reviewer's structural observation (recorded, not acted on).** Pinning by listing inputs item by item has missed
one more item in each round:
- first the list variables;
- then the channel library and the CLI;
- now the manifest producer's import source.

The reviewer's alternative is a closure condition: all non-standard-library code that runs, including in
subprocesses, must lie in hashed trees, checked mechanically at every command.

## State left behind

- **The hardening worktree:** commits stay local, and nothing is pushed. These four files remain uncommitted:
  - the fixture;
  - the v6 manifest;
  - `tests/validation/v4-release-corpus.md`;
  - `tools/context_manifest/tests/test_release_corpus.py`.
- **The scratchpad:** the launcher, its tests and mutants, the fixture mutants and the runtime check.
- **What did not run:** no pin-generation base and no run base was created.
