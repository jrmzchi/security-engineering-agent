# V4 final validation — pre-registered protocol, revision 15 (2026-10-01)

This revision validates the V4 final candidate (`v4-final-rc`, after B1 and B2). It is product-completion work, not a
re-run of the Batch 2.5, 5 or 6 benefit measurements. It is written and committed **before any model run** of this
revision.

**User decisions this protocol follows (2026-10-01):**
- four batches, B1–B4;
- each batch gets one independent review, at most one fix round and one fix-only re-review;
- an unresolved Blocker or Major stops the candidate;
- every failure record is kept;
- a new candidate is made only after its root cause is found, and the same case is never re-run without end;
- PR #1 stays a draft, and `master` is not merged;
- before a remote update, the ref is checked, and the push is never forced.

## 1. The closed execution tree (B3; closes revision 14's remaining Major)

**Revision 14's Major.** The manifest producer imported product code from an unpinned working tree. Its reviewer's
structural point was that pinning inputs item by item had missed one more item in each round. Revision 15 therefore
pins by a **closure condition** instead:

> Every piece of non-standard-library Python code that runs in the validation lies in a tree whose files are pinned
> by hash. This holds in the launcher and in every Python subprocess, and it is checked mechanically by every
> command before any model starts.

The rule is implemented in `work/v4-release/relval/` (`relval.py`, `closure.py`):

| Tree | Content | Source | Pinned as |
|---|---|---|---|
| interpreter | embedded CPython 3.13.15 with its `python313._pth`: isolated mode, no `site`, no user site, no `.pth` files; PYTHONPATH and the current directory are ignored | a local directory | `sys.version`, plus every file of the directory by raw sha256, standard-library zip included |
| `<R>/run` | `caseval.py`, `caseresult.py`, `nonewf.py`, `realuse5.py` (all **unchanged** from revision 13), `relman.py` (changed, see below), `relval.py`, `closure.py`, and two local-only RU-3 files | `git show <product commit>:work/v4-release/relval/…`; the local files from a local directory | the exact file list, LF-normalised sha256 |
| `<R>/plan` | the top-level modules of `tools/{batch25_measurement, batch5_measurement, context_manifest, feedback_store}`, tests excluded, and `tools/secret_heuristic.py`, which they import | `git archive` of a pinned planning commit | the exact file list, LF-normalised sha256 |
| `<base>/kit` | the product kit | `git archive` of the product commit (the existing export function) | `kitSha256`, re-checked at every command and by relman before every import |

**Why only these trees can run.**
- The interpreter's `sys.path` is its standard-library zip and its own directory, plus the trees a process inserts.
- Each of those directories must hold exactly its pinned files. Stray `sitecustomize.py`, `tools/` and `.pth` files
  are caught as unpinned files.
- Every Python subprocess the harness starts uses `sys.executable`, so it runs under the same interpreter. This
  includes relman, and the result-tool server that the CLI starts from the MCP configuration.

**Checked by every command, in this order, before any adapter is imported:**
- the run config's shape and lists;
- the interpreter;
- both trees, and that the run root holds nothing but `run/` and `plan/`;
- that `RELVAL_PLAN_REPO` is this run's own `<R>/plan`;
- any adapter variable the shell sets to something other than the config's value.

**Checked after the adapters are imported:**
- every loaded module came from the run tree, the plan tree or the interpreter;
- the CLI's version, and the hashes of its shim and native executable.

**Then an audit hook limits process starts:**
- allowed: git, tar, the pinned CLI, and this interpreter running a script from the run tree;
- refused: `python -c`, `-m`, another script, any other program, and `os.system`, `exec`, `spawn` and `startfile`.

**relman.py**
- It imports `tools.context_manifest` only from the base's exported kit (`<R>/run/<base>/kit`), never from a working
  tree.
- Before the import it checks that it runs isolated and that the kit hashes to `RELVAL_KIT_SHA256`, which the
  launcher sets from the config.
- After the import, every module must be from the kit, the run tree or the interpreter.
- Any failure is a MANIFEST problem, and no manifest is produced.

**Revision 14's Minor.** A launcher base is created empty, holding only a stopped decoy `state.json`, before any
adapter writes into it. A direct `caseval.py`, `nonewf.py` or `realuse5.py` run in that base therefore refuses
("already initialised" or "already stopped"). The launcher's own state file is `state-r15.json`.

**Out of scope, disclosed:**
- git, tar and the operating system are trusted tools, not pinned;
- the model service is external;
- the launcher and `closure.py` check themselves against the committed config, so their integrity rests on running
  the copy built from git objects (`build_tree.py`);
- in RU-3 the runner's own shell tools, its `python` included, are the user's environment, as in real use. That is
  what RU-3 measures, not harness code.

## 2. What is pinned (committed run config `work/v4-release/final-run-config.json`)

- `kitSha256` of the candidate's kit export;
- the interpreter, run-tree and plan-tree pins, and `planCommit`;
- the CLI version and executable hashes;
- **corpus v6:** `tests/validation/v4-release-corpus-v6-manifest.json`, version `v4-release-corpus/6`, with its
  sha256;
- **canary:** RV-30 then RV-31, main base only. The list is also fixed in `relval.py`;
- **repeats:** RV-15, RV-18, RV-29, RE-08, in their own base. The list is also fixed in `relval.py`;
- **the 52 input pins:** each case's workspace hash, produced by `relval.py pins` from a pin-generation base that
  never runs a model;
- **RU-3:** the sha256 of the local-only protocol, which names a private project and is therefore never committed,
  and of its reviewer prompt, kept beside it;
- the five base names.

A missing, partial, reordered or different list, a missing pin, or a hash mismatch stops the launcher **before a
model is started**.

## 3. B4: the validation of this one candidate kit

**Order.** Every step that could change the product runs **before** any model run. A fix found there would change the
kit, and would invalidate model results obtained on the old kit. Model runs follow on the unchanged kit.

1. **Deterministic product gates on the candidate commit:**
   - the `context_manifest` and `feedback_store` suites;
   - the consistency checker in sh, PowerShell 7 and Windows PowerShell 5;
   - the single-agent fallback (the plain-Markdown path) and the Claude wrapper checks;
   - the privacy check of the release diff;
   - the NONE and normal review-flow structure tests.
2. **Independent security review** of the V4 product changes (Context Manifest, Jev adapter and client,
   feedback_store), by a separate reviewer session.
3. **Jev**, with the existing credential, which is only ever passed in the Jev child process's environment:
   - a valid response;
   - no key;
   - a service or transport error;
   - an invalid response;
   - fallback to the built-in producer.

   Jev never waives, lowers or overrides a functional or security gate.
4. **Evidence Reuse:** the fresh, stale, conflicting, undecidable and disabled paths, and that reuse never causes a
   finding to be missed.
5. **Enterprise identity:**
   - the 13 cases are part of the 52;
   - the deterministic code checks of the EI fixtures;
   - no live directory or identity provider is used, so the evidence is limited to code review. **No environment
     certification is claimed.**
6. **Model runs on the unchanged kit, each through `relval.py`:**
   1. **RU-3** (`ru3`): criteria R1–R7 as pre-registered in revision 13; only the kit pins change. One attempt and
      one reviewer session, neither retried. Any result other than PASS stops step 6.
   2. **The NONE workflow** (`nonewf`): the rules of revision 11, step B.
   3. **Canary** (`cases canary main`): RV-30, then RV-31. Any outcome other than PASS stops the main base.
   4. **The 52 cases** (`cases run-all main`), in the same base. It starts only after both canary runs passed.
   5. **Repeats** (`cases run-all repeat`): RV-15, RV-18, RV-29 and RE-08, once each.

**Result rule.**
- The release gate is MET only if every step holds: every case is PASS, and no valid FAILED, NOT_OBTAINED or hard
  stop occurred.
- A valid FAILED is never re-run or re-graded. Its record is kept, and its root cause is investigated before any new
  candidate is made.
- **Not claimed:** stability, token savings, or any benefit of Jev or Evidence Reuse.
- "Experimental" is never used in place of validation. If the release says it provides Jev or Evidence Reuse, those
  steps must pass.

## 4. Publication (only if every gate holds)

1. Check the remote refs. Then fast-forward `v4-release`, and bring the PR integration branch up to it, without
   force.
2. PR #1 stays a draft. Nothing is merged into `master`, and no tag is pushed.
