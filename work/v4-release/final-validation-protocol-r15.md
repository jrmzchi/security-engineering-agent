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

> **The trusted validation implementation** is the launcher, the adapters, `relman`, the result tool, the channel
> library, and every subprocess the harness starts. All of its code, and every source it imports from, lies in a tree
> whose files are pinned by hash. This is checked mechanically by every command before any model starts. **Every
> input a model run sees** is pinned by the committed config in the same way: the case definitions, the expected
> results and the workspace contents.
>
> **The commands a runner agent executes itself are the behaviour under test.** The closure does not claim to fix
> them. Where such a command's output decides PASS or FAIL, the launcher checks the command, the kit it used, the
> actual Python and the output against the transcript (§1a). **If the source of a decisive command cannot be
> confirmed, the run does not pass.** [User decision, 2026-10-01.]

The rule is implemented in `work/v4-release/relval/` (`relval.py`, `closure.py`):

| Tree | Content | Source | Pinned as |
|---|---|---|---|
| interpreter | embedded CPython 3.13.15 with its `python313._pth`: isolated mode, no `site`, no user site, no `.pth` files; PYTHONPATH and the current directory are ignored | a local directory | `sys.version`, plus every file of the directory by raw sha256, standard-library zip included |
| `<R>/run` | `caseval.py`, `caseresult.py`, `nonewf.py`, `realuse5.py` (all **unchanged** from revision 13), `relman.py` (changed, see below), `relval.py`, `closure.py`, `kitcli.py`, `runner_evidence.py`, and two local-only RU-3 files | `git show <product commit>:work/v4-release/relval/…`; the local files from a local directory | the exact file list, LF-normalised sha256. Every committed file must also equal its copy **in the commit that holds the run config**, checked by every command. So the code that runs is the reviewed, committed code |
| `<R>/plan` | the top-level modules of `tools/{batch25_measurement, batch5_measurement, context_manifest, feedback_store}`, tests excluded, and `tools/secret_heuristic.py`, which they import | `git archive` of a pinned planning commit | the exact file list, LF-normalised sha256 |
| `<base>/kit` | the product kit | `git archive` of the product commit (the existing export function) | `kitSha256`, re-checked at every command and by relman before every import |

**Why only these trees can run.**
- The interpreter's `sys.path` is its standard-library zip and its own directory, plus the trees a process inserts.
- Each of those directories must hold exactly its pinned files. Stray `sitecustomize.py`, `tools/` and `.pth` files
  are caught as unpinned files.
- Every Python subprocess the harness starts uses `sys.executable`, so it runs under the same interpreter. This
  includes relman, and the result-tool server that the CLI starts from the MCP configuration.

**Checked by every command, in this order, before any adapter is imported:**
- `RELVAL_PRODUCT_COMMIT` is resolved once to a full sha, and the adapters receive that sha;
- the run config's shape and lists;
- the interpreter;
- both trees, and that the run root holds nothing but `run/` and `plan/`;
- that every base is a plain directory: not a link, not a junction, and with no name that shadows an importable
  module;
- the run tree's committed files against their copies at the product commit;
- that `RELVAL_PLAN_REPO` is this run's own `<R>/plan`;
- any adapter variable the shell sets to something other than the config's value.

**Checked after the adapters are imported:**
- every loaded module came from the run tree, the plan tree or the interpreter;
- the CLI's version, and the hashes of its shim and native executable.

**Then an audit hook limits process starts:**
- **allowed:** git, tar, the pinned CLI, and this interpreter running a script from the run tree. A bare name is
  resolved in the order the OS start itself uses: on Windows, CreateProcess searches its own directory and the
  system directories before PATH. [B3 review #3: on this machine `tar` is System32's tar, not Git's];
- **refused:** `python -c`, `-m`, another script, any other program, and `os.system`, `exec`, `spawn` and
  `startfile`;
- **on Windows, every `_winapi.CreateProcess` call must follow an approved `subprocess` start.** This covers
  multiprocessing's spawn and a direct `_winapi` call, which are refused. This CPython build passes that event's
  arguments garbled, so the hook uses a one-time pass instead;
- code calling the OS directly through ctypes is outside the hook. No pinned code does that.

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
- the launcher and `closure.py` check themselves against the committed config and the product commit's copies, so
  a deliberately altered launcher could skip its own checks. Their integrity rests on running the copy built from git
  objects (`build_tree.py`);
- no lock: the commands are run one at a time, as in revision 13;
- **The runner's tool environment, in RU-3 and in the NONE workflow** [B3 review #2]:
  - Both runners have Bash. Their `python` is the user's installed interpreter on PATH, with its site-packages (on
    this machine, `distutils-precedence.pth` and `pywin32.pth`).
  - What they run is behaviour under test. It is not covered by the closure; it is checked by §1a.
  - The 52-case runner has Read, Grep and Glob only, and no shell.
- **Hooks** [B3 review, open point A]: see §1a. A recorded hook makes the case not pass. A silent, unrecorded hook
  run is not tested, and no gate relies on its absence.

## 1a. Runner command evidence and hooks (user decision, 2026-10-01)

**Which commands are decisive.** These are the calls the pinned adapter's own grader relies on, found with its own
functions:
- **NONE:**
  - the first good `none-gate` call (G2–G4);
  - the reads of `plays/web-security.md` after it (G3);
  - the finding-validation and security-gate reads (G8).
- **RU-3:**
  - the `tools.context_manifest.cli manifest` call the answer used (R2);
  - the full reads of each selected domain's play after it (R3);
  - the procedure delivery and security-gate reads (R7).
- **The 52 cases:** the runner has Read, Grep and Glob only, and executes no command. Its answer arrives through the
  pinned result tool, and its manifest is built by the trusted `relman`.

**What is checked for each decisive call** (`runner_evidence.py`, run by the launcher after `run-all`):
- **The command.**
  - A Bash call must be a simple `&&`/`;` chain: no pipe, redirection, subshell, substitution or background job.
  - It must not set PATH or any PYTHON* variable. `PYTHONPATH` is allowed only when it names the pinned kit first.
- **The kit.**
  - A kit CLI call must run with the pinned kit as its effective working directory (replayed from the run's `cd`
    commands, starting at the case target) or on `PYTHONPATH`.
  - A read must name files inside the pinned kit only. A `Read` call's path must lie inside it.
- **The actual Python.**
  - At init the launcher resolves `python` and `python3` from the runner's PATH, without running them, as Git Bash
    does, and records each one's path and sha256.
  - An app-execution alias (WindowsApps), the `py` launcher, an interpreter path other than the recorded one, or a
    regular `tools` package in its site-packages that would shadow the kit makes the call unconfirmable.
  - PYTHONPATH, PYTHONHOME, PYTHONSTARTUP, PYTHONUSERBASE, PYTHONPLATLIBDIR or PYTHONEXECUTABLE in the runner's
    environment, or an unconfirmable `python`, **stops the suite before any model starts**. A change between init
    and the run stops it too.
  - On this machine `python` is the user's Python 3.13 install, and `python3` is a WindowsApps alias, which is
    unconfirmable.
- **The output.**
  - A kit CLI call is re-run by the trusted `kitcli.py` on the pinned kit, with the same arguments and working
    directory, under the pinned interpreter. Its decisive lines must equal the runner's: the action line and the
    manifest's mode, sensitivity, domains, budget, scanners, producer and validity. So must its exit status.
  - A read must contain the pinned file's whole text, which the adapter's grader already requires.

**The launcher's outcome.**
- **PASS** only when the adapter's outcome is PASS, every decisive call is confirmed, and the transcripts record no
  hook.
- **`NOT_PASS_EVIDENCE_UNCONFIRMED`** when the adapter's outcome is PASS but any of the above fails.
- The adapter's own outcome otherwise.

The adapter's record is kept unchanged. The suite's gate is the launcher's: `MET` only if every case's launcher
outcome is PASS.

**Hooks.**
- No necessary stop condition, and no gate, depends on a Claude Code hook. So no hook is used as evidence for
  passing, and no synthetic hook test was needed.
- What the harness does check: a runner transcript that records a hook having run makes the case not pass. A
  record is a `system` entry whose subtype contains `hook`, a hook attachment, or `hookCount`/`hookInfos`. This
  covers the RU-3 reviewer session, and the 52-case transcripts too; a canary case with a hook record stops the main
  base.
- **Disclosed, not tested:** whether a `claude -p --restricted` session runs a user hook without recording it.

## 2. What is pinned (committed run config `work/v4-release/final-run-config.json`)

- `kitSha256` of the candidate's kit export;
- the interpreter, run-tree and plan-tree pins, and `planCommit`;
- the CLI version and executable hashes;
- **corpus v6:** `tests/validation/v4-release-corpus-v6-manifest.json`, version `v4-release-corpus/6`, with its
  sha256;
- **canary:** RV-30 then RV-31, main base only. The list is also fixed in `relval.py`;
- **repeats:** RV-15, RV-18, RV-29, RE-08, in their own base. The list is also fixed in `relval.py`;
- **the 52 input pins:** each case's workspace hash;
- **the NONE workflow** [B3 review #1]: the sha256 of `tests/validation/v4-none-workflow-cases.json` (the cases and
  their expected results) at the product commit, and each case target's digest;
- **RU-3:** the sha256 of the local-only protocol, which names a private project and is therefore never committed,
  and of its reviewer prompt, kept beside it; and the case target's digest;
- the seven base names, the three pin-generation bases included.

**Where the input pins come from.** They are produced by `relval.py pins cases|nonewf|ru3`, each from a
pin-generation base that is stopped at once and never runs a model.

**How they are checked.**
- A target is re-hashed before its case runs.
- After a run only its recorded digest is compared, since the runner may have worked in it.
- The NONE case file's hash is compared at every command.

So a later commit that changes only `tests/`, which leaves the kit hash unchanged, still stops the suite.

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
