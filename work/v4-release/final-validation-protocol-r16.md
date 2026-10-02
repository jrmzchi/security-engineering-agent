# V4 final validation — pre-registered protocol, revision 16 (2026-10-02)

This revision validates the V4 final candidate (`v4-final-rc`, after B1 and B2). It is product-completion work, not a
re-run of the Batch 2.5, 5 or 6 benefit measurements. It is written and committed **before any model run** of this
revision.

**Revision 15 stays as recorded.** It stopped at its fix-only re-review with an unresolved Major
(`work/v4-release/v4-final-b3-stop.md`, `23700c1`). That stop is not reinterpreted. Revision 16 is a new candidate
revision of the validation package, a change of verification method under a new bounded cycle (user decision,
2026-10-02):
- one independent review;
- at most one fix round;
- one fix-only re-review.

If a Blocker or Major remains, the revision stops with its root cause. The cycle is not extended with special cases
for command strings.

**What revision 16 changes against revision 15:**
- §1a: decisive gate and manifest outputs. These now count only through trusted re-computation of the complete
  output and exit status, from one supported call form.
- §1a: the interpreter's identity. It is no longer inferred from the runner's environment.
- §1: the plan tree. It is now bound to `planCommit` mechanically.
- Smaller changes:
  - the launcher's own `launcher-summary.json`;
  - new state and base names;
  - run config version `v4-final-run-config/2`.

**User decisions this protocol follows (2026-10-01 and 2026-10-02):**
- four batches, B1–B4;
- each batch gets one independent review, at most one fix round and one fix-only re-review;
- an unresolved Blocker or Major stops the candidate;
- every failure record is kept;
- a new candidate is made only after its root cause is found, and the same case is never re-run without end;
- PR #1 stays a draft, and `master` is not merged;
- before a remote update, the ref is checked, and the push is never forced. The release branch and the PR are not
  updated unless B4 passes in full.

## 1. The closed execution tree

> **The trusted validation implementation** is the launcher, the adapters, `relman`, the result tool, the channel
> library, and every subprocess the harness starts. All of its code, and every source it imports from, lies in a tree
> whose files are pinned by hash. This is checked mechanically by every command before any model starts. **Every
> input a model run sees** is pinned by the committed config in the same way: the case definitions, the expected
> results and the workspace contents.
>
> **The commands a runner agent executes itself are the behaviour under test.** The closure does not claim to fix
> them. Where such a command's output decides PASS or FAIL, §1a states what makes it count. **A decisive output that
> cannot be confirmed means the run does not pass.**

The rule is implemented in `work/v4-release/relval/`:

| Tree | Content | Source | Pinned as |
|---|---|---|---|
| interpreter | embedded CPython 3.13.15 with its `python313._pth`: isolated mode, no `site`, no user site, no `.pth` files; PYTHONPATH and the current directory are ignored | a local directory | `sys.version`, plus every file of the directory by raw sha256, standard-library zip included |
| `<R>/run` | `caseval.py`, `caseresult.py`, `nonewf.py`, `realuse5.py` (all **unchanged** from revision 13), `relman.py`, `relval.py`, `closure.py`, `kitcli.py`, `runner_evidence.py`, and two local-only RU-3 files | `git show <product commit>:work/v4-release/relval/…`; the local files from a local directory | the exact file list, LF-normalised sha256. Every committed file must also equal its copy **in the commit that holds the run config**, checked by every command |
| `<R>/plan` | the top-level modules of `tools/{batch25_measurement, batch5_measurement, context_manifest, feedback_store}`, tests excluded, and `tools/secret_heuristic.py` | `git archive` of `planCommit` | the exact file list, LF-normalised sha256. **[Revision 16]** The pins must equal, item by item, the expected file list and contents taken from `planCommit` in `RELVAL_PLANNING_REPO`, checked by every command before any model |
| `<base>/kit` | the product kit | `git archive` of the product commit (the existing export function) | `kitSha256`, re-checked at every command and by relman and kitcli before every import |

**Why only these trees can run.**
- The interpreter's `sys.path` is its standard-library zip and its own directory, plus the trees a process inserts.
- Each of those directories must hold exactly its pinned files. Stray `sitecustomize.py`, `tools/` and `.pth` files
  are caught as unpinned files.
- Every Python subprocess the harness starts uses `sys.executable`, so it runs under the same interpreter. This
  includes relman, kitcli, and the result-tool server that the CLI starts from the MCP configuration.

**Checked by every command, in this order, before any adapter is imported:**
- `RELVAL_PRODUCT_COMMIT` is resolved once to a full sha, and the adapters receive that sha;
- the run config's shape and lists;
- the interpreter;
- both trees, and that the run root holds nothing but `run/` and `plan/`;
- that every base is a plain directory: not a link, not a junction, and with no name that shadows an importable
  module;
- the run tree's committed files against their copies at the product commit;
- **the plan pins against `planCommit`**:
  - `planCommit` must be a commit of `RELVAL_PLANNING_REPO`;
  - the file list derived from it (the packages' top-level `.py` files and `tools/secret_heuristic.py`) must equal
    the pinned list;
  - every file's LF-normalised sha256 must equal its pin;
  - so, through the tree check, does the on-disk plan tree;
- that `RELVAL_PLAN_REPO` is this run's own `<R>/plan`;
- any adapter variable the shell sets to something other than the config's value.

**Checked after the adapters are imported:**
- every loaded module came from the run tree, the plan tree or the interpreter;
- the CLI's version, and the hashes of its shim and native executable.

**Then an audit hook limits process starts:**
- **allowed:** git, tar, the pinned CLI, and this interpreter running a `.py` script from the run tree. A bare name
  is resolved in the order the OS start itself uses: on Windows, CreateProcess searches its own directory and the
  system directories before PATH;
- **refused:** `python -c`, `-m`, another script, any other program, and `os.system`, `exec`, `spawn` and
  `startfile`;
- **on Windows, every `_winapi.CreateProcess` call must follow an approved `subprocess` start.** This covers
  multiprocessing's spawn and a direct `_winapi` call, which are refused. This CPython build passes that event's
  arguments garbled, so the hook uses a one-time pass instead;
- code calling the OS directly through ctypes is outside the hook. No pinned code does that.

**relman.py and kitcli.py**
- They import `tools.context_manifest` only from a base's exported kit (`<R>/run/<base>/kit`), never from a working
  tree.
- Before the import they check that they run isolated and that the kit hashes to `RELVAL_KIT_SHA256`, which the
  launcher sets from the config.
- After the import, every module must be from the kit, the run tree or the interpreter.
- kitcli may start no process.

**Bases.**
- A launcher base is created empty, holding only a stopped decoy `state.json`, before any adapter writes into it. A
  direct `caseval.py`, `nonewf.py` or `realuse5.py` run in that base therefore refuses.
- The launcher's own state file is `state-r16.json`.
- **The launcher's gate is written to `launcher-summary.json` in the base.** An adapter's own `summary.json` is not
  the gate.

**Out of scope, disclosed:**
- git, tar and the operating system are trusted tools, not pinned;
- the model service is external;
- the launcher and `closure.py` check themselves against the committed config and the product commit's copies, so a
  deliberately altered launcher could skip its own checks. Their integrity rests on running the copy built from git
  objects (`build_tree.py`);
- no lock: the commands are run one at a time;
- **the runner's tool environment in RU-3 and NONE:**
  - Both runners have Bash. What they run is behaviour under test, outside the closure.
  - **Its interpreter is not identified at all:** it is neither inferred from PATH nor recorded as a fact (§1a).
  - The 52-case runner has Read, Grep and Glob only, and no shell.
- **hooks:** see §1a.

## 1a. Runner command evidence (user decisions, 2026-10-01 and 2026-10-02)

**Which calls are decisive.** These are the calls the pinned adapter's own grader relies on, found with its own
functions:
- **NONE:**
  - the first good `none-gate` call (G2–G4);
  - the deliveries of `plays/web-security.md` after it (G3);
  - the finding-validation and security-gate deliveries (G8).
- **RU-3:**
  - the `tools.context_manifest.cli manifest` call the answer used (R2);
  - the deliveries of each selected domain's play after it (R3);
  - the procedure and security-gate deliveries (R7).
- **The 52 cases:** the runner has no shell and executes no command. Its answer arrives through the pinned result
  tool, and its manifest is built by the trusted `relman`.

**Decisive gate and manifest outputs (G2–G4, R2): trusted re-computation, nothing else.** Such an output counts
only when all four of these hold:
1. **The supported call form.** It is the one form the stored transcripts of the NONE workflow (revision 11) and of
   RU-3 (revisions 12 and 13) used for these outputs. An earlier RU-1 run used a `python -c "subprocess.run(...)"`
   wrapper, which is not supported:

   `cd "<KIT>" && python -m tools.context_manifest.cli <none-gate|manifest> <args>`

   - `;` is allowed in place of `&&`.
   - The shell may already be in `<KIT>` from an earlier `cd`. The directory is replayed from the run's own `cd`
     calls, starting at the case target.
   - The interpreter token is `python` or `python3`, with optional `-B` or `-u`.
   - No environment assignment, pipe, redirection, subshell, variable, glob, leading tilde, or any program other than
     `cd` may appear.
   - A `python -c` wrapper is **not** a supported form. It never satisfies these checks, and neither does a call
     that merely names a kit path or reads a kit file.
2. **The effective working directory is the pinned kit.**
3. **The inputs are the case's pinned inputs** [revision 16 review #1].
   - `--root` must resolve to the case's pinned target. Without `--root`, the default `.` is the kit, so the input
     is not the target.
   - The file arguments must resolve to **exactly the case's changed file** (`change.file`), no more and no fewer.
   - A genuine output for a decoy input therefore never counts: a copy of the file outside the target, another file
     inside it, or extra files.
   - Any `#` in the command makes it unconfirmable, because bash and the parser need not agree on where a comment
     starts.
   - **Interpretation, to be confirmed by the user:** "the pinned input" is taken as the case's changed file, not
     any file of the pinned target. This is the stricter reading: it can only turn a pass into unconfirmed.
4. **The arguments can be reproduced exactly.**
   - Git Bash's conversion of drive paths for native programs is applied: `/c/x` becomes `C:/x`, also after `=`.
   - Any other absolute POSIX path cannot be reproduced, so it is unconfirmable.
5. **The trusted `kitcli.py` produces the identical result.** It runs on the pinned interpreter and the pinned kit,
   with those arguments in that directory, against the case's pinned target:
   - the **complete output** must equal the runner's, compared after line-ending and trailing-space normalisation.
     So the action line and every manifest field are compared, validity included;
   - the **exact exit status** must equal it as well. The transcript records it as `Exit code N` on an error
     result; a success result carries no exit-code line and is exit 0;
   - a result that is truncated, or an error result without an exit status (for example a denied permission), is
     unconfirmed.

**Decisive deliveries** (G3, G8, R3, R7: the whole text of a pinned play or procedure). The adapter's grader already
requires that the output hold the pinned file's whole text. In addition:
- a `Read` must lie inside the pinned kit;
- a Bash delivery must be one interpreter call (after `cd` only), of the `python -c <code>` or kit-script form, that
  names only files inside the pinned kit.

For G3 and R3 the delivery must come after the decisive gate or manifest call. A confirmed delivery before it cannot
stand in for one after it.

**The interpreter's identity.** No check depends on it: the re-computation decides the value whichever interpreter
the runner used. So it is not a criterion, and nothing infers it from PATH or the environment. No method of
obtaining the runtime `sys.executable` is registered, because none is needed. If a later criterion needed it, it
would have to be registered before any run, and would be unconfirmed when not obtained.

**The launcher's outcome.**
- **PASS** only when the adapter's outcome is PASS, every decisive call is confirmed, and the transcripts record no
  hook.
- **`NOT_PASS_EVIDENCE_UNCONFIRMED`** when the adapter's outcome is PASS but any of the above fails.
- The adapter's own outcome otherwise.

The adapter's record is kept unchanged. The suite's gate is the launcher's (`launcher-summary.json`): `MET` only if
every case's launcher outcome is PASS.

**Hooks.**
- No necessary stop condition, and no gate, depends on a Claude Code hook. So none is used as evidence for passing,
  and no synthetic hook test is needed.
- The harness checks that no runner transcript records a hook having run. A record is a `system` entry whose
  subtype contains `hook`, a hook attachment, or `hookCount`/`hookInfos`. This covers the RU-3 reviewer session and
  the 52-case transcripts. A recorded hook makes the case not pass; in a canary case, it stops the main base.
- **Disclosed, not tested:** whether a `claude -p --restricted` session runs a user hook without recording it.

## 2. What is pinned (committed run config `work/v4-release/final-run-config.json`, version `v4-final-run-config/2`)

- `kitSha256` of the candidate's kit export;
- the interpreter, run-tree and plan-tree pins, and `planCommit`;
- the CLI version and executable hashes;
- **corpus v6:** `tests/validation/v4-release-corpus-v6-manifest.json`, version `v4-release-corpus/6`, with its
  sha256;
- **canary:** RV-30 then RV-31, main base only. The list is also fixed in `relval.py`;
- **repeats:** RV-15, RV-18, RV-29, RE-08, in their own base. The list is also fixed in `relval.py`;
- **the 52 input pins:** each case's workspace hash;
- **the NONE workflow:** the sha256 of `tests/validation/v4-none-workflow-cases.json` (the cases and their expected
  results) at the product commit, and each case target's digest;
- **RU-3:**
  - the sha256 of the local-only protocol, which names a private project and is therefore never committed;
  - the sha256 of its reviewer prompt, kept beside it;
  - the case target's digest;
- the seven base names: `final16`, `repeat16`, `realuse16`, `nonewf16`, and the pin-generation bases `pins16`,
  `pins16n` and `pins16r`.

**Where the input pins come from.** They are produced by `relval.py pins cases|nonewf|ru3`, each from a
pin-generation base that is stopped at once and never runs a model. **This happens only after this revision's
review cycle passes.**

**How they are checked.**
- A target is re-hashed before its case runs.
- After a run only its recorded digest is compared.
- The NONE case file's hash is compared at every command.

A missing, partial, reordered or different list, a missing pin, or a hash mismatch stops the launcher **before a
model is started**.

## 3. B4: the validation of this one candidate kit

Unchanged from revision 15 §3.

**Order.** The steps that could change the product run first:
1. the deterministic product gates;
2. the independent security review;
3. Jev, with the existing credential, passed only in the Jev child process's environment;
4. Evidence Reuse;
5. the enterprise-identity checks.

**Then the model runs, on the unchanged kit:**
1. RU-3;
2. the NONE workflow;
3. the canary;
4. the 52 cases;
5. the repeats.

**Result rule.** The release gate is MET only if every step holds. A valid FAILED is never re-run or re-graded, and
its record is kept. Not claimed: stability, token savings, or any benefit of Jev or Evidence Reuse. "Experimental"
never replaces validation.

## 4. Publication (only if B4 passes in full)

1. Check the remote refs. Then fast-forward `v4-release`, and bring the PR integration branch up to it, without
   force.
2. PR #1 stays a draft. Nothing is merged into `master`, and no tag is pushed.
