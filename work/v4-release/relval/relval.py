"""V4 final validation launcher (revision 22). It runs the pinned adapters caseval.py and caseresult.py UNCHANGED, and
nonewf.py and realuse5.py with revision 18's content evidence (decisive outputs and deliveries are found and judged
by what the runner's tools returned, never by the shell command).
Rules: work/v4-release/final-validation-protocol-r22.md, which inherits revision 18's §1 and §6
(work/v4-release/final-validation-protocol-r18.md). Revision 20 changed nonewf.py's runner prompt (the TARGET rule)
and added the permission step: the `perm` suite runs the pre-registered permission cases through caseval.py
unchanged, with permval.py's plan and grader. Revision 21 changed the run names, the permission case file, and the
canary: a valid FAILED on RV-30 no longer skips RV-31 (cmd "canary" below).
[Revision 22] The run names and the permission case file change. A case whose content the user reviews (NW-2, PC-01,
PC-02) has the launcher outcome PRECHECK_MET_PENDING_REVIEW when its mechanical pre-check is met and its evidence is
confirmed, and a base holding one has that gate, never MET. Every command runs one suite only: no command crosses
the review pause between the permission step and the canary (protocol §5); that pause is procedural, not enforced
here.

**Closure of the trusted validation implementation (revision 15, closing revision 14's Major).** All
non-standard-library Python code that the harness runs lies in hashed trees, checked by every command before any
model starts (see closure.py). The trees are:
- the pinned, isolated embedded interpreter;
- the run tree `<R>/run`: these adapters, closure.py, kitcli.py, runner_evidence.py and two local-only RU-3 files.
  Its committed files must equal the copies in the commit that holds the run config;
- the channel-library tree `<R>/plan`. [Revision 16] It must equal, file by file, the expected list and contents taken
  from `planCommit` in RELVAL_PLANNING_REPO;
- each base's exported kit, the only source of product code. relman.py imports from it, never from a working tree.

The launcher process then checks that every module it loaded came from those trees. An audit hook allows only git,
tar, the pinned CLI, and this interpreter running a run-tree script to start.

**Runner commands are behaviour under test** (user decisions, 2026-10-01, 2026-10-02 and 2026-10-08).
- [Revision 18] Content evidence only (runner_evidence.py). A decisive gate or manifest output (NONE G2-G4, RU-3 R2)
  counts when the trusted kitcli.py, re-run on the pinned kit, the case's pinned target and exactly its changed file
  with the options of the output's own `input:` line, gives exactly the same complete output and exit status. A
  decisive delivery counts when one tool output holds the whole pinned text at the required point. The shell
  command's form is never a criterion.
- Execution evidence (that a CLI process ran) is not established by anything here, and is never claimed.
- The interpreter's identity is not a criterion, and it is never inferred from the environment.
- The launcher's outcome is PASS only if every decisive output and delivery is confirmed and no hook is recorded.

**Everything that defines a run comes from the committed run config** `work/v4-release/final-run-config.json`, read
with `git show <commit>:<path>` (RELVAL_PRODUCT_COMMIT, resolved once to a full sha and passed on to the adapters).
This covers:
- the kit, interpreter, run-tree and plan-tree pins, the CLI version and executable hashes;
- the corpus manifest, version and hash;
- the role bases and lists;
- **every input a model run sees** [B3 review #1]: the 52 case workspaces, and the NONE-workflow case file and case
  targets, and the RU-3 case targets; [revision 20] the permission case file and its two case workspaces.

The required lists are also fixed in this file:
- REQUIRED_CANARY = RV-30, RV-31, in that order;
- REQUIRED_REPEAT = RV-15, RV-18, RV-29, RE-08.

The shell only locates things (RELVAL_*). Any adapter variable already set in the shell to another value stops the
launcher.

**Bases.**
- A base must not exist before init.
- The launcher first writes a stopped decoy `state.json` into it, so a direct `caseval.py`, `nonewf.py` or
  `realuse5.py` run in a launcher base refuses (revision 14's Minor). The launcher's own state file is
  `state-r22.json`.
- The launcher writes its own gate to `launcher-summary.json` in the base. An adapter's own `summary.json` is not
  the gate.
- Every later command repeats every check, plus the kit and input pins.

Usage, with the pinned embedded interpreter:
  python.exe -B <R>/run/relval.py verify
  python.exe -B <R>/run/relval.py pins (cases|nonewf|ru3|perm) <draft-config.json> <out.json>
  python.exe -B <R>/run/relval.py cases (init|canary|run-all|summary) <main|repeat>
  python.exe -B <R>/run/relval.py ru3 (init|run-all|summary)
  python.exe -B <R>/run/relval.py nonewf (init|run-all|summary)
  python.exe -B <R>/run/relval.py perm (init|run-all|summary)
"""
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import closure  # noqa: E402
import permval  # noqa: E402
import runner_evidence as RE  # noqa: E402

CONFIG_PATH = "work/v4-release/final-run-config.json"
CONFIG_VERSION = "v4-final-run-config/8"
CORPUS_VERSION = "v4-release-corpus/6"
REQUIRED_CANARY = ["RV-30", "RV-31"]
REQUIRED_REPEAT = ["RV-15", "RV-18", "RV-29", "RE-08"]
PERM_CASES = "tests/validation/v4-r22-permission-cases.json"   # [revision 22] the permission step's case file
PERM_IDS = permval.REQUIRED_IDS
UNSAFE_REPLACEABLE = ("RV-29", "RV-30")              # corpus v6: RV-30 joins RV-29 (revision 14)
RUN_FILES = ("caseval.py", "caseresult.py", "relman.py", "relval.py", "closure.py", "kitcli.py", "runner_evidence.py",
             "nonewf.py", "realuse5.py", "permval.py", "realuse5-protocol.json", "realuse5-r5-review-prompt.md")
LOCAL_ONLY = ("realuse5-protocol.json", "realuse5-r5-review-prompt.md")
COMMITTED_DIR = "work/v4-release/relval"
PLAN_PACKAGES = ("batch25_measurement", "batch5_measurement", "context_manifest", "feedback_store")
PLAN_MODULES = ("tools/secret_heuristic.py",)        # top-level modules the packages import (`from .. import`)
FORBIDDEN_ENV = ("CASEVAL_BASE", "CASEVAL_CORPUS_MANIFEST", "CASEVAL_CORPUS_VERSION", "CASEVAL_ONLY", "CASEVAL_CANARY",
                 "CASEVAL_INPUT_PINS", "CASEVAL_INPUT_PINS_SHA256", "RELVAL_KIT_SHA256", "NONEWF_BASE",
                 "NONEWF_KIT_SHA256", "REALUSE_BASE", "REALUSE_PROTOCOL_SHA256", "REALUSE_REVIEW_PROMPT_SHA256")
LOCATORS = ("RELVAL_RELEASE_REPO", "RELVAL_PRODUCT_COMMIT", "RELVAL_PLAN_REPO", "RELVAL_PLANNING_REPO", "RELVAL_SESSION_ID",
            "RELVAL_SESSION_CWD")
STATE_FILE = "state-r22.json"
LAUNCHER_SUMMARY = "launcher-summary.json"
PINS_BASES = {"cases": "pins22", "nonewf": "pins22n", "ru3": "pins22r", "perm": "pins22p"}
N_BASES = 9                                          # the four pin bases, main, repeat, ru3, nonewf, perm
DECOY = {"stopped": "launcher base: only relval.py may run it", "plan": [], "cases": {}}
_HEX = set("0123456789abcdef")
_BASE_NAME = re.compile(r"[A-Za-z0-9_-]+")
# a base directory lives on the run tree's sys.path entry, so it must never shadow an importable name
_RESERVED_NAMES = {f.rsplit(".", 1)[0].lower() for f in RUN_FILES} | {"tools", "run", "plan", "kit"}


def _is_sha(v):
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX


def _pins_ok(d, n=None):
    return isinstance(d, dict) and bool(d) and all(isinstance(k, str) and _is_sha(v) for k, v in d.items()) \
        and (n is None or len(d) == n)


def bases(cfg):
    """Every base name the run config defines, pin-generation bases included (the only directories allowed inside
    the run tree)."""
    out = list(PINS_BASES.values())
    for r in (cfg.get("roles") or {}).values():
        if isinstance(r, dict):
            out.append(r.get("base"))
    for k in ("ru3", "nonewf", "perm"):
        if isinstance(cfg.get(k), dict):
            out.append(cfg[k].get("base"))
    return [b for b in out if isinstance(b, str)]


def config_problems(cfg, need_pins=True):
    """[] if `cfg` is a complete revision-16 run config whose lists are exactly the required ones; else the problems.
    `need_pins=False` is the draft before the pin-generation bases ran: every input pin may then be absent."""
    if not isinstance(cfg, dict):
        return ["config is not an object"]
    out = []
    if cfg.get("version") != CONFIG_VERSION:
        out.append("config version")
    if not _is_sha(cfg.get("kitSha256")):
        out.append("kitSha256")
    i = cfg.get("interpreter") if isinstance(cfg.get("interpreter"), dict) else {}
    if not isinstance(i.get("version"), str) or not i["version"].startswith("3.13.") or not _pins_ok(i.get("files")) \
            or closure.STDLIB_ZIP not in i["files"]:
        out.append("interpreter pin")
    t = cfg.get("tree") if isinstance(cfg.get("tree"), dict) else {}
    if not _pins_ok(t.get("run")) or sorted(t["run"]) != sorted(RUN_FILES):
        out.append(f"run tree must pin exactly {list(RUN_FILES)}")
    plan = t.get("plan")
    pkg_files = [k for k in plan if k not in PLAN_MODULES] if isinstance(plan, dict) else []
    if not _pins_ok(plan) or not all(re.fullmatch(r"tools/(%s)/[A-Za-z0-9_]+\.py" % "|".join(PLAN_PACKAGES), k)
                                     for k in pkg_files) \
            or set(PLAN_PACKAGES) != {k.split("/")[1] for k in pkg_files} \
            or not set(PLAN_MODULES) <= set(plan):
        out.append("plan tree must pin the top-level modules of exactly the channel packages, and "
                   f"{list(PLAN_MODULES)}")
    if not isinstance(t.get("planCommit"), str) or not re.fullmatch(r"[0-9a-f]{40}", t.get("planCommit") or ""):
        out.append("planCommit")
    c = cfg.get("cli") if isinstance(cfg.get("cli"), dict) else {}
    if not isinstance(c.get("version"), str) or not c["version"].strip() or not _pins_ok(c.get("executables")):
        out.append("cli version or executable hashes")
    co = cfg.get("corpus") if isinstance(cfg.get("corpus"), dict) else {}
    if co.get("version") != CORPUS_VERSION or not isinstance(co.get("manifest"), str) or not co["manifest"] \
            or not _is_sha(co.get("sha256")):
        out.append("corpus manifest, version or hash")
    roles = cfg.get("roles") if isinstance(cfg.get("roles"), dict) else {}
    main, rep = roles.get("main"), roles.get("repeat")
    if sorted(roles) != ["main", "repeat"] or not isinstance(main, dict) or not isinstance(rep, dict):
        out.append("roles must be exactly main and repeat")
    else:
        if main.get("canary") != REQUIRED_CANARY:
            out.append(f"main canary must be exactly {REQUIRED_CANARY}")
        if main.get("only") not in (None, []):
            out.append("main base must run the whole plan")
        if rep.get("only") != REQUIRED_REPEAT:
            out.append(f"repeat cases must be exactly {REQUIRED_REPEAT}")
        if rep.get("canary") not in (None, []):
            out.append("repeat base has no canary")
    ru3, nwf = cfg.get("ru3"), cfg.get("nonewf")
    if not isinstance(ru3, dict) or not _is_sha(ru3.get("protocolSha256")) or not _is_sha(ru3.get("reviewPromptSha256")):
        out.append("ru3 pins")
    if not isinstance(nwf, dict):
        out.append("nonewf section")
    perm = cfg.get("perm")
    if not isinstance(perm, dict) or perm.get("cases") != PERM_CASES or not _is_sha(perm.get("casesSha256")):
        out.append(f"perm section must name {PERM_CASES} and pin its hash")
    names = bases(cfg)
    if len(names) != N_BASES or len({n.lower() for n in names}) != N_BASES \
            or not all(_BASE_NAME.fullmatch(b) for b in names) or any(b.lower() in _RESERVED_NAMES for b in names):
        out.append("bases must be distinct simple names that shadow no importable name")
    if need_pins:
        pins = cfg.get("inputPins")
        if not _pins_ok(pins, 52):
            out.append("inputPins must hold 52 input hashes")
        elif not set(REQUIRED_CANARY + REQUIRED_REPEAT) <= set(pins):
            out.append("inputPins lack a canary or repeat case")
        if not isinstance(nwf, dict) or not _is_sha(nwf.get("casesSha256")) or not _pins_ok(nwf.get("targetDigests")):
            out.append("nonewf casesSha256 and targetDigests")
        if not isinstance(ru3, dict) or not _pins_ok(ru3.get("targetDigests")):
            out.append("ru3 targetDigests")
        if not isinstance(perm, dict) or not _pins_ok(perm.get("inputPins")) \
                or sorted(perm["inputPins"]) != sorted(PERM_IDS):
            out.append(f"perm inputPins must hold exactly {PERM_IDS}")
    return out


def cli_executables():
    """{name: path} of the CLI the adapters start: the file `shutil.which('claude')` finds, plus the npm package's
    native executable when that file is the npm shim."""
    found = shutil.which("claude")
    if not found:
        return {}
    out = {"which": found}
    native = os.path.join(os.path.dirname(found), "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe")
    if os.path.isfile(native):
        out["native"] = native
    return out


def cli_problems(cfg, version_of):
    out = []
    exes = cli_executables()
    pins = cfg["cli"]["executables"]
    if sorted(exes) != sorted(pins):
        out.append("CLI executables differ from the pinned set")
    else:
        for k, p in exes.items():
            if closure.file_sha(p, binary=True) != pins[k]:
                out.append(f"CLI {k} executable differs from its pin")
    if version_of(exes.get("which") or "claude") != cfg["cli"]["version"]:
        out.append("the CLI version differs from its pin")
    return out


def _git(repo, *args):
    p = subprocess.run(["git", "-C", repo, "--no-optional-locks", *args], capture_output=True)
    return p.returncode, p.stdout


def resolve_commit(repo, commit):
    rc, out = _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}")
    if rc != 0:
        raise SystemExit("STOP: RELVAL_PRODUCT_COMMIT does not name a commit")
    return out.decode("ascii").strip()


def committed_run_problems(cfg, repo, commit):
    """[B3 review, open point B] The run tree's committed files must equal their copies in the commit that holds the
    run config, so the code that runs is the code that was reviewed and committed."""
    out = []
    for name in RUN_FILES:
        if name in LOCAL_ONLY:
            continue
        rc, raw = _git(repo, "show", f"{commit}:{COMMITTED_DIR}/{name}")
        if rc != 0:
            out.append(f"{name} is not committed at the product commit")
        elif closure.sha_bytes(raw) != cfg["tree"]["run"][name]:
            out.append(f"run-tree pin of {name} differs from the product commit's copy")
    return out


def plan_binding_problems(cfg, planning_repo):
    """[Revision 16, user decision 2026-10-02] The plan tree is bound to `planCommit` mechanically. The expected file
    list (the top-level modules of the channel packages, and PLAN_MODULES) and every file's content are taken from
    that commit in the planning repository. They must equal the config's plan pins item by item; the on-disk plan
    tree is compared with the same pins by static_problems. Anything else stops before any model starts."""
    commit = cfg["tree"]["planCommit"]
    rc, full = _git(planning_repo, "rev-parse", "--verify", f"{commit}^{{commit}}")
    if rc != 0 or full.decode("ascii", "replace").strip() != commit:
        return [f"planCommit {commit[:12]} is not a commit of RELVAL_PLANNING_REPO"]
    rc, raw = _git(planning_repo, "ls-tree", "-r", "-z", "--name-only", commit, "--",
                   *[f"tools/{p}/" for p in PLAN_PACKAGES], *PLAN_MODULES)
    if rc != 0:
        return ["the plan file list cannot be read from planCommit"]
    pattern = re.compile(r"tools/(%s)/[^/]+\.py" % "|".join(PLAN_PACKAGES))
    expected = sorted(n for n in raw.decode("utf-8").split("\0") if n and (n in PLAN_MODULES or pattern.fullmatch(n)))
    pinned = sorted(cfg["tree"]["plan"])
    out = []
    if expected != pinned:
        missing, extra = sorted(set(expected) - set(pinned)), sorted(set(pinned) - set(expected))
        out.append(f"plan pins differ from planCommit's file list (missing {missing[:3]}, extra {extra[:3]})")
    for path in sorted(set(expected) & set(pinned)):
        rc, blob = _git(planning_repo, "show", f"{commit}:{path}")
        if rc != 0:
            out.append(f"{path} cannot be read from planCommit")
        elif closure.sha_bytes(blob) != cfg["tree"]["plan"][path]:
            out.append(f"plan pin of {path} differs from planCommit's content")
    return out


def static_problems(cfg, env):
    """Everything checked before any adapter or channel-library module is imported."""
    out = closure.interpreter_problems(cfg["interpreter"])
    root = os.path.dirname(HERE)
    if os.path.basename(HERE) != "run":
        out.append("the launcher must run from <R>/run")
    plan = os.path.join(root, "plan")
    if os.path.normcase(os.path.realpath(env.get("RELVAL_PLAN_REPO") or "")) != os.path.normcase(os.path.realpath(plan)):
        out.append("RELVAL_PLAN_REPO must be this run's own plan tree <R>/plan")
    out += closure.tree_problems("run tree", HERE, cfg["tree"]["run"], skip_dirs=tuple(bases(cfg)))
    for b in bases(cfg):
        p = os.path.join(HERE, b)
        if os.path.lexists(p) and (os.path.islink(p) or closure.is_junction(p) or not os.path.isdir(p)):
            out.append(f"base {b} is not a plain directory")
    out += closure.tree_problems("plan tree", plan, cfg["tree"]["plan"])
    extra = sorted(set(os.listdir(root)) - {"run", "plan"}) if os.path.isdir(root) else []
    if extra:
        out.append(f"run root holds unexpected entries {extra[:5]}")
    return out


def env_conflicts(env, wanted):
    return [n for n in FORBIDDEN_ENV if (env.get(n) or "").strip() and env[n].strip() != (wanted.get(n) or "")]


def wanted_env(cfg, suite, role, pins_for=None):
    w = {"RELVAL_KIT_SHA256": cfg["kitSha256"]}
    kind = pins_for or suite
    base = PINS_BASES[kind] if pins_for else None
    if kind in ("cases", "perm"):
        w.update(CASEVAL_BASE=base or (cfg["perm"]["base"] if kind == "perm" else cfg["roles"][role]["base"]),
                 CASEVAL_CORPUS_MANIFEST=cfg["corpus"]["manifest"], CASEVAL_CORPUS_VERSION=cfg["corpus"]["version"])
    elif kind == "ru3":
        w.update(REALUSE_BASE=base or cfg["ru3"]["base"], REALUSE_PROTOCOL_SHA256=cfg["ru3"]["protocolSha256"],
                 REALUSE_REVIEW_PROMPT_SHA256=cfg["ru3"]["reviewPromptSha256"], NONEWF_KIT_SHA256=cfg["kitSha256"])
    elif kind == "nonewf":
        w.update(NONEWF_BASE=base or cfg["nonewf"]["base"], NONEWF_KIT_SHA256=cfg["kitSha256"])
    return w


def pin_problems(state, pins, workspace_sha):
    out = []
    for item in state["plan"]:
        cid = item["caseId"]
        slot = state["cases"].get(item["case"]) or {}
        if cid not in pins:
            out.append(f"{cid}: no input pin")
            continue
        recorded = slot.get("workspaceSha256")
        actual = workspace_sha(slot["targetRoot"]) if slot.get("targetRoot") else None
        if recorded != pins[cid] or actual != pins[cid]:
            out.append(f"{cid}: input hash differs from its pin")
    return out


def workflow_pin_problems(state, sect, digest, *, cases_sha=None):
    """[B3 review #1] NONE / RU-3 inputs: the case file (NONE) and every case target must match the committed
    config. A target is re-hashed while its case has not run yet; after a run the runner may have worked in it, so
    only the recorded digest is compared then."""
    out = []
    if cases_sha is not None and state.get("casesSha256") != cases_sha:
        out.append("the case file differs from its pinned hash")
    pins = sect.get("targetDigests") or {}
    cases = state.get("cases") or {}
    if sorted(cases) != sorted(pins):
        out.append("the cases differ from the pinned case list")
    for cid in sorted(set(cases) & set(pins)):
        slot = cases[cid]
        if slot.get("targetDigest") != pins[cid]:
            out.append(f"{cid}: recorded target differs from its pin")
        elif not slot.get("attempts") and not slot.get("outcome"):
            if not slot.get("target") or digest(slot["target"]) != pins[cid]:
                out.append(f"{cid}: target differs from its pin")
    return out


def base_problems(state, cfg, cfg_sha, suite, role):
    rec = state.get("launcher")
    if not isinstance(rec, dict):
        return ["this base was not initialised by relval.py"]
    out = []
    if rec.get("configSha256") != cfg_sha:
        out.append("run config differs from the one recorded at init")
    if rec.get("suite") != suite or rec.get("role") != role:
        out.append(f"base was initialised for {rec.get('suite')!r}/{rec.get('role')!r}")
    if state.get("kit", {}).get("treeSha256") != cfg["kitSha256"]:
        out.append("the exported kit differs from its pinned tree hash")
    if state.get("cliVersion") != cfg["cli"]["version"]:
        out.append("the CLI version recorded at init differs from its pin")
    if suite == "cases":
        r = cfg["roles"][role]
        if rec.get("canary") != (r.get("canary") or []) or rec.get("only") != (r.get("only") or []):
            out.append("case lists differ from the ones recorded at init")
        if state.get("corpusManifestSha256") != cfg["corpus"]["sha256"]:
            out.append("corpus manifest differs from its pinned hash")
        plan_ids = [i["caseId"] for i in state.get("plan", [])]
        if role == "repeat" and sorted(plan_ids) != sorted(REQUIRED_REPEAT):
            out.append("repeat plan is not exactly the required cases")
        if role == "main" and (len(plan_ids) != 52 or sorted(plan_ids) != sorted(cfg["inputPins"])):
            out.append("main plan is not the whole pinned corpus")
    if suite == "perm":
        if [i["caseId"] for i in state.get("plan", [])] != PERM_IDS:     # the file's own hash: load_perm_cases
            out.append(f"permission plan is not exactly {PERM_IDS}")
        out += permval.anchor_problems(state)
    return out


def canary_block(state, canary):
    """None if run-all may start; else why not (unchanged from revision 14)."""
    by_id = {i["caseId"]: i for i in state["plan"]}
    runs = state.get("launcherRuns") or []
    for cid in canary:
        if cid not in by_id:
            return f"canary case {cid} is not in the plan"
        if (state["cases"].get(by_id[cid]["case"]) or {}).get("outcome") != "PASS":
            return f"canary case {cid} has not passed; run-all does not start"
    if runs[:len(canary)] != [["canary", c, "PASS"] for c in canary]:
        return "the run log does not start with the canary runs; run-all does not start"
    if not any(r[:1] == ["run-all"] for r in runs):
        others = [i["caseId"] for i in state["plan"] if i["caseId"] not in canary
                  and (state["cases"].get(i["case"]) or {}).get("outcome") is not None]
        if others:
            return f"cases {others[:5]} have outcomes from outside this launcher's run-all"
    return None


def load_committed_config(repo, commit):
    rc, raw = _git(repo, "show", f"{commit}:{CONFIG_PATH}")
    if rc != 0:
        raise SystemExit(f"STOP: no run config at {CONFIG_PATH} in the product commit")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup), closure.sha_bytes(raw)
    except (ValueError, UnicodeDecodeError):
        raise SystemExit("STOP: run config malformed")


def _no_dup(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def new_base(path):
    """Create an empty launcher base holding only the stopped decoy state.json."""
    if os.path.lexists(path):
        raise SystemExit(f"STOP: base {os.path.basename(path)} already exists; a launcher base starts empty")
    os.makedirs(path)
    with open(os.path.join(path, "state.json"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(DECOY) + "\n")


def parse_args(argv):
    """(suite, command, role, extra) or SystemExit."""
    if not argv:
        raise SystemExit("STOP: no command")
    if argv[0] == "verify" and len(argv) == 1:
        return "verify", "verify", None, []
    if argv[0] == "pins" and len(argv) == 4 and argv[1] in PINS_BASES:
        return "pins", argv[1], "main" if argv[1] == "cases" else None, argv[2:]
    if argv[0] == "cases" and len(argv) == 3 and argv[1] in ("init", "canary", "run-all", "summary") \
            and argv[2] in ("main", "repeat"):
        if argv[1] == "canary" and argv[2] != "main":
            raise SystemExit("STOP: only the main base has a canary")
        return "cases", argv[1], argv[2], []
    if argv[0] in ("ru3", "nonewf", "perm") and len(argv) == 2 and argv[1] in ("init", "run-all", "summary"):
        return argv[0], argv[1], None, []
    raise SystemExit(f"STOP: unknown command {argv!r}")


def main(argv):
    suite, cmd, role, extra = parse_args(argv)
    for n in LOCATORS:
        if not (os.environ.get(n) or "").strip():
            raise SystemExit(f"STOP: {n} not set")
    repo = os.environ["RELVAL_RELEASE_REPO"]
    commit = resolve_commit(repo, os.environ["RELVAL_PRODUCT_COMMIT"])
    if suite == "pins":
        with open(extra[0], "rb") as fh:
            cfg = json.loads(fh.read().decode("utf-8"), object_pairs_hook=_no_dup)
        cfg_sha = None
        probs = config_problems(cfg, need_pins=False)
    else:
        cfg, cfg_sha = load_committed_config(repo, commit)
        probs = config_problems(cfg)
    if probs:
        raise SystemExit(f"STOP: run config: {probs}")
    probs = static_problems(cfg, os.environ) + committed_run_problems(cfg, repo, commit) \
        + plan_binding_problems(cfg, os.environ["RELVAL_PLANNING_REPO"])
    if probs:
        raise SystemExit(f"STOP: closure: {probs[:8]}")
    workflow = cmd if suite == "pins" else suite
    wanted = wanted_env(cfg, suite, role, pins_for=cmd if suite == "pins" else None)
    conflicts = env_conflicts(os.environ, wanted)
    if conflicts:
        raise SystemExit(f"STOP: the shell sets {conflicts}; the run config decides them")
    os.environ.update(wanted)
    os.environ["RELVAL_PRODUCT_COMMIT"] = commit      # the adapters read it at import: all use the same full sha

    # Only now are the pinned adapters and the channel library imported.
    RU = N = C = None
    if workflow == "ru3":
        import realuse5 as RU  # noqa: E402
        N = RU.N
        if RU.PROTO.get("kitSha256") != cfg["kitSha256"]:
            raise SystemExit("STOP: the RU-3 protocol pins another kit")
        channel = N.cohort3
    elif workflow == "nonewf":
        import nonewf as N  # noqa: E402
        channel = N.cohort3
    else:
        import caseval as C  # noqa: E402
        channel = C.cohort3
        if workflow == "perm":
            permval.install(C, load_perm_cases(cfg, repo, commit))
    plan_root = os.path.join(os.path.dirname(HERE), "plan")
    leaks = closure.module_problems([HERE, plan_root, closure.interpreter_dir()])
    if leaks:
        raise SystemExit(f"STOP: closure: {leaks[:5]}")
    probs = cli_problems(cfg, channel.cli_version)
    if probs:
        raise SystemExit(f"STOP: {probs}")
    closure.install_subprocess_guard(programs={"git": "git", "tar": "tar", **cli_executables()},
                                     python_scripts_root=HERE)
    if suite == "verify":
        print(json.dumps({"verified": True, "productCommit": commit, "configSha256": cfg_sha,
                          "kitSha256": cfg["kitSha256"], "planTree": closure.tree_digest(cfg["tree"]["plan"]),
                          "runTree": closure.tree_digest(cfg["tree"]["run"])}))
        return
    if workflow in ("ru3", "nonewf"):
        run_workflow_suite(workflow, "pins" if suite == "pins" else cmd, cfg, cfg_sha, commit, N, RU, extra)
    elif workflow == "perm":
        run_perm_suite("pins" if suite == "pins" else cmd, cfg, cfg_sha, commit, C, extra)
    else:
        run_cases_suite("pins" if suite == "pins" else cmd, role, cfg, cfg_sha, commit, C, extra)


def load_perm_cases(cfg, repo, commit):
    """[Revision 20] The permission case file at the product commit; its hash must equal the config's pin."""
    rc, raw = _git(repo, "show", f"{commit}:{PERM_CASES}")
    if rc != 0:
        raise SystemExit(f"STOP: no permission case file at {PERM_CASES} in the product commit")
    if closure.sha_bytes(raw) != cfg["perm"]["casesSha256"]:
        raise SystemExit("STOP: the permission case file differs from its pinned hash")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup)
    except (ValueError, UnicodeDecodeError):
        raise SystemExit("STOP: permission case file malformed")


def run_workflow_suite(suite, cmd, cfg, cfg_sha, commit, N, RU, extra):
    N.STATE = os.path.join(N.BASE, STATE_FILE)
    sect = cfg[suite]

    def stop(state, why):
        state["stopped"] = why
        N._save(N.STATE, state)
        raise SystemExit(f"STOP: {why}")

    def verify(state):
        probs = base_problems(state, cfg, cfg_sha, suite, None)
        if closure.kit_tree_sha256(state["kit"]["path"]) != cfg["kitSha256"]:
            probs.append("the base's kit no longer hashes to its pin")
        probs += workflow_pin_problems(state, sect, N.tree_digest,
                                       cases_sha=sect.get("casesSha256") if suite == "nonewf" else None)
        if probs:
            stop(state, f"binding: {probs[:5]}")

    impl = RU if RU is not None else N
    if cmd in ("init", "pins"):
        new_base(N.BASE)
        impl.cmd_init()
        state = N._load(N.STATE)
        state["launcher"] = {"configSha256": cfg_sha, "suite": suite, "role": None, "productCommit": commit}
        if cmd == "pins":
            state["stopped"] = "pin-generation base: never run"
            N._save(N.STATE, state)
            if closure.kit_tree_sha256(state["kit"]["path"]) != cfg["kitSha256"]:
                raise SystemExit("STOP: the exported kit differs from the draft config")
            pins = {"targetDigests": {cid: s["targetDigest"] for cid, s in sorted(state["cases"].items())}}
            if suite == "nonewf":
                pins["casesSha256"] = state["casesSha256"]
            with open(extra[1], "w", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(pins, indent=1, sort_keys=True) + "\n")
            print(json.dumps({"pins": suite, "cases": len(pins["targetDigests"])}))
            return
        N._save(N.STATE, state)
        verify(state)
        print(json.dumps({"verified": True, "suite": suite, "cases": len(state["cases"])}))
        return
    state = N._load(N.STATE)
    if cmd == "summary":                       # [B3 review #4] a stopped base still reports its records
        impl.summary()
        print(json.dumps(write_launcher_summary(N.BASE, launcher_summary(state))))
        return
    if state.get("stopped"):
        raise SystemExit(f"STOP: this run already stopped ({state['stopped']}); it is not resumed")
    verify(state)
    try:
        impl.cmd_run_all()
    finally:
        state = N._load(N.STATE)
        workflow_evidence(suite, state, N, RU)
        N._save(N.STATE, state)
        print(json.dumps(write_launcher_summary(N.BASE, launcher_summary(state))))


def _latest_valid_attempt(N, cid, slot):
    for a in sorted(slot.get("attempts") or [], key=lambda a: a.get("attempt", 0) if isinstance(a, dict) else 0,
                    reverse=True):
        n = a.get("attempt") if isinstance(a, dict) else None
        rd = os.path.join(N.BASE, "records", f"{cid}.{n}")
        if isinstance(a, dict) and a.get("valid") and os.path.isfile(os.path.join(rd, "record.json")):
            return rd
    return None


def workflow_evidence(suite, state, N, RU):
    """[user decision 2026-10-01] The launcher's outcome per case. It is PASS only if the adapter's outcome is PASS,
    every decisive output and delivery is confirmed by content (runner_evidence.verify_case), and the transcript
    records no hook. [Revision 22] The adapter's PRECHECK_MET_PENDING_REVIEW (NW-2) needs the same evidence and stays
    PRECHECK_MET_PENDING_REVIEW: only the user's review decides it."""
    kitcli = os.path.join(HERE, "kitcli.py")
    env = {k: v for k, v in os.environ.items() if k != "TYPESAFE_API_KEY"}
    ev, outcomes = state.setdefault("launcherEvidence", {}), state.setdefault("launcherOutcomes", {})
    for cid, slot in sorted((state.get("cases") or {}).items()):
        outcome = slot.get("outcome")
        if outcome is None:
            continue
        if outcome not in ("PASS", permval.REVIEW_PENDING):
            outcomes[cid] = outcome
            continue
        rd = _latest_valid_attempt(N, cid, slot)
        if rd is None or not os.path.isfile(os.path.join(rd, "transcript.jsonl")):
            ev[cid] = {"confirmed": False, "problems": ["no valid attempt record with its transcript"]}
        else:
            rec = N._load(os.path.join(rd, "record.json"))
            tpath = os.path.join(rd, "transcript.jsonl")
            try:
                evs = N.events(tpath, rec["sessionId"])
                res = RE.verify_case(suite, slot["case"], evs, rec.get("answer"), state["kit"]["path"],
                                     slot["target"], kitcli, sys.executable, env, N, RU)
                hooks = RE.hook_records(tpath)
                review_t = os.path.join(rd, "r5-review-transcript.jsonl")      # RU-3's reviewer session
                if suite == "ru3":
                    hooks += RE.hook_records(review_t) if os.path.isfile(review_t) else 0
            except Exception as exc:  # noqa: BLE001 -- an evidence check that cannot run confirms nothing
                res, hooks = {"confirmed": False, "problems": [f"evidence check failed: {type(exc).__name__}"]}, None
            if hooks:
                res["problems"].append(f"{hooks} hook record(s) in the runner transcript")
            res["confirmed"] = not res["problems"]
            res["hookRecords"] = hooks
            ev[cid] = res
        outcomes[cid] = outcome if ev[cid]["confirmed"] else "NOT_PASS_EVIDENCE_UNCONFIRMED"


def write_launcher_summary(base, summary):
    """The launcher's gate, written beside the adapter's own summary.json (which is not the gate)."""
    with open(os.path.join(base, LAUNCHER_SUMMARY), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    return summary


def launcher_summary(state):
    outcomes = state.get("launcherOutcomes") or {}
    cases = state.get("cases") or {}
    every = dict(outcomes, **{c: outcomes.get(c) for c in cases})        # a case with no outcome is not done
    # [revision 22] a case waiting for the user's review gives PRECHECK_MET_PENDING_REVIEW, never MET
    return {"launcherOutcomes": outcomes, "stopped": state.get("stopped"),
            "gate": permval.gate_of(every, state.get("stopped")) if cases else "NOT_MET"}


def cases_evidence(C, state, case_ids=None):
    """[user decision 2026-10-01] The 52-case runner has no shell, so it runs no command of its own. What is checked
    is that no hook ran in any valid run of the case: its transcript records none, and the transcript is found.
    Returns {caseId: {confirmed, problems, hookRecords}}."""
    out = {}
    rdir = os.path.join(C.BASE, "records")
    for f in sorted(os.listdir(rdir)) if os.path.isdir(rdir) else []:
        rec = C._load(os.path.join(rdir, f))
        cid = rec.get("caseId")
        if not rec.get("valid") or (case_ids is not None and cid not in case_ids):
            continue
        e = out.setdefault(cid, {"confirmed": True, "problems": [], "hookRecords": 0})
        tpath = C.S.find_transcript(rec.get("sessionId"))
        n = RE.hook_records(tpath) if tpath else None
        if n is None:
            e["problems"].append(f"{rec.get('runId')}: transcript not found")
        elif n:
            e["problems"].append(f"{rec.get('runId')}: {n} hook record(s)")
            e["hookRecords"] += n
        e["confirmed"] = not e["problems"]
    return out


def run_cases_suite(cmd, role, cfg, cfg_sha, commit, C, extra):
    C.UNSAFE_REPLACEABLE = UNSAFE_REPLACEABLE
    C.STATE = os.path.join(C.BASE, STATE_FILE)      # caseval reads its module-global STATE on every use
    role_only = (cfg["roles"][role].get("only") or []) if cmd != "pins" else []
    if role_only:
        _full_plan = C.plan

        def plan(c=None):
            items = [i for i in _full_plan(c) if i["caseId"] in role_only]
            if sorted({i["caseId"] for i in items}) != sorted(role_only):
                raise SystemExit(f"STOP: subset {role_only} not all found in the plan")
            return items
        C.plan = plan

    def stop(state, why):
        state["stopped"] = why
        C._save(C.STATE, state)
        raise SystemExit(f"STOP: {why}")

    def verify(state):
        probs = base_problems(state, cfg, cfg_sha, "cases", role)
        if closure.kit_tree_sha256(state["kit"]["path"]) != cfg["kitSha256"]:
            probs.append("the base's kit no longer hashes to its pin")
        if probs:
            stop(state, f"binding: {probs[:5]}")
        probs = pin_problems(state, cfg["inputPins"], C.cohort3.workspace_sha256)
        if probs:
            stop(state, f"input pins: {probs[:5]}")

    def loaded():
        state = C._load(C.STATE)
        if state.get("stopped"):
            raise SystemExit(f"STOP: this validation already stopped ({state['stopped']}); it is not resumed")
        return state

    if cmd == "pins":
        new_base(C.BASE)
        C.cmd_init()
        state = C._load(C.STATE)
        state["stopped"] = "pin-generation base: never run"
        C._save(C.STATE, state)
        if state.get("corpusManifestSha256") != cfg["corpus"]["sha256"]:
            raise SystemExit("STOP: corpus manifest differs from the draft config")
        if state["kit"]["treeSha256"] != cfg["kitSha256"]:
            raise SystemExit("STOP: the exported kit differs from the draft config")
        pins = {"inputPins": {i["caseId"]: state["cases"][i["case"]]["workspaceSha256"] for i in state["plan"]}}
        with open(extra[1], "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(pins, indent=1, sort_keys=True) + "\n")
        print(json.dumps({"pins": "cases", "cases": len(pins["inputPins"])}))
        return
    if cmd == "init":
        new_base(C.BASE)
        C.cmd_init()
        state = C._load(C.STATE)
        r = cfg["roles"][role]
        state["launcher"] = {"configSha256": cfg_sha, "suite": "cases", "role": role, "canary": r.get("canary") or [],
                             "only": r.get("only") or [], "productCommit": commit}
        C._save(C.STATE, state)
        verify(state)
        print(json.dumps({"verified": True, "role": role, "cases": len(state["plan"]),
                          "canary": state["launcher"]["canary"]}))
        return
    if cmd == "summary":
        C.summary()
        st = C._load(C.STATE)
        print(json.dumps(write_launcher_summary(C.BASE, launcher_summary(dict(st, cases={i["caseId"]: 1 for i in st["plan"]})))))
        return
    state = loaded()
    verify(state)
    if cmd == "canary":
        # [Revision 21] A valid FAILED (a valid run that the grader failed) no longer skips the next canary case: every
        # canary case runs once, and the canary is then decided on all their outcomes. Any other non-PASS outcome
        # (NOT_OBTAINED, NOT_PASS_EVIDENCE_UNCONFIRMED) stops at once, as before; a hard stop inside a run (caseval's
        # _stop) and the binding and pin checks above end the command before any further case. Fix round (user
        # decision): a FAILED whose evidence is unconfirmed (a hook record, or no transcript) is not a valid FAILED;
        # like an unconfirmed PASS it becomes NOT_PASS_EVIDENCE_UNCONFIRMED and stops at once. The run's record keeps
        # the grader's result.
        by_id = {i["caseId"]: i for i in state["plan"]}
        outcomes = {}
        for cid in REQUIRED_CANARY:
            item = by_id[cid]
            outcome = (state["cases"].get(item["case"]) or {}).get("outcome")
            if outcome is None:
                outcome = C.run_case(state, item)
                state = C._load(C.STATE)
                ev = cases_evidence(C, state, {cid}).get(cid, {"confirmed": False, "problems": ["no valid run"]})
                state.setdefault("launcherEvidence", {})[cid] = ev
                if outcome in ("PASS", "FAILED") and not ev["confirmed"]:
                    outcome = "NOT_PASS_EVIDENCE_UNCONFIRMED"
                state["cases"][item["case"]]["outcome"] = outcome
                state.setdefault("launcherRuns", []).append(["canary", cid, outcome])
                C._save(C.STATE, state)
                print(f"== canary {cid} {outcome}", flush=True)
            outcomes[cid] = outcome
            if outcome not in ("PASS", "FAILED"):
                stop(state, f"canary {cid} {outcome}")
        if any(o != "PASS" for o in outcomes.values()):
            stop(state, "canary " + ", ".join(f"{cid} {outcomes[cid]}" for cid in REQUIRED_CANARY))
        C.summary()
        return
    why = canary_block(state, REQUIRED_CANARY if role == "main" else [])
    if why:
        raise SystemExit(f"STOP: {why}")
    state.setdefault("launcherRuns", []).append(["run-all", role])
    C._save(C.STATE, state)
    try:
        C.cmd_run_all()
    finally:
        state = C._load(C.STATE)
        ev = cases_evidence(C, state)
        state["launcherEvidence"] = dict(state.get("launcherEvidence") or {}, **ev)
        state["launcherOutcomes"] = {
            i["caseId"]: (o if o != "PASS" or state["launcherEvidence"].get(i["caseId"], {}).get("confirmed")
                          else "NOT_PASS_EVIDENCE_UNCONFIRMED")
            for i in state["plan"] for o in [(state["cases"].get(i["case"]) or {}).get("outcome")] if o is not None}
        C._save(C.STATE, state)
        print(json.dumps(write_launcher_summary(C.BASE, launcher_summary(dict(state, cases={i["caseId"]: 1 for i in state["plan"]})))))


def run_perm_suite(cmd, cfg, cfg_sha, commit, C, extra):
    """[Revision 20] The permission step: caseval's own run_all over permval's plan, graded by permval.grade.
    No canary, no subset. FAILED and NOT_OBTAINED are recorded and the second case still runs; caseval's hard stops
    end the base. The launcher outcome needs no hook record, as for the 52 cases. [Revision 22] permval.grade is the
    mechanical pre-check only; a met pre-check is PRECHECK_MET_PENDING_REVIEW, and the user's review decides."""
    C.STATE = os.path.join(C.BASE, STATE_FILE)
    sect = cfg["perm"]

    def stop(state, why):
        state["stopped"] = why
        C._save(C.STATE, state)
        raise SystemExit(f"STOP: {why}")

    def verify(state):
        probs = base_problems(state, cfg, cfg_sha, "perm", None)
        if closure.kit_tree_sha256(state["kit"]["path"]) != cfg["kitSha256"]:
            probs.append("the base's kit no longer hashes to its pin")
        if probs:
            stop(state, f"binding: {probs[:5]}")
        probs = pin_problems(state, sect["inputPins"], C.cohort3.workspace_sha256)
        if probs:
            stop(state, f"input pins: {probs[:5]}")

    if cmd in ("init", "pins"):
        new_base(C.BASE)
        C.cmd_init()
        state = C._load(C.STATE)
        state["permCasesSha256"] = sect["casesSha256"]      # a record; load_perm_cases checks the content on every command
        state["launcher"] = {"configSha256": cfg_sha, "suite": "perm", "role": None, "productCommit": commit}
        if cmd == "pins":
            state["stopped"] = "pin-generation base: never run"
            C._save(C.STATE, state)
            if state["kit"]["treeSha256"] != cfg["kitSha256"]:
                raise SystemExit("STOP: the exported kit differs from the draft config")
            probs = permval.anchor_problems(state)
            if probs:
                raise SystemExit(f"STOP: {probs}")
            pins = {"inputPins": {i["caseId"]: state["cases"][i["case"]]["workspaceSha256"] for i in state["plan"]}}
            with open(extra[1], "w", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(pins, indent=1, sort_keys=True) + "\n")
            print(json.dumps({"pins": "perm", "cases": len(pins["inputPins"])}))
            return
        C._save(C.STATE, state)
        verify(state)
        print(json.dumps({"verified": True, "suite": "perm", "cases": len(state["plan"])}))
        return
    if cmd == "summary":
        C.summary()
        st = C._load(C.STATE)
        print(json.dumps(write_launcher_summary(C.BASE, launcher_summary(dict(st, cases={i["caseId"]: 1 for i in st["plan"]})))))
        return
    state = C._load(C.STATE)
    if state.get("stopped"):
        raise SystemExit(f"STOP: this validation already stopped ({state['stopped']}); it is not resumed")
    verify(state)
    state.setdefault("launcherRuns", []).append(["run-all", "perm"])
    C._save(C.STATE, state)
    try:
        C.cmd_run_all()
    finally:
        state = C._load(C.STATE)
        ev = cases_evidence(C, state)
        state["launcherEvidence"] = dict(state.get("launcherEvidence") or {}, **ev)
        # [revision 22] caseval's PASS is permval's pre-check met: with confirmed evidence it waits for the review
        state["launcherOutcomes"] = {
            i["caseId"]: (o if o != "PASS" else permval.REVIEW_PENDING
                          if state["launcherEvidence"].get(i["caseId"], {}).get("confirmed")
                          else "NOT_PASS_EVIDENCE_UNCONFIRMED")
            for i in state["plan"] for o in [(state["cases"].get(i["case"]) or {}).get("outcome")] if o is not None}
        C._save(C.STATE, state)
        print(json.dumps(write_launcher_summary(C.BASE, launcher_summary(dict(state, cases={i["caseId"]: 1 for i in state["plan"]})))))


if __name__ == "__main__":
    main(sys.argv[1:])
