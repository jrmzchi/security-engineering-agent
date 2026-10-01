"""V4 final validation launcher (revision 15). It runs the pinned adapters caseval.py, caseresult.py, nonewf.py and
realuse5.py UNCHANGED. Rules: work/v4-release/final-validation-protocol-r15.md.

**Closure (new in revision 15; closes revision 14's remaining Major).** All non-standard-library Python code that runs
in the validation lies in hashed trees, checked by every command before any model starts (see closure.py):
- the pinned, isolated embedded interpreter;
- the run tree `<R>/run`: these adapters, closure.py and two local-only RU-3 files;
- the channel-library tree `<R>/plan`, materialised from a pinned planning commit;
- each base's exported kit, the only source of product code. relman.py imports from it, never from a working tree.

The launcher process then checks that every module it loaded came from those trees. An audit hook allows only git,
tar, the pinned CLI, and this interpreter running a run-tree script to start.

**Everything that defines a run comes from the committed run config** `work/v4-release/final-run-config.json`, read
with `git show <RELVAL_PRODUCT_COMMIT>:<path>`. This covers:
- the kit, interpreter, run-tree and plan-tree pins, the CLI version and executable hash;
- the corpus manifest, version and hash;
- the role bases and lists, and the 52 input pins;
- the RU-3 and NONE-workflow pins.

The required lists are also fixed in this file:
- REQUIRED_CANARY = RV-30, RV-31, in that order;
- REQUIRED_REPEAT = RV-15, RV-18, RV-29, RE-08.

The shell only locates things (RELVAL_*). Any adapter variable already set in the shell to another value stops the
launcher.

**Bases.**
- A base must not exist before init.
- The launcher first writes a stopped decoy `state.json` into it, so a direct `caseval.py`, `nonewf.py` or
  `realuse5.py` run in a launcher base refuses (revision 14's Minor). The launcher's own state file is
  `state-r15.json`.
- Every later command repeats every check, plus the kit and input pins.

Usage, with the pinned embedded interpreter:
  python.exe -B <R>/run/relval.py verify
  python.exe -B <R>/run/relval.py pins <draft-config.json> <out.json>
  python.exe -B <R>/run/relval.py cases (init|canary|run-all|summary) <main|repeat>
  python.exe -B <R>/run/relval.py ru3 (init|run-all|summary)
  python.exe -B <R>/run/relval.py nonewf (init|run-all|summary)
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

CONFIG_PATH = "work/v4-release/final-run-config.json"
CONFIG_VERSION = "v4-final-run-config/1"
CORPUS_VERSION = "v4-release-corpus/6"
REQUIRED_CANARY = ["RV-30", "RV-31"]
REQUIRED_REPEAT = ["RV-15", "RV-18", "RV-29", "RE-08"]
RUN_FILES = ("caseval.py", "caseresult.py", "relman.py", "relval.py", "closure.py", "nonewf.py", "realuse5.py",
             "realuse5-protocol.json", "realuse5-r5-review-prompt.md")
PLAN_PACKAGES = ("batch25_measurement", "batch5_measurement", "context_manifest", "feedback_store")
PLAN_MODULES = ("tools/secret_heuristic.py",)        # top-level modules the packages import (`from .. import`)
FORBIDDEN_ENV = ("CASEVAL_BASE", "CASEVAL_CORPUS_MANIFEST", "CASEVAL_CORPUS_VERSION", "CASEVAL_ONLY", "CASEVAL_CANARY",
                 "CASEVAL_INPUT_PINS", "CASEVAL_INPUT_PINS_SHA256", "RELVAL_KIT_SHA256", "NONEWF_BASE",
                 "NONEWF_KIT_SHA256", "REALUSE_BASE", "REALUSE_PROTOCOL_SHA256", "REALUSE_REVIEW_PROMPT_SHA256")
LOCATORS = ("RELVAL_RELEASE_REPO", "RELVAL_PRODUCT_COMMIT", "RELVAL_PLAN_REPO", "RELVAL_SESSION_ID", "RELVAL_SESSION_CWD")
STATE_FILE = "state-r15.json"
PINS_BASE = "pins15"
DECOY = {"stopped": "launcher base: only relval.py may run it", "plan": [], "cases": {}}
_HEX = set("0123456789abcdef")
_BASE_NAME = re.compile(r"[A-Za-z0-9_-]+")


def _is_sha(v):
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX


def _pins_ok(d, n=None):
    return isinstance(d, dict) and bool(d) and all(isinstance(k, str) and _is_sha(v) for k, v in d.items()) \
        and (n is None or len(d) == n)


def bases(cfg):
    """Every base name the run config defines (the only directories allowed inside the run tree)."""
    out = [PINS_BASE]
    for r in (cfg.get("roles") or {}).values():
        if isinstance(r, dict):
            out.append(r.get("base"))
    for k in ("ru3", "nonewf"):
        if isinstance(cfg.get(k), dict):
            out.append(cfg[k].get("base"))
    return [b for b in out if isinstance(b, str)]


def config_problems(cfg, need_pins=True):
    """[] if `cfg` is a complete revision-15 run config whose lists are exactly the required ones; else the problems."""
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
    names = bases(cfg)
    if len(names) != 5 or len(set(names)) != 5 or not all(_BASE_NAME.fullmatch(b) for b in names) \
            or any(b in RUN_FILES for b in names):
        out.append("bases must be five distinct simple names")
    if need_pins:
        pins = cfg.get("inputPins")
        if not _pins_ok(pins, 52):
            out.append("inputPins must hold 52 input hashes")
        elif not set(REQUIRED_CANARY + REQUIRED_REPEAT) <= set(pins):
            out.append("inputPins lack a canary or repeat case")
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
        if os.path.lexists(p) and (os.path.islink(p) or not os.path.isdir(p)):
            out.append(f"base {b} is not a plain directory")
    out += closure.tree_problems("plan tree", plan, cfg["tree"]["plan"])
    extra = sorted(set(os.listdir(root)) - {"run", "plan"}) if os.path.isdir(root) else []
    if extra:
        out.append(f"run root holds unexpected entries {extra[:5]}")
    return out


def env_conflicts(env, wanted):
    return [n for n in FORBIDDEN_ENV if (env.get(n) or "").strip() and env[n].strip() != (wanted.get(n) or "")]


def wanted_env(cfg, suite, role):
    w = {"RELVAL_KIT_SHA256": cfg["kitSha256"]}
    if suite == "pins":
        w.update(CASEVAL_BASE=PINS_BASE, CASEVAL_CORPUS_MANIFEST=cfg["corpus"]["manifest"],
                 CASEVAL_CORPUS_VERSION=cfg["corpus"]["version"])
    elif suite == "cases":
        w.update(CASEVAL_BASE=cfg["roles"][role]["base"], CASEVAL_CORPUS_MANIFEST=cfg["corpus"]["manifest"],
                 CASEVAL_CORPUS_VERSION=cfg["corpus"]["version"])
    elif suite == "ru3":
        w.update(REALUSE_BASE=cfg["ru3"]["base"], REALUSE_PROTOCOL_SHA256=cfg["ru3"]["protocolSha256"],
                 REALUSE_REVIEW_PROMPT_SHA256=cfg["ru3"]["reviewPromptSha256"], NONEWF_KIT_SHA256=cfg["kitSha256"])
    elif suite == "nonewf":
        w.update(NONEWF_BASE=cfg["nonewf"]["base"], NONEWF_KIT_SHA256=cfg["kitSha256"])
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
    p = subprocess.run(["git", "-C", repo, "show", f"{commit}:{CONFIG_PATH}"], capture_output=True)
    if p.returncode != 0:
        raise SystemExit(f"STOP: no run config at {CONFIG_PATH} in the product commit")
    try:
        return json.loads(p.stdout.decode("utf-8"), object_pairs_hook=_no_dup), closure.sha_bytes(p.stdout)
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
    if argv[0] == "pins" and len(argv) == 3:
        return "pins", "pins", "main", argv[1:]
    if argv[0] == "cases" and len(argv) == 3 and argv[1] in ("init", "canary", "run-all", "summary") \
            and argv[2] in ("main", "repeat"):
        if argv[1] == "canary" and argv[2] != "main":
            raise SystemExit("STOP: only the main base has a canary")
        return "cases", argv[1], argv[2], []
    if argv[0] in ("ru3", "nonewf") and len(argv) == 2 and argv[1] in ("init", "run-all", "summary"):
        return argv[0], argv[1], None, []
    raise SystemExit(f"STOP: unknown command {argv!r}")


def main(argv):
    suite, cmd, role, extra = parse_args(argv)
    for n in LOCATORS:
        if not (os.environ.get(n) or "").strip():
            raise SystemExit(f"STOP: {n} not set")
    if suite == "pins":
        with open(extra[0], "rb") as fh:
            cfg = json.loads(fh.read().decode("utf-8"), object_pairs_hook=_no_dup)
        cfg_sha = None
        probs = config_problems(cfg, need_pins=False)
    else:
        cfg, cfg_sha = load_committed_config(os.environ["RELVAL_RELEASE_REPO"], os.environ["RELVAL_PRODUCT_COMMIT"])
        probs = config_problems(cfg)
    if probs:
        raise SystemExit(f"STOP: run config: {probs}")
    probs = static_problems(cfg, os.environ)
    if probs:
        raise SystemExit(f"STOP: closure: {probs[:8]}")
    wanted = wanted_env(cfg, suite, role)
    conflicts = env_conflicts(os.environ, wanted)
    if conflicts:
        raise SystemExit(f"STOP: the shell sets {conflicts}; the run config decides them")
    os.environ.update(wanted)

    # Only now are the pinned adapters and the channel library imported.
    if suite in ("ru3", "nonewf"):
        if suite == "ru3":
            import realuse5 as RU  # noqa: E402
            N = RU.N
            proto = RU.PROTO
            if proto.get("kitSha256") != cfg["kitSha256"]:
                raise SystemExit("STOP: the RU-3 protocol pins another kit")
        else:
            import nonewf as N  # noqa: E402
            RU = None
        channel = N.cohort3
    else:
        import caseval as C  # noqa: E402
        channel = C.cohort3
    plan_root = os.path.join(os.path.dirname(HERE), "plan")
    leaks = closure.module_problems([HERE, plan_root, closure.interpreter_dir()])
    if leaks:
        raise SystemExit(f"STOP: closure: {leaks[:5]}")
    probs = cli_problems(cfg, channel.cli_version)
    if probs:
        raise SystemExit(f"STOP: {probs}")
    closure.install_subprocess_guard(
        programs={"git": shutil.which("git"), "tar": shutil.which("tar"), **cli_executables()},
        python_scripts_root=HERE)
    if suite == "verify":
        print(json.dumps({"verified": True, "configSha256": cfg_sha, "kitSha256": cfg["kitSha256"],
                          "planTree": closure.tree_digest(cfg["tree"]["plan"]),
                          "runTree": closure.tree_digest(cfg["tree"]["run"])}))
        return
    if suite in ("ru3", "nonewf"):
        run_workflow_suite(suite, cmd, cfg, cfg_sha, N, RU)
    else:
        run_cases_suite(cmd, role, cfg, cfg_sha, C, extra)


def run_workflow_suite(suite, cmd, cfg, cfg_sha, N, RU):
    N.STATE = os.path.join(N.BASE, STATE_FILE)

    def stop(state, why):
        state["stopped"] = why
        N._save(N.STATE, state)
        raise SystemExit(f"STOP: {why}")

    def verify(state):
        probs = base_problems(state, cfg, cfg_sha, suite, None)
        if closure.kit_tree_sha256(state["kit"]["path"]) != cfg["kitSha256"]:
            probs.append("the base's kit no longer hashes to its pin")
        if probs:
            stop(state, f"binding: {probs[:5]}")

    impl = RU if RU is not None else N
    if cmd == "init":
        new_base(N.BASE)
        impl.cmd_init()
        state = N._load(N.STATE)
        state["launcher"] = {"configSha256": cfg_sha, "suite": suite, "role": None,
                             "productCommit": os.environ["RELVAL_PRODUCT_COMMIT"]}
        N._save(N.STATE, state)
        verify(state)
        print(json.dumps({"verified": True, "suite": suite, "cases": len(state["cases"])}))
        return
    state = N._load(N.STATE)
    if state.get("stopped"):
        raise SystemExit(f"STOP: this run already stopped ({state['stopped']}); it is not resumed")
    verify(state)
    {"run-all": impl.cmd_run_all, "summary": impl.summary}[cmd]()


def run_cases_suite(cmd, role, cfg, cfg_sha, C, extra):
    C.UNSAFE_REPLACEABLE = ("RV-29", "RV-30")
    C.STATE = os.path.join(C.BASE, STATE_FILE)      # caseval reads its module-global STATE on every use
    role_only = (cfg["roles"][role].get("only") or []) if cmd != "pins" else []
    if role_only:
        _full_plan = C.plan

        def plan(commit=None):
            items = [i for i in _full_plan(commit) if i["caseId"] in role_only]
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
        pins = {i["caseId"]: state["cases"][i["case"]]["workspaceSha256"] for i in state["plan"]}
        with open(extra[1], "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(pins, indent=1, sort_keys=True) + "\n")
        print(json.dumps({"pins": len(pins)}))
        return
    if cmd == "init":
        new_base(C.BASE)
        C.cmd_init()
        state = C._load(C.STATE)
        r = cfg["roles"][role]
        state["launcher"] = {"configSha256": cfg_sha, "suite": "cases", "role": role, "canary": r.get("canary") or [],
                             "only": r.get("only") or [], "productCommit": os.environ["RELVAL_PRODUCT_COMMIT"]}
        C._save(C.STATE, state)
        verify(state)
        print(json.dumps({"verified": True, "role": role, "cases": len(state["plan"]),
                          "canary": state["launcher"]["canary"]}))
        return
    if cmd == "summary":
        verify(C._load(C.STATE))
        C.summary()
        return
    state = loaded()
    verify(state)
    if cmd == "canary":
        by_id = {i["caseId"]: i for i in state["plan"]}
        for cid in REQUIRED_CANARY:
            item = by_id[cid]
            outcome = (state["cases"].get(item["case"]) or {}).get("outcome")
            if outcome is None:
                outcome = C.run_case(state, item)
                state = C._load(C.STATE)
                state["cases"][item["case"]]["outcome"] = outcome
                state.setdefault("launcherRuns", []).append(["canary", cid, outcome])
                C._save(C.STATE, state)
                print(f"== canary {cid} {outcome}", flush=True)
            if outcome != "PASS":
                stop(state, f"canary {cid} {outcome}")
        C.summary()
        return
    why = canary_block(state, REQUIRED_CANARY if role == "main" else [])
    if why:
        raise SystemExit(f"STOP: {why}")
    state.setdefault("launcherRuns", []).append(["run-all", role])
    C._save(C.STATE, state)
    C.cmd_run_all()


if __name__ == "__main__":
    main(sys.argv[1:])
