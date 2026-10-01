"""Regression tests for relval.py / closure.py / relman.py (revision 15). No model call. Run with the pinned embedded
interpreter: `<embed>/python.exe -B test_relval.py` (RELVAL_TEST_PLANNING = a checkout of the planning repo, for the
kit-hash agreement test; RELVAL_TEST_PRODUCT = the candidate repo, for the relman tests).

Covered:
- **The run config** must hold exactly the required lists, every pin, and five distinct bases (revision 14's list
  tests, kept).
- **Closure, unit level:**
  - an unpinned, missing, changed or linked file in a tree;
  - a module loaded from outside the allowed roots;
  - the subprocess guard: an unlisted program, `python -c`, a script outside the run tree, `os.system`;
  - the kit digest agrees with the channel library's.
- **The launcher as a process**, on a stand-in run root (real interpreter, real CLI pins, stand-in caseval, nonewf
  and realuse5):
  - the canary then run-all, run-all before the canary, a failing canary, the repeat base;
  - every closure failure stops before a base exists: a non-isolated interpreter, an unpinned or changed file in the
    run or plan tree, a stray entry in the run root, a foreign plan tree, a module imported from outside, a CLI that
    differs;
  - the guard stops a run that starts an unlisted process;
  - the decoy state refuses a direct adapter run in a launcher base (revision 14's Minor);
  - a kit or input changed after init stops the next command;
  - the RU-3 and NONE suites: init and run-all, a protocol pinning another kit, shell overrides.
- **relman.py** (real), against a kit copied from the candidate repo: it produces a manifest from the kit; a changed
  kit, a missing pin and a non-isolated interpreter each yield a MANIFEST problem and no manifest.
"""
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import closure  # noqa: E402
import relval as L  # noqa: E402

GENV = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
ISOLATED = bool(sys.flags.isolated and sys.flags.ignore_environment)
CLI = None


def cli_version():
    global CLI
    if CLI is None:
        p = subprocess.run([shutil.which("claude") or "claude", "--version"], capture_output=True, timeout=60)
        CLI = p.stdout.decode("utf-8", "replace").strip()
    return CLI


def rmtree(path):
    def onexc(func, p, exc):
        os.chmod(p, 0o700)
        func(p)
    if os.path.exists(path):
        shutil.rmtree(path, onexc=onexc)


def pins52():
    pins = {f"RV-{n:02d}": "a" * 64 for n in range(1, 40)}
    pins.update({f"RE-{n:02d}": "b" * 64 for n in range(1, 14)})
    return pins


def unit_config():
    return {"version": L.CONFIG_VERSION, "kitSha256": "c" * 64,
            "interpreter": {"version": "3.13.15 (x)", "files": {closure.STDLIB_ZIP: "1" * 64, "python.exe": "2" * 64}},
            "tree": {"planCommit": "f" * 40, "run": {n: "3" * 64 for n in L.RUN_FILES},
                     "plan": dict({f"tools/{p}/m.py": "4" * 64 for p in L.PLAN_PACKAGES},
                                  **{m: "4" * 64 for m in L.PLAN_MODULES})},
            "cli": {"version": "2.1.282 (Claude Code)", "executables": {"which": "5" * 64}},
            "corpus": {"manifest": "tests/validation/v4-release-corpus-v6-manifest.json", "version": L.CORPUS_VERSION,
                       "sha256": "d" * 64},
            "inputPins": pins52(),
            "roles": {"main": {"base": "t15-main", "canary": ["RV-30", "RV-31"]},
                      "repeat": {"base": "t15-repeat", "only": ["RV-15", "RV-18", "RV-29", "RE-08"]}},
            "ru3": {"base": "t15-ru3", "protocolSha256": "6" * 64, "reviewPromptSha256": "7" * 64},
            "nonewf": {"base": "t15-nonewf"}}


class ConfigShape(unittest.TestCase):
    def test_the_good_config_passes(self):
        self.assertEqual(L.config_problems(unit_config()), [])

    def test_lists_must_be_exact(self):
        for path, value in ((("roles", "main", "canary"), ["RV-31", "RV-30"]), (("roles", "main", "canary"), ["RV-30"]),
                            (("roles", "main", "canary"), []), (("roles", "main", "only"), ["RV-30"]),
                            (("roles", "repeat", "only"), ["RV-15", "RV-18", "RV-29"]),
                            (("roles", "repeat", "only"), ["RV-18", "RV-15", "RV-29", "RE-08"]),
                            (("roles", "repeat", "canary"), ["RV-30", "RV-31"])):
            with self.subTest(path=path, value=value):
                cfg = unit_config()
                d = cfg
                for k in path[:-1]:
                    d = d[k]
                d[path[-1]] = value
                self.assertTrue(L.config_problems(cfg))
        cfg = unit_config()
        del cfg["roles"]["main"]["canary"]
        self.assertTrue(L.config_problems(cfg))

    def test_every_pin_and_base_is_required(self):
        bad = []
        c = unit_config(); del c["inputPins"]["RV-30"]; bad.append(c)
        c = unit_config(); del c["inputPins"]["RV-01"]; bad.append(c)
        c = unit_config(); c["inputPins"]["RV-30"] = "short"; bad.append(c)
        c = unit_config(); c["corpus"]["version"] = "v4-release-corpus/5"; bad.append(c)
        c = unit_config(); c["kitSha256"] = None; bad.append(c)
        c = unit_config(); del c["interpreter"]; bad.append(c)
        c = unit_config(); del c["interpreter"]["files"][closure.STDLIB_ZIP]; bad.append(c)
        c = unit_config(); c["interpreter"]["version"] = "3.12.1"; bad.append(c)
        c = unit_config(); del c["tree"]["run"]["relman.py"]; bad.append(c)
        c = unit_config(); c["tree"]["run"]["extra.py"] = "3" * 64; bad.append(c)
        c = unit_config(); del c["tree"]["plan"]["tools/feedback_store/m.py"]; bad.append(c)
        c = unit_config(); c["tree"]["plan"]["tools/other/m.py"] = "4" * 64; bad.append(c)
        c = unit_config(); c["tree"]["plan"]["tools/context_manifest/tests/t.py"] = "4" * 64; bad.append(c)
        c = unit_config(); del c["tree"]["plan"]["tools/secret_heuristic.py"]; bad.append(c)
        c = unit_config(); c["tree"]["plan"]["tools/other.py"] = "4" * 64; bad.append(c)
        c = unit_config(); c["tree"]["planCommit"] = "HEAD"; bad.append(c)
        c = unit_config(); c["cli"]["executables"] = {}; bad.append(c)
        c = unit_config(); c["cli"]["version"] = ""; bad.append(c)
        c = unit_config(); del c["ru3"]["protocolSha256"]; bad.append(c)
        c = unit_config(); del c["nonewf"]; bad.append(c)
        c = unit_config(); c["roles"]["repeat"]["base"] = "t15-main"; bad.append(c)
        c = unit_config(); c["ru3"]["base"] = L.PINS_BASE; bad.append(c)
        c = unit_config(); c["nonewf"]["base"] = "../x"; bad.append(c)
        c = unit_config(); c["roles"]["main"]["base"] = "relman.py"; bad.append(c)
        c = unit_config(); c["version"] = "r14-run-config/1"; bad.append(c)
        for i, cfg in enumerate(bad):
            with self.subTest(i=i):
                self.assertTrue(L.config_problems(cfg))
        self.assertTrue(L.config_problems([]))

    def test_shell_values_other_than_the_config_are_conflicts(self):
        cfg = unit_config()
        for suite, role in (("cases", "main"), ("ru3", None), ("nonewf", None)):
            wanted = L.wanted_env(cfg, suite, role)
            self.assertEqual(L.env_conflicts({}, wanted), [])
            self.assertEqual(L.env_conflicts(dict(wanted), wanted), [])
        wanted = L.wanted_env(cfg, "cases", "main")
        for name in ("CASEVAL_CORPUS_MANIFEST", "CASEVAL_BASE", "CASEVAL_ONLY", "RELVAL_KIT_SHA256", "NONEWF_BASE",
                     "REALUSE_PROTOCOL_SHA256"):
            with self.subTest(name=name):
                self.assertEqual(L.env_conflicts({name: "other"}, wanted), [name])


class BaseAndGates(unittest.TestCase):
    def state(self, role="main"):
        cfg = unit_config()
        ids = list(cfg["inputPins"]) if role == "main" else cfg["roles"]["repeat"]["only"]
        r = cfg["roles"][role]
        return cfg, {"launcher": {"configSha256": "f" * 64, "suite": "cases", "role": role,
                                  "canary": r.get("canary") or [], "only": r.get("only") or []},
                     "kit": {"treeSha256": "c" * 64}, "corpusManifestSha256": "d" * 64,
                     "cliVersion": "2.1.282 (Claude Code)", "plan": [{"caseId": i, "case": i.lower()} for i in ids],
                     "cases": {}}

    def test_a_correct_base_has_no_problems_and_each_binding_counts(self):
        for role in ("main", "repeat"):
            cfg, s = self.state(role)
            self.assertEqual(L.base_problems(s, cfg, "f" * 64, "cases", role), [])
        cfg, s = self.state()
        self.assertTrue(L.base_problems(s, cfg, "e" * 64, "cases", "main"))
        self.assertTrue(L.base_problems(s, cfg, "f" * 64, "cases", "repeat"))
        self.assertTrue(L.base_problems(s, cfg, "f" * 64, "ru3", None))
        for change in (lambda s: s["launcher"].update(canary=[]), lambda s: s.update(kit={"treeSha256": "0" * 64}),
                       lambda s: s.update(corpusManifestSha256="0" * 64), lambda s: s.update(plan=s["plan"][:51]),
                       lambda s: s.pop("launcher"), lambda s: s.update(cliVersion="2.1.999")):
            cfg, s = self.state()
            change(s)
            self.assertTrue(L.base_problems(s, cfg, "f" * 64, "cases", "main"))

    def test_pins_and_canary_gate(self):
        st = {"plan": [{"caseId": "RV-30", "case": "c30"}], "cases": {"c30": {"workspaceSha256": "h", "targetRoot": "t"}}}
        self.assertEqual(L.pin_problems(st, {"RV-30": "h"}, {"t": "h"}.get), [])
        self.assertTrue(L.pin_problems(st, {"RV-30": "h"}, {"t": "x"}.get))
        self.assertTrue(L.pin_problems(st, {}, {"t": "h"}.get))
        runs = [["canary", "RV-30", "PASS"], ["canary", "RV-31", "PASS"]]
        mk = lambda o, r, o1=None: {"plan": [{"caseId": "RV-30", "case": "a"}, {"caseId": "RV-31", "case": "b"},  # noqa: E731
                                             {"caseId": "RV-01", "case": "c"}],
                                    "cases": {"a": {"outcome": o}, "b": {"outcome": "PASS"}, "c": {"outcome": o1}},
                                    "launcherRuns": r}
        self.assertIsNone(L.canary_block(mk("PASS", runs), L.REQUIRED_CANARY))
        self.assertTrue(L.canary_block(mk("FAILED", runs), L.REQUIRED_CANARY))
        self.assertTrue(L.canary_block(mk("PASS", []), L.REQUIRED_CANARY))
        self.assertTrue(L.canary_block(mk("PASS", runs[::-1]), L.REQUIRED_CANARY))
        self.assertTrue(L.canary_block(mk("PASS", runs, "PASS"), L.REQUIRED_CANARY))

    def test_arguments(self):
        self.assertEqual(L.parse_args(["cases", "init", "main"])[:3], ("cases", "init", "main"))
        for bad in ([], ["init", "main"], ["cases", "canary", "repeat"], ["cases", "init"], ["ru3", "canary"],
                    ["cases", "init", "main", "x"], ["pins", "a"]):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    L.parse_args(bad)


class TreeClosure(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t15tree-")
        os.makedirs(os.path.join(self.d, "pkg"))
        for rel, text in (("a.py", "A = 1\n"), ("pkg/b.py", "B = 1\n")):
            with open(os.path.join(self.d, *rel.split("/")), "w") as fh:
                fh.write(text)
        self.pins = {k: closure.file_sha(v) for k, v in closure.list_files(self.d).items()}

    def tearDown(self):
        rmtree(self.d)

    def test_exact_tree_passes_and_each_change_is_caught(self):
        self.assertEqual(closure.tree_problems("t", self.d, self.pins), [])
        with open(os.path.join(self.d, "pkg", "evil.py"), "w") as fh:
            fh.write("x")
        self.assertIn("unpinned", " ".join(closure.tree_problems("t", self.d, self.pins)))
        os.remove(os.path.join(self.d, "pkg", "evil.py"))
        with open(os.path.join(self.d, "a.py"), "w") as fh:
            fh.write("changed")
        self.assertIn("differs", " ".join(closure.tree_problems("t", self.d, self.pins)))
        os.remove(os.path.join(self.d, "a.py"))
        self.assertIn("missing", " ".join(closure.tree_problems("t", self.d, self.pins)))
        self.assertTrue(closure.tree_problems("t", self.d, {}))
        self.assertTrue(closure.tree_problems("t", os.path.join(self.d, "none"), self.pins))

    def test_skipped_base_dirs_are_not_listed_but_other_dirs_are(self):
        os.makedirs(os.path.join(self.d, "base1", "x"))
        with open(os.path.join(self.d, "base1", "x", "f.py"), "w") as fh:
            fh.write("x")
        self.assertEqual(closure.tree_problems("t", self.d, self.pins, skip_dirs=("base1",)), [])
        self.assertTrue(closure.tree_problems("t", self.d, self.pins))

    def test_crlf_is_normalised_for_text_but_not_for_binary(self):
        p = os.path.join(self.d, "a.py")
        with open(p, "wb") as fh:
            fh.write(b"x\r\n")
        self.assertEqual(closure.file_sha(p), closure.sha_bytes(b"x\n"))
        self.assertNotEqual(closure.file_sha(p, binary=True), closure.sha_raw(b"x\n"))

    def test_module_problems(self):
        before = closure.module_problems([closure.interpreter_dir(), HERE])   # other tests may have imported more
        self.assertNotIn("module a loaded", " ".join(before))
        sys.path.insert(0, self.d)
        try:
            import a  # noqa: F401
            self.assertIn("module a", " ".join(closure.module_problems([closure.interpreter_dir(), HERE])))
            self.assertNotIn("module a", " ".join(closure.module_problems([closure.interpreter_dir(), HERE, self.d])))
        finally:
            sys.path.remove(self.d)
            sys.modules.pop("a", None)

    @unittest.skipUnless(ISOLATED, "run with the pinned embedded interpreter")
    def test_interpreter_isolation_site_and_files_are_each_checked(self):
        import types
        pin = {"version": sys.version, "files": {k: closure.file_sha(v, binary=True)
                                                 for k, v in closure.list_files(closure.interpreter_dir()).items()}}
        self.assertEqual(closure.interpreter_problems(pin), [])
        real = closure.sys
        try:
            closure.sys = types.SimpleNamespace(version=sys.version, executable=sys.executable, modules=sys.modules,
                                                flags=types.SimpleNamespace(isolated=0, ignore_environment=1))
            self.assertIn("not in isolated mode", " ".join(closure.interpreter_problems(pin)))
            closure.sys = types.SimpleNamespace(version=sys.version, executable=sys.executable,
                                                modules=dict(sys.modules, site=object()), flags=sys.flags)
            self.assertIn("site module", " ".join(closure.interpreter_problems(pin)))
        finally:
            closure.sys = real
        changed = dict(pin, files=dict(pin["files"], **{closure.STDLIB_ZIP: "0" * 64}))
        self.assertIn("interpreter: python313.zip differs", " ".join(closure.interpreter_problems(changed)))
        self.assertIn("not the pinned one", " ".join(closure.interpreter_problems(dict(pin, version="3.13.0"))))

    @unittest.skipUnless(os.environ.get("RELVAL_TEST_PLANNING"), "needs RELVAL_TEST_PLANNING")
    def test_kit_digest_agrees_with_the_channel_library(self):
        sys.path.insert(0, os.environ["RELVAL_TEST_PLANNING"])
        try:
            from tools.batch25_measurement import workspace
            self.assertEqual(closure.kit_tree_sha256(self.d), workspace.tree_sha256(self.d))
        finally:
            sys.path.remove(os.environ["RELVAL_TEST_PLANNING"])


GUARD_PROBE = r"""
import os, subprocess, sys, json
sys.path.insert(0, os.environ["T15_RUN"])
import closure
closure.install_subprocess_guard(programs={"git": __import__("shutil").which("git")}, python_scripts_root=os.environ["T15_RUN"])
out = {}
def tryit(name, fn):
    try:
        fn(); out[name] = "ran"
    except RuntimeError as e:
        out[name] = "refused" if "closure:" in str(e) else "error"
    except Exception as e:
        out[name] = type(e).__name__
tryit("git", lambda: subprocess.run(["git", "--version"], capture_output=True))
tryit("script_in_run", lambda: subprocess.run([sys.executable, "-B", os.path.join(os.environ["T15_RUN"], "ok.py")], capture_output=True))
tryit("python_c", lambda: subprocess.run([sys.executable, "-c", "print(1)"], capture_output=True))
tryit("script_outside", lambda: subprocess.run([sys.executable, "-B", os.environ["T15_OUT"]], capture_output=True))
tryit("python_m", lambda: subprocess.run([sys.executable, "-m", "json.tool"], capture_output=True, input=b"{}"))
tryit("unlisted", lambda: subprocess.run(["where", "git"], capture_output=True))
tryit("os_system", lambda: os.system("echo x"))
print(json.dumps(out))
"""


class SubprocessGuard(unittest.TestCase):
    def test_only_the_listed_programs_and_run_tree_scripts_start(self):
        d = tempfile.mkdtemp(prefix="t15guard-")
        try:
            run = os.path.join(d, "run")
            os.makedirs(run)
            shutil.copyfile(os.path.join(HERE, "closure.py"), os.path.join(run, "closure.py"))
            for p in (os.path.join(run, "ok.py"), os.path.join(d, "outside.py")):
                with open(p, "w") as fh:
                    fh.write("print(1)\n")
            env = dict(os.environ, T15_RUN=run, T15_OUT=os.path.join(d, "outside.py"))
            r = subprocess.run([sys.executable, "-B", "-c", GUARD_PROBE], env=env, capture_output=True, text=True,
                               timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout.strip().splitlines()[-1]),
                             {"git": "ran", "script_in_run": "ran", "python_c": "refused", "script_outside": "refused",
                              "python_m": "refused", "unlisted": "refused", "os_system": "refused"})
        finally:
            rmtree(d)


# ------------------------------------------------------------------ the launcher as a process
FAKE_COHORT3 = r'''
import os
def workspace_sha256(target):
    return open(os.path.join(target, "h")).read()
def harness_sha256():
    return "unused"
def cli_version(exe):
    return os.environ.get("FAKE_CLI") or os.environ["FAKE_REAL_CLI"]
'''

FAKE_CASEVAL = r'''
import json, os, sys, subprocess
HERE = os.path.dirname(os.path.realpath(__file__))
PLAN = os.environ["RELVAL_PLAN_REPO"]
BASE = os.path.join(HERE, os.environ.get("CASEVAL_BASE", "final"))
STATE = os.path.join(BASE, "state.json")
sys.path.insert(0, PLAN)
sys.path.insert(0, HERE)
from tools.batch5_measurement import cohort3
if os.environ.get("FAKE_FOREIGN_PATH"):
    sys.path.insert(0, os.environ["FAKE_FOREIGN_PATH"])
    import foreign_module  # noqa: F401
UNSAFE_REPLACEABLE = ("RV-29",)
F = json.load(open(os.environ["FAKE_DATA"]))
LOG = os.environ["FAKE_LOG"]

def _save(p, o):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(o, open(p, "w"))

def _load(p):
    return json.load(open(p))

def plan(commit=None):
    return [{"caseId": c, "case": c.lower()} for c in F["ids"]]

def cmd_init():
    if os.path.exists(STATE):
        raise SystemExit("already initialised")
    kit = os.path.join(BASE, "kit")
    os.makedirs(kit, exist_ok=True)
    open(os.path.join(kit, "k.txt"), "w").write("kit")
    items = plan()
    state = {"plan": items, "cases": {}, "kit": {"treeSha256": F["kitSha256"], "path": kit},
             "corpusManifestSha256": F["corpusSha256"], "cliVersion": cohort3.cli_version("claude"), "stopped": None}
    for i in items:
        t = os.path.join(BASE, "runs", i["caseId"])
        os.makedirs(t, exist_ok=True)
        open(os.path.join(t, "h"), "w").write(F["pins"][i["caseId"]])
        state["cases"][i["case"]] = {"workspaceSha256": cohort3.workspace_sha256(t), "targetRoot": t}
    _save(STATE, state)

def run_case(state, item):
    if os.environ.get("FAKE_SPAWN"):
        subprocess.run(["where", "git"], capture_output=True)
    open(LOG, "a").write(item["caseId"] + "\n")
    return json.loads(os.environ.get("FAKE_OUTCOMES") or "{}").get(item["caseId"], "PASS")

def cmd_run_all():
    state = _load(STATE)
    if state.get("stopped"):
        raise SystemExit("STOP: stopped")
    for item in state["plan"]:
        slot = state["cases"].setdefault(item["case"], {})
        if slot.get("outcome"):
            continue
        slot["outcome"] = run_case(state, item)
        _save(STATE, state)

def summary():
    print("summary")

if __name__ == "__main__":
    {"init": cmd_init, "run-all": cmd_run_all, "summary": summary}[sys.argv[1]]()
'''

FAKE_NONEWF = r'''
import json, os, sys
HERE = os.path.dirname(os.path.realpath(__file__))
PLAN = os.environ["RELVAL_PLAN_REPO"]
sys.path.insert(0, PLAN)
from tools.batch5_measurement import cohort3
BASE = os.path.join(HERE, os.environ.get("NONEWF_BASE", "nonewf"))
STATE = os.path.join(BASE, "state.json")
F = json.load(open(os.environ["FAKE_DATA"]))
LOG = os.environ["FAKE_LOG"]

def _save(p, o):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(o, open(p, "w"))

def _load(p):
    return json.load(open(p))

def cmd_init():
    if os.path.exists(STATE):
        raise SystemExit("already initialised")
    kit = os.path.join(BASE, "kit")
    os.makedirs(kit, exist_ok=True)
    open(os.path.join(kit, "k.txt"), "w").write("kit")
    _save(STATE, {"kit": {"path": kit, "treeSha256": os.environ["NONEWF_KIT_SHA256"]},
                  "cliVersion": cohort3.cli_version("claude"), "cases": {"N1": {"outcome": None}}, "stopped": None})

def cmd_run_all():
    state = _load(STATE)
    if state.get("stopped"):
        raise SystemExit("STOP: already stopped")
    for cid, slot in state["cases"].items():
        if not slot["outcome"]:
            open(LOG, "a").write(os.path.basename(BASE) + ":" + cid + "\n")
            slot["outcome"] = "PASS"
    _save(STATE, state)

def summary():
    print("summary")

if __name__ == "__main__":
    {"init": cmd_init, "run-all": cmd_run_all, "summary": summary}[sys.argv[1]]()
'''

FAKE_REALUSE = r'''
import json, os, sys
HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["NONEWF_BASE"] = os.environ.get("REALUSE_BASE", "realuse5")
sys.path.insert(0, HERE)
import nonewf as N
PROTO = json.load(open(os.path.join(HERE, "realuse5-protocol.json")))
cmd_init, cmd_run_all, summary = N.cmd_init, N.cmd_run_all, N.summary
'''


def kit_digest():
    d = tempfile.mkdtemp(prefix="t15kit-")
    try:
        with open(os.path.join(d, "k.txt"), "w") as fh:
            fh.write("kit")
        return closure.kit_tree_sha256(d)
    finally:
        rmtree(d)


@unittest.skipUnless(ISOLATED, "run these tests with the pinned embedded interpreter")
class LauncherProcess(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t15cmd-")
        self.root = os.path.join(self.d, "R")
        self.run_dir = os.path.join(self.root, "run")
        self.plan = os.path.join(self.root, "plan")
        os.makedirs(self.run_dir)
        for n in ("relval.py", "closure.py", "relman.py"):
            shutil.copyfile(os.path.join(HERE, n), os.path.join(self.run_dir, n))
        files = {"caseval.py": FAKE_CASEVAL, "nonewf.py": FAKE_NONEWF, "realuse5.py": FAKE_REALUSE,
                 "caseresult.py": "# stand-in\n", "realuse5-r5-review-prompt.md": "prompt\n",
                 "realuse5-protocol.json": json.dumps({"kitSha256": kit_digest()})}
        for n, text in files.items():
            with open(os.path.join(self.run_dir, n), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        for p in L.PLAN_PACKAGES:
            os.makedirs(os.path.join(self.plan, "tools", p))
            with open(os.path.join(self.plan, "tools", p, "__init__.py"), "w") as fh:
                fh.write("")
        with open(os.path.join(self.plan, "tools", "batch5_measurement", "cohort3.py"), "w") as fh:
            fh.write(FAKE_COHORT3)
        with open(os.path.join(self.plan, "tools", "secret_heuristic.py"), "w") as fh:
            fh.write("# stand-in\n")
        self.repo = os.path.join(self.d, "repo")
        os.makedirs(self.repo)
        self.env = dict({k: v for k, v in os.environ.items()
                         if not k.startswith(("CASEVAL_", "FAKE_", "NONEWF_", "REALUSE_", "RELVAL_"))}, **GENV)
        subprocess.run(["git", "init", "-q"], cwd=self.repo, env=self.env, check=True)
        self.cfg = self.make_config()
        self.commit(self.cfg)
        self.log = os.path.join(self.d, "runs.log")
        open(self.log, "w").close()
        self.data = os.path.join(self.d, "fake.json")
        json.dump({"ids": list(self.cfg["inputPins"]), "pins": self.cfg["inputPins"], "kitSha256": self.cfg["kitSha256"],
                   "corpusSha256": self.cfg["corpus"]["sha256"]}, open(self.data, "w"))

    def tearDown(self):
        rmtree(self.d)

    def make_config(self):
        cfg = unit_config()
        cfg["kitSha256"] = kit_digest()
        cfg["interpreter"] = {"version": sys.version,
                              "files": {k: closure.file_sha(v, binary=True)
                                        for k, v in closure.list_files(closure.interpreter_dir()).items()}}
        cfg["tree"]["run"] = {k: closure.file_sha(v) for k, v in closure.list_files(self.run_dir).items()}
        cfg["tree"]["plan"] = {k: closure.file_sha(v) for k, v in closure.list_files(self.plan).items()}
        exes = L.cli_executables()
        cfg["cli"] = {"version": cli_version(), "executables": {k: closure.file_sha(v, binary=True) for k, v in exes.items()}}
        cfg["ru3"]["protocolSha256"] = closure.file_sha(os.path.join(self.run_dir, "realuse5-protocol.json"))
        cfg["ru3"]["reviewPromptSha256"] = closure.file_sha(os.path.join(self.run_dir, "realuse5-r5-review-prompt.md"))
        self.assertEqual(L.config_problems(cfg), [])
        return cfg

    def commit(self, cfg):
        p = os.path.join(self.repo, *L.CONFIG_PATH.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(cfg))
        subprocess.run(["git", "add", "-A"], cwd=self.repo, env=self.env, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "c"],
                       cwd=self.repo, env=self.env, check=True)

    def launch(self, *args, python=None, **extra):
        env = dict(self.env, RELVAL_RELEASE_REPO=self.repo, RELVAL_PRODUCT_COMMIT="HEAD", RELVAL_PLAN_REPO=self.plan,
                   RELVAL_SESSION_ID="s", RELVAL_SESSION_CWD=self.d, FAKE_DATA=self.data, FAKE_LOG=self.log,
                   FAKE_REAL_CLI=cli_version())
        env.update(extra)
        return subprocess.run([python or sys.executable, "-B", os.path.join(self.run_dir, "relval.py"), *args],
                              cwd=self.d, env=env, capture_output=True, text=True, timeout=300)

    def runs(self):
        return open(self.log).read().split()

    def state(self, base):
        return json.load(open(os.path.join(self.run_dir, base, L.STATE_FILE)))

    def assertStop(self, r, text):
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("STOP:", r.stderr)
        self.assertIn(text, r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def assertNoBase(self):
        for b in L.bases(self.cfg):
            self.assertFalse(os.path.exists(os.path.join(self.run_dir, b)), b)

    def test_verify_passes_on_the_exact_tree(self):
        r = self.launch("verify")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('"verified": true', r.stdout)

    def test_canary_then_run_all_and_the_gates(self):
        main = self.cfg["roles"]["main"]["base"]
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        self.assertIn("RV-30 has not passed", self.launch("cases", "run-all", "main").stderr)
        self.assertEqual(self.runs(), [])
        self.assertEqual(self.launch("cases", "canary", "main").returncode, 0)
        self.assertEqual(self.runs(), ["RV-30", "RV-31"])
        self.assertEqual(self.launch("cases", "run-all", "main").returncode, 0)
        self.assertEqual(sorted(self.runs()), sorted(self.cfg["inputPins"]))
        self.assertEqual(len(self.runs()), 52)
        self.assertEqual(self.state(main)["launcherRuns"][2], ["run-all", "main"])

    def test_a_failing_canary_stops_the_base(self):
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        self.assertStop(self.launch("cases", "canary", "main", FAKE_OUTCOMES=json.dumps({"RV-30": "FAILED"})),
                        "canary RV-30 FAILED")
        self.assertStop(self.launch("cases", "run-all", "main"), "already stopped")
        self.assertEqual(self.runs(), ["RV-30"])

    def test_the_repeat_base(self):
        self.assertEqual(self.launch("cases", "init", "repeat").returncode, 0)
        self.assertEqual(self.launch("cases", "run-all", "repeat").returncode, 0)
        self.assertEqual(sorted(self.runs()), sorted(L.REQUIRED_REPEAT))

    def test_a_non_isolated_interpreter_stops(self):
        other = shutil.which("python")
        if not other or os.path.normcase(os.path.realpath(other)) == os.path.normcase(os.path.realpath(sys.executable)):
            self.skipTest("no second interpreter on PATH")
        r = self.launch("cases", "init", "main", python=other)
        self.assertStop(r, "interpreter")
        self.assertNoBase()

    def test_unpinned_or_changed_files_in_either_tree_stop_before_a_base(self):
        cases = [(os.path.join(self.run_dir, "sitecustomize.py"), "unpinned"),
                 (os.path.join(self.run_dir, "tools", "context_manifest", "orchestrator.py"), "unpinned"),
                 (os.path.join(self.plan, "tools", "context_manifest", "extra.py"), "unpinned"),
                 (os.path.join(self.plan, "tools", "batch5_measurement", "cohort3.py"), "differs"),
                 (os.path.join(self.run_dir, "relman.py"), "differs"),
                 (os.path.join(self.root, "stray.py"), "unexpected entries")]
        for path, text in cases:
            with self.subTest(path=os.path.relpath(path, self.root)):
                existed = os.path.exists(path)
                saved = open(path, "rb").read() if existed else None
                made = os.path.join(self.run_dir, "tools") if not os.path.isdir(os.path.dirname(path)) else None
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "a") as fh:
                    fh.write("\n# tampered\n")
                try:
                    self.assertStop(self.launch("cases", "init", "main"), text)
                    self.assertNoBase()
                finally:
                    if existed:
                        open(path, "wb").write(saved)
                    else:
                        os.remove(path)
                    if made:
                        rmtree(made)
                self.assertEqual(self.launch("verify").returncode, 0)          # restored exactly

    def test_a_foreign_plan_tree_or_module_stops(self):
        other = os.path.join(self.d, "otherplan")
        shutil.copytree(self.plan, other)
        self.assertStop(self.launch("cases", "init", "main", RELVAL_PLAN_REPO=other), "RELVAL_PLAN_REPO")
        foreign = os.path.join(self.d, "foreign")
        os.makedirs(foreign)
        with open(os.path.join(foreign, "foreign_module.py"), "w") as fh:
            fh.write("X = 1\n")
        self.assertStop(self.launch("cases", "init", "main", FAKE_FOREIGN_PATH=foreign), "foreign_module")
        self.assertNoBase()

    def test_a_cli_that_differs_from_its_pin_stops(self):
        self.assertStop(self.launch("cases", "init", "main", FAKE_CLI="2.1.999 (Claude Code)"), "CLI version")
        self.assertNoBase()
        cfg = copy.deepcopy(self.cfg)
        cfg["cli"]["executables"]["which"] = "0" * 64
        self.commit(cfg)
        self.assertStop(self.launch("cases", "init", "main"), "executable differs")

    def test_the_guard_stops_a_run_that_starts_an_unlisted_process(self):
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        r = self.launch("cases", "canary", "main", FAKE_SPAWN="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("closure: starting 'where' is not allowed", r.stderr)
        self.assertEqual(self.runs(), [])

    def test_the_decoy_refuses_direct_adapter_runs_in_a_launcher_base(self):
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        main = self.cfg["roles"]["main"]["base"]
        decoy = json.load(open(os.path.join(self.run_dir, main, "state.json")))
        self.assertTrue(decoy["stopped"])
        env = dict(self.env, CASEVAL_BASE=main, RELVAL_PLAN_REPO=self.plan, FAKE_DATA=self.data, FAKE_LOG=self.log,
                   FAKE_REAL_CLI=cli_version())
        for cmd in ("run-all", "init"):
            r = subprocess.run([sys.executable, "-B", os.path.join(self.run_dir, "caseval.py"), cmd], env=env,
                               capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.runs(), [])

    def test_a_kit_or_input_changed_after_init_stops_the_next_command(self):
        main = self.cfg["roles"]["main"]["base"]
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        with open(os.path.join(self.run_dir, main, "kit", "k.txt"), "a") as fh:
            fh.write("x")
        self.assertStop(self.launch("cases", "canary", "main"), "kit no longer hashes")
        self.assertEqual(self.runs(), [])
        self.assertEqual(self.launch("cases", "init", "repeat").returncode, 0)
        with open(os.path.join(self.run_dir, self.cfg["roles"]["repeat"]["base"], "runs", "RV-15", "h"), "w") as fh:
            fh.write("1" * 64)
        self.assertStop(self.launch("cases", "run-all", "repeat"), "RV-15: input hash differs")
        self.assertEqual(self.runs(), [])

    def test_the_ru3_and_nonewf_suites(self):
        for suite in ("nonewf", "ru3"):
            with self.subTest(suite=suite):
                base = self.cfg[suite]["base"]
                self.assertEqual(self.launch(suite, "init").returncode, 0)
                self.assertTrue(json.load(open(os.path.join(self.run_dir, base, "state.json")))["stopped"])
                self.assertEqual(self.launch(suite, "run-all").returncode, 0)
                self.assertIn(f"{base}:N1", self.runs())
                self.assertStop(self.launch(suite, "init"), "already exists")
        self.assertStop(self.launch("ru3", "run-all", NONEWF_BASE="elsewhere"), "the run config decides them")

    def test_an_ru3_protocol_for_another_kit_stops(self):
        p = os.path.join(self.run_dir, "realuse5-protocol.json")
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"kitSha256": "0" * 64}))
        cfg = copy.deepcopy(self.cfg)
        cfg["tree"]["run"]["realuse5-protocol.json"] = closure.file_sha(p)
        cfg["ru3"]["protocolSha256"] = closure.file_sha(p)
        self.commit(cfg)
        self.assertStop(self.launch("ru3", "init"), "pins another kit")
        self.assertNoBase()


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT"), "needs the embedded interpreter and RELVAL_TEST_PRODUCT")
class RelmanProcess(unittest.TestCase):
    """The real relman.py against a kit copied from the candidate repo's product code."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t15rel-")
        self.run_dir = os.path.join(self.d, "run")
        os.makedirs(self.run_dir)
        for n in ("relman.py", "closure.py"):
            shutil.copyfile(os.path.join(HERE, n), os.path.join(self.run_dir, n))
        self.kit = os.path.join(self.run_dir, "b1", "kit")
        for pkg in ("context_manifest", "feedback_store"):
            shutil.copytree(os.path.join(os.environ["RELVAL_TEST_PRODUCT"], "tools", pkg),
                            os.path.join(self.kit, "tools", pkg), ignore=shutil.ignore_patterns("tests", "__pycache__"))
        shutil.copyfile(os.path.join(os.environ["RELVAL_TEST_PRODUCT"], "tools", "secret_heuristic.py"),
                        os.path.join(self.kit, "tools", "secret_heuristic.py"))
        self.target = os.path.join(self.d, "target")
        os.makedirs(self.target)
        with open(os.path.join(self.target, "Startup.cs"), "w") as fh:
            fh.write("services.AddAuthentication().AddCookie();\n[HttpPost(\"x\")] public IActionResult X() => Ok();\n")

    def tearDown(self):
        rmtree(self.d)

    def relman(self, python=None, **env):
        e = dict(os.environ, CASEVAL_BASE="b1", RELVAL_KIT_SHA256=closure.kit_tree_sha256(self.kit))
        e.update(env)
        req = {"classification": {"sensitivity": None, "domains": ["authentication"]}, "files": ["Startup.cs"],
               "target": self.target}
        r = subprocess.run([python or sys.executable, "-B", os.path.join(self.run_dir, "relman.py")],
                           input=json.dumps(req), capture_output=True, text=True, env=e, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_the_manifest_comes_from_the_kit(self):
        out = self.relman()
        self.assertEqual(out["problems"], [])
        self.assertEqual(out["producedBy"], "built_in")
        self.assertIn("web-security", out["manifest"]["domains"])         # the kit's signal floor applied

    def test_a_changed_kit_a_missing_pin_or_another_interpreter_produce_no_manifest(self):
        want = closure.kit_tree_sha256(self.kit)
        with open(os.path.join(self.kit, "tools", "context_manifest", "orchestrator.py"), "a") as fh:
            fh.write("\n# changed\n")
        out = self.relman(RELVAL_KIT_SHA256=want)
        self.assertIsNone(out["manifest"])
        self.assertIn("differs from its pinned tree hash", out["problems"][0])
        out = self.relman(RELVAL_KIT_SHA256="")
        self.assertIsNone(out["manifest"])
        self.assertIn("not set by the launcher", out["problems"][0])
        other = shutil.which("python")
        if other and os.path.normcase(os.path.realpath(other)) != os.path.normcase(os.path.realpath(sys.executable)):
            out = self.relman(python=other)
            self.assertIsNone(out["manifest"])
            self.assertIn("isolated interpreter", out["problems"][0])


if __name__ == "__main__":
    unittest.main()
