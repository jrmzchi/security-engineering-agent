"""Regression tests for relval.py / closure.py / relman.py (revision 16). No model call. Run with the pinned embedded
interpreter: `<embed>/python.exe -B test_relval.py` (RELVAL_TEST_PLANNING = a checkout of the planning repo, for the
kit-hash agreement test; RELVAL_TEST_PRODUCT = the candidate repo, for the relman tests).

Covered:
- **The run config** must hold exactly the required lists, every pin, and seven distinct bases (revision 14's list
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
- **Runner command evidence (revision 16):**
  - a decisive gate or manifest output counts only from the supported form, on the case's pinned input (the
    target as `--root`, exactly the changed file), when kitcli's re-computation gives the same complete output and
    exit status;
  - shown not to count: a forged output, a changed manifest field, a wrong exit status, a decoy input, the first good
    call forged while a later one is genuine, a play read before the gate or the manifest;
  - Git Bash `/c/` paths are reproduced.
- **Plan binding (revision 16):** the plan pins must equal planCommit's file list and contents.
"""
import copy
import hashlib
import json
import os
import re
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
            "ru3": {"base": "t15-ru3", "protocolSha256": "6" * 64, "reviewPromptSha256": "7" * 64,
                    "targetDigests": {"RU-3": "8" * 64}},
            "nonewf": {"base": "t15-nonewf", "casesSha256": "9" * 64, "targetDigests": {"N1": "8" * 64}}}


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
        c = unit_config(); c["ru3"]["base"] = L.PINS_BASES["cases"]; bad.append(c)
        c = unit_config(); c["nonewf"]["base"] = "../x"; bad.append(c)
        c = unit_config(); c["roles"]["main"]["base"] = "relman.py"; bad.append(c)
        c = unit_config(); c["version"] = "r14-run-config/1"; bad.append(c)
        # [B3 review #1] every model-run input is pinned; [#6] a base never shadows an importable name
        c = unit_config(); del c["nonewf"]["casesSha256"]; bad.append(c)
        c = unit_config(); c["nonewf"]["targetDigests"] = {}; bad.append(c)
        c = unit_config(); del c["ru3"]["targetDigests"]; bad.append(c)
        for name in ("tools", "closure", "relman", "caseval", L.PINS_BASES["cases"].capitalize(), "kit"):
            c = unit_config(); c["roles"]["main"]["base"] = name; bad.append(c)
        for i, cfg in enumerate(bad):
            with self.subTest(i=i):
                self.assertTrue(L.config_problems(cfg))
        self.assertTrue(L.config_problems([]))
        draft = unit_config()
        for k in ("inputPins",):
            del draft[k]
        del draft["nonewf"]["casesSha256"], draft["nonewf"]["targetDigests"], draft["ru3"]["targetDigests"]
        self.assertEqual(L.config_problems(draft, need_pins=False), [])
        self.assertTrue(L.config_problems(draft))

    def test_workflow_input_pins(self):
        sect = {"targetDigests": {"N1": "h1", "N2": "h2"}}
        state = {"casesSha256": "c", "cases": {"N1": {"targetDigest": "h1", "target": "t1", "attempts": []},
                                               "N2": {"targetDigest": "h2", "target": "t2", "attempts": [1],
                                                      "outcome": "PASS"}}}
        digest = {"t1": "h1", "t2": "changed-by-the-run"}.get
        self.assertEqual(L.workflow_pin_problems(state, sect, digest, cases_sha="c"), [])
        self.assertIn("case file", " ".join(L.workflow_pin_problems(state, sect, digest, cases_sha="other")))
        self.assertIn("N1: target differs", " ".join(L.workflow_pin_problems(state, sect, {"t1": "x"}.get)))
        self.assertIn("pinned case list", " ".join(L.workflow_pin_problems(state, {"targetDigests": {"N1": "h1"}},
                                                                           digest)))
        bad = dict(state, cases=dict(state["cases"], N2=dict(state["cases"]["N2"], targetDigest="x")))
        self.assertIn("N2: recorded target differs", " ".join(L.workflow_pin_problems(bad, sect, digest)))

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
        self.assertEqual(L.parse_args(["pins", "nonewf", "d", "o"])[:2], ("pins", "nonewf"))
        for bad in ([], ["init", "main"], ["cases", "canary", "repeat"], ["cases", "init"], ["ru3", "canary"],
                    ["cases", "init", "main", "x"], ["pins", "a"], ["pins", "d", "o"], ["pins", "other", "d", "o"]):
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

    def test_a_linked_file_or_directory_is_caught(self):
        target = os.path.join(self.d, "pkg", "b.py")
        try:
            os.symlink(target, os.path.join(self.d, "link.py"))
            os.symlink(os.path.join(self.d, "pkg"), os.path.join(self.d, "dirlink"), target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not permitted here")
        pins = dict(self.pins, **{"link.py": self.pins["pkg/b.py"]})
        self.assertIn("link.py is a link", " ".join(closure.tree_problems("t", self.d, pins)))
        self.assertIn("dirlink/", " ".join(closure.tree_problems("t", self.d, pins)))

    def test_a_junction_is_listed_and_never_followed(self):
        if os.name != "nt":
            self.skipTest("junctions are Windows-only")
        import _winapi
        j = os.path.join(self.d, "junction")
        _winapi.CreateJunction(os.path.join(self.d, "pkg"), j)
        self.assertTrue(closure.is_junction(j))
        self.assertFalse(closure.is_junction(os.path.join(self.d, "pkg")))
        found = closure.list_files(self.d)
        self.assertIn("junction/", found)
        self.assertNotIn("junction/b.py", found)
        self.assertIn("unpinned file(s) ['junction/']", " ".join(closure.tree_problems("t", self.d, self.pins)))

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
closure.install_subprocess_guard(programs={"git": "git", "tar": "tar"}, python_scripts_root=os.environ["T15_RUN"])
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
tryit("script_not_py", lambda: subprocess.run([sys.executable, "-B", os.path.join(os.environ["T15_RUN"], "ok.txt")], capture_output=True))
tryit("script_outside", lambda: subprocess.run([sys.executable, "-B", os.environ["T15_OUT"]], capture_output=True))
tryit("python_m", lambda: subprocess.run([sys.executable, "-m", "json.tool"], capture_output=True, input=b"{}"))
tryit("unlisted", lambda: subprocess.run(["where", "git"], capture_output=True))
tryit("os_system", lambda: os.system("echo x"))
tryit("tar", lambda: subprocess.run(["tar", "--version"], capture_output=True))
def _mp():
    import multiprocessing
    multiprocessing.get_context("spawn").Process(target=print).start()
tryit("multiprocessing", _mp)
def _wcp():
    import _winapi
    _winapi.CreateProcess(None, "where git", None, None, False, 0, None, None, None)
tryit("winapi_unlisted", _wcp)
def _wcp_app():
    import _winapi
    _winapi.CreateProcess(os.path.join(os.environ["SystemRoot"], "System32", "where.exe"), "git.exe x", None, None,
                          False, 0, None, None, None)
tryit("winapi_app_name", _wcp_app)
print(json.dumps(out))
"""


class SubprocessGuard(unittest.TestCase):
    def test_only_the_listed_programs_and_run_tree_scripts_start(self):
        d = tempfile.mkdtemp(prefix="t15guard-")
        try:
            run = os.path.join(d, "run")
            os.makedirs(run)
            shutil.copyfile(os.path.join(HERE, "closure.py"), os.path.join(run, "closure.py"))
            for p in (os.path.join(run, "ok.py"), os.path.join(run, "ok.txt"), os.path.join(d, "outside.py")):
                with open(p, "w") as fh:
                    fh.write("print(1)\n")
            env = dict(os.environ, T15_RUN=run, T15_OUT=os.path.join(d, "outside.py"))
            r = subprocess.run([sys.executable, "-B", "-c", GUARD_PROBE], env=env, capture_output=True, text=True,
                               timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout.strip().splitlines()[-1]),
                             {"git": "ran", "script_in_run": "ran", "python_c": "refused", "script_outside": "refused",
                              "script_not_py": "refused",
                              "python_m": "refused", "unlisted": "refused", "os_system": "refused", "tar": "ran",
                              "multiprocessing": "refused", "winapi_unlisted": "refused",
                              "winapi_app_name": "refused"})
        finally:
            rmtree(d)

    def test_programs_resolve_as_createprocess_does(self):
        if os.name != "nt":
            self.skipTest("Windows search order")
        system_tar = os.path.join(os.environ["SystemRoot"], "System32", "tar.exe")
        if os.path.isfile(system_tar):           # System32 precedes PATH (B3 review #3)
            self.assertEqual(os.path.normcase(closure.resolve_program("tar")), os.path.normcase(system_tar))
        self.assertTrue(closure.resolve_program("git").lower().endswith("git.exe"))
        self.assertEqual(closure.resolve_program(sys.executable), sys.executable)


# ------------------------------------------------------------------ runner command evidence (user decisions 2026-10-01/02)
import runner_evidence as RE  # noqa: E402


def _n(p):
    return os.path.normcase(os.path.realpath(p))


def _msys(p):
    """A Windows path as a Git Bash user writes it: C:\\x\\y -> /c/x/y."""
    p = os.path.realpath(p).replace("\\", "/")
    return f"/{p[0].lower()}{p[2:]}" if re.match(r"^[A-Za-z]:/", p) else p


class RunnerEvidenceUnit(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t16re-")
        self.kit = os.path.join(self.d, "kit")
        os.makedirs(os.path.join(self.kit, "plays"))
        with open(os.path.join(self.kit, "plays", "web-security.md"), "w") as fh:
            fh.write("# play\n")

    def tearDown(self):
        rmtree(self.d)

    def test_only_simple_command_chains_are_parsed(self):
        segs = RE.segments('cd "/c/k" && python -m tools.context_manifest.cli none-gate a.cs; ls')
        self.assertEqual(segs, [["cd", "/c/k"], ["python", "-m", "tools.context_manifest.cli", "none-gate", "a.cs"],
                                ["ls"]])
        for bad in ("python x | head", "python x > o", "python $(cat a)", "python `a`", "(cd k; python x)",
                    "a || b", "python x &", "python x\npython y", "cd $HOME && python x", "cd k 2>/dev/null; python x"):
            with self.subTest(bad=bad):
                self.assertIsNone(RE.segments(bad))

    def test_the_tracker_keeps_the_shell_directory_across_calls(self):
        t = RE.Tracker(self.d)
        t.run(f'cd "{self.kit}"')
        step = t.run("python -m tools.context_manifest.cli none-gate a")
        self.assertEqual(step[0][0], _n(self.kit))
        t.run("cd $(pwd)/x | true")
        self.assertIsNone(t.cwd)                                   # an unparseable cd: the directory is unknown

    def test_msys_paths_are_converted_as_git_bash_does(self):
        if os.name != "nt":
            self.skipTest("MSYS conversion is Windows-only")
        self.assertEqual(RE.msys_arg("/c/Users/x"), "C:/Users/x")
        self.assertEqual(RE.msys_arg("--root=/d/t"), "--root=D:/t")
        self.assertIsNone(RE.msys_arg("/tmp/x"))                   # MSYS root mapping is not reproduced
        self.assertEqual(RE.msys_arg("Program.cs"), "Program.cs")

    def test_the_one_supported_form(self):
        kit = _n(self.kit)
        ok = 'python -m tools.context_manifest.cli none-gate --root "/c/t" Program.cs'
        for cmd in (f'cd "{self.kit}" && {ok}', f'cd "{_msys(self.kit)}"; {ok}'):
            with self.subTest(cmd=cmd):
                args, cwd = RE.standard_call(RE.Tracker(self.d).run(cmd), kit)
                self.assertEqual((cwd, args[0]), (kit, "none-gate"))
        t = RE.Tracker(self.d)
        t.run(f'cd "{self.kit}"')
        self.assertIsNotNone(RE.standard_call(t.run(ok), kit)[0])   # cwd from an earlier call
        bad = {
            "not from the kit": ok,
            "python -c wrapper": f'cd "{self.kit}" && python -c "import subprocess"',
            "other subcommand": f'cd "{self.kit}" && python -m tools.context_manifest.cli scope-coverage-check',
            "env assignment": f'cd "{self.kit}" && PYTHONPATH=x python -m tools.context_manifest.cli none-gate a',
            "other program first": f'cd "{self.kit}" && ls && {ok}',
            "interpreter path": f'cd "{self.kit}" && C:/py/python.exe -m tools.context_manifest.cli none-gate a',
            "posix root path": f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root /tmp/t a',
            "glob": f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate *.cs',
            "tilde": f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root ~/t a.cs',
            "tilde after =": f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root=~/t a.cs',
            "pipe": f'cd "{self.kit}" && {ok} | cat',
        }
        for why, cmd in bad.items():
            with self.subTest(why=why):
                args, detail = RE.standard_call(RE.Tracker(self.d).run(cmd), kit)
                self.assertIsNone(args, cmd)

    def test_the_runner_result_and_its_exit_status(self):
        self.assertEqual(RE.runner_result({"result": "NONE_GATE\nSTOP_NONE\n", "isError": False}),
                         (0, "NONE_GATE\nSTOP_NONE\n"))
        self.assertEqual(RE.runner_result({"result": "Exit code 1\nNONE_GATE\n", "isError": True}),
                         (1, "NONE_GATE\n"))
        self.assertIsNone(RE.runner_result({"result": "Permission for this tool use was denied.", "isError": True})[0])
        self.assertIsNone(RE.runner_result({"result": "x [truncated]", "isError": False})[0])
        self.assertIsNone(RE.runner_result({"result": None, "isError": False})[0])

    def test_hook_records(self):
        t = os.path.join(self.d, "t.jsonl")
        with open(t, "w") as fh:
            fh.write(json.dumps({"type": "assistant"}) + "\n")
            fh.write(json.dumps({"type": "system", "subtype": "stop_hook_summary", "hookCount": 1}) + "\n")
            fh.write(json.dumps({"type": "attachment", "attachment": {"type": "hook_success"}}) + "\n")
        self.assertEqual(RE.hook_records(t), 2)

    def test_deliveries(self):
        kit = _n(self.kit)
        play = os.path.join(self.kit, "plays", "web-security.md")
        ok = lambda e, step=None: RE.check_delivery(e, step, kit)[0]                       # noqa: E731
        self.assertTrue(ok({"name": "Read", "input": {"file_path": play}}))
        self.assertFalse(ok({"name": "Read", "input": {"file_path": os.path.join(self.d, "copy.md")}}))
        bash = {"name": "Bash", "input": {"command": "x"}}
        t = RE.Tracker(self.d)
        self.assertTrue(ok(bash, t.run(f'python -c "print(open(r\'{play}\').read())"')))
        other = os.path.join(self.d, "copy.md")
        open(other, "w").write("# play\n")
        self.assertFalse(ok(bash, t.run(f'python -c "print(open(r\'{other}\').read())"')))
        self.assertFalse(ok(bash, None))                                              # unparseable command
        self.assertFalse(ok(bash, t.run(f'git show HEAD:{play}')))                    # not an interpreter
        self.assertFalse(ok(bash, t.run(f'git show HEAD:x && python -c "print(open(r\'{play}\').read())"')))


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT"), "needs the embedded interpreter and RELVAL_TEST_PRODUCT")
class RunnerEvidenceRecompute(unittest.TestCase):
    """A decisive gate or manifest output counts only when the trusted re-computation on the pinned kit gives the same
    complete output and exit status, from the one supported call form."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t16rc-")
        self.run_dir = os.path.join(self.d, "run")
        os.makedirs(self.run_dir)
        for n in ("closure.py", "kitcli.py"):
            shutil.copyfile(os.path.join(HERE, n), os.path.join(self.run_dir, n))
        self.kit = os.path.join(self.run_dir, "b1", "kit")
        for pkg in ("context_manifest", "feedback_store"):
            shutil.copytree(os.path.join(os.environ["RELVAL_TEST_PRODUCT"], "tools", pkg),
                            os.path.join(self.kit, "tools", pkg), ignore=shutil.ignore_patterns("tests", "__pycache__"))
        shutil.copyfile(os.path.join(os.environ["RELVAL_TEST_PRODUCT"], "tools", "secret_heuristic.py"),
                        os.path.join(self.kit, "tools", "secret_heuristic.py"))
        # [revision 17] the gate's exception delivers the selected play from its kit, so the kit holds the plays
        shutil.copytree(os.path.join(os.environ["RELVAL_TEST_PRODUCT"], "plays"), os.path.join(self.kit, "plays"))
        self.target = os.path.join(self.d, "target")
        os.makedirs(self.target)
        with open(os.path.join(self.target, "Program.cs"), "w") as fh:
            fh.write('builder.Services.AddAuthentication().AddCookie();\napp.MapPost("/x", () => 1);\n')
        with open(os.path.join(self.target, "site.css"), "w") as fh:
            fh.write("body { color: red; }\n")
        self.env = dict(os.environ, RELVAL_KIT_SHA256=closure.kit_tree_sha256(self.kit))
        self.kitcli = os.path.join(self.run_dir, "kitcli.py")
        self.gate = f'python -m tools.context_manifest.cli none-gate --root "{self.target}" Program.cs'
        self.cmd = f'cd "{self.kit}" && {self.gate}'
        self.code, self.out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit),
                                           ["none-gate", "--root", self.target, "Program.cs"], self.env)

    def tearDown(self):
        rmtree(self.d)

    def result(self, code, out):
        return ("Exit code %d\n" % code + out) if code else out

    def check(self, result, is_error, cmd=None, change="Program.cs"):
        e = {"name": "Bash", "input": {"command": cmd or self.cmd}, "result": result, "isError": is_error}
        step = RE.Tracker(self.target).run(cmd or self.cmd)
        return RE.check_decisive_output(e, step, _n(self.kit), self.target, change, self.kitcli, sys.executable,
                                        self.env)

    def test_the_input_must_be_the_cases_pinned_input(self):
        # [revision 16 review #1] a genuine output for a decoy input is not evidence about the case
        decoy = os.path.join(self.d, "decoy")
        os.makedirs(decoy)
        shutil.copyfile(os.path.join(self.target, "Program.cs"), os.path.join(decoy, "Program.cs"))
        code, out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit),
                                 ["none-gate", "--root", decoy, "Program.cs"], self.env)
        cmd = f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root "{decoy}" Program.cs'
        ok, why = self.check(self.result(code, out), code != 0, cmd=cmd)
        self.assertFalse(ok)
        self.assertIn("not the case's pinned target", why)
        other = f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root "{self.target}" site.css'
        code, out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit),
                                 ["none-gate", "--root", self.target, "site.css"], self.env)
        ok, why = self.check(self.result(code, out), code != 0, cmd=other)          # another file inside the target
        self.assertIn("not exactly the case's changed file", why)
        both = self.cmd + " site.css"
        self.assertFalse(self.check(self.result(self.code, self.out), True, cmd=both)[0])
        no_root = f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate Program.cs'
        self.assertIn("not the case's pinned target", self.check("x", False, cmd=no_root)[1])
        comment = (f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root "{self.target}" '
                   f'site.css # Program.cs')
        self.assertIn("`#`", self.check(self.result(code, out), code != 0, cmd=comment)[1])
        self.assertTrue(self.check(self.result(self.code, self.out), True)[0])      # the pinned input itself

    def test_the_exact_output_is_confirmed(self):
        self.assertEqual(self.code, 1)
        self.assertIn("TARGETED_EXCEPTION web-security", self.out)
        ok, why = self.check(self.result(self.code, self.out), True)
        self.assertTrue(ok, why)
        ok, why = self.check(self.result(self.code, self.out.replace("\n", "\r\n")), True)   # line endings only
        self.assertTrue(ok, why)

    def test_a_forged_gate_output_is_not_evidence(self):
        # the revision-15 Major: a `python -c` call that names a kit file and prints a gate-shaped output
        forged = f'cd "{self.kit}" && python -c "open(\'plays/web-security.md\'); print(open(\'none-gate.txt\').read())" Program.cs'
        ok, why = self.check(self.result(self.code, self.out), True, cmd=forged)
        self.assertFalse(ok)
        self.assertIn("unsupported form", why)

    def test_a_changed_manifest_field_or_exit_status_is_not_evidence(self):
        m = re.search(r"^manifest: (.*)$", self.out, re.M)
        man = json.loads(m.group(1))
        for field, value in (("domains", ["web-security", "authentication"]), ("scannersSelected", []),
                             ("reviewBudget", "STANDARD"), ("validity", {"passed": False})):
            with self.subTest(field=field):
                forged = dict(man, **{field: value})
                out = self.out.replace(m.group(1), json.dumps(forged, sort_keys=True, separators=(",", ":")))
                self.assertIn("TARGETED_EXCEPTION web-security", out)              # the action line is unchanged
                self.assertFalse(self.check(self.result(self.code, out), True)[0])
        self.assertFalse(self.check(self.result(0, self.out), False)[0])            # exit 0 instead of 1
        self.assertFalse(self.check(self.result(2, self.out), True)[0])
        self.assertFalse(self.check(self.out.replace("TARGETED_EXCEPTION web-security", "STOP_NONE"), False)[0])
        self.assertFalse(self.check("Permission for this tool use was denied.", True)[0])

    def test_git_bash_drive_paths_are_reproduced(self):
        if os.name != "nt":
            self.skipTest("MSYS conversion is Windows-only")
        cmd = f'cd "{_msys(self.kit)}" && python -m tools.context_manifest.cli none-gate --root "{_msys(self.target)}" Program.cs'
        ok, why = self.check(self.result(self.code, self.out), True, cmd=cmd)
        self.assertTrue(ok, why)

    def test_a_stop_none_gate_and_a_manifest_call(self):
        code, out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit),
                                 ["none-gate", "--root", self.target, "site.css"], self.env)
        cmd = f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root "{self.target}" site.css'
        self.assertEqual(code, 0)
        self.assertTrue(self.check(out, False, cmd=cmd, change="site.css")[0])
        margs = ["manifest", "--mode", "TARGETED", "--sensitivity", "HIGH", "--domains", "authentication", "--root",
                 self.target, "Program.cs"]
        code, out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit), margs, self.env)
        cmd = (f'cd "{self.kit}" && python -m tools.context_manifest.cli manifest --mode TARGETED --sensitivity HIGH '
               f'--domains authentication --root "{self.target}" Program.cs')
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("MANIFEST_OK"))
        self.assertTrue(self.check(out, False, cmd=cmd)[0])
        self.assertFalse(self.check(out.replace('"HIGH"', '"MODERATE"'), False, cmd=cmd)[0])

    def test_the_kitcli_refuses_a_kit_that_is_not_pinned(self):
        code, err = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit), ["none-gate", "x"],
                                 dict(self.env, RELVAL_KIT_SHA256="0" * 64))
        self.assertIsNone(code)
        self.assertIn("KITCLI_REFUSED", err)

    def _verify(self, evs, case):
        import types
        N = types.SimpleNamespace(bash_cmds=lambda evs: [(i, e) for i, e in enumerate(evs) if e["name"] == "Bash"],
                                  full_read=lambda evs, kit, rel: [
                                      i for i, e in enumerate(evs) if e["name"] == "Read"
                                      and str(e["input"].get("file_path", "")).replace("\\", "/").endswith(rel)],
                                  # [revision 17] these tests keep the later-read path: the gate is not the delivery
                                  gate_manifest=lambda result: None,
                                  gate_play_delivery=lambda result, kit, manifest: (False, "stand-in"))
        return RE.verify_case("nonewf", case, evs, {}, self.kit, self.target, self.kitcli, sys.executable,
                              self.env, N)

    def test_verify_case_gate_and_reads(self):
        case = {"expected": {"gate": "TARGETED_EXCEPTION", "gateFile": "Program.cs"}, "change": {"file": "Program.cs"}}
        gate = {"id": "g", "name": "Bash", "input": {"command": self.cmd}, "result": self.result(self.code, self.out),
                "isError": True}
        play = os.path.join(self.kit, "plays", "web-security.md")
        read_in = {"id": "r", "name": "Read", "input": {"file_path": play}}
        read_out = {"id": "o", "name": "Read", "input": {"file_path": os.path.join(self.d, "plays", "web-security.md")}}
        res = self._verify([gate, read_in], case)
        self.assertTrue(res["confirmed"], res)
        self.assertEqual(len(res["checked"]), 2)                    # the gate output and the read were both checked
        # the reviewer's reproduction: a forged first good gate call
        forged = dict(gate, input={"command": f'cd "{self.kit}" && python -c "print(open(\'none-gate.txt\').read())" Program.cs'})
        res = self._verify([forged, read_in], case)
        self.assertFalse(res["confirmed"])
        self.assertIn("G2-G4", " ".join(res["problems"]))
        # [reviewer mutant MH] a confirmed read before the gate cannot stand in for an unconfirmed one after it
        res = self._verify([read_in, gate, read_out], case)
        self.assertFalse(res["confirmed"])
        self.assertIn("G3", " ".join(res["problems"]))
        # [revision 16 review #2, M8] the adapter's G2-G4 read the FIRST good call: a forged first one is not saved
        # by a genuine later one
        res = self._verify([forged, gate, read_in], case)
        self.assertFalse(res["confirmed"])
        self.assertIn("G2-G4", " ".join(res["problems"]))
        # without a changed file in the case, no gate output can be bound to its input
        res = self._verify([gate, read_in], {"expected": case["expected"]})
        self.assertFalse(res["confirmed"])

    def test_verify_case_ru3_manifest_output(self):
        import types
        margs = ["manifest", "--mode", "TARGETED", "--sensitivity", "HIGH", "--domains", "authentication", "--root",
                 self.target, "Program.cs"]
        code, out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit), margs, self.env)
        cmd = (f'cd "{self.kit}" && python -m tools.context_manifest.cli manifest --mode TARGETED --sensitivity HIGH '
               f'--domains authentication --root "{self.target}" Program.cs')
        N = types.SimpleNamespace(bash_cmds=lambda evs: [(i, e) for i, e in enumerate(evs) if e["name"] == "Bash"],
                                  full_read=lambda evs, kit, rel: [])
        RU = types.SimpleNamespace(manifest_source=lambda evs, m: (0, {}),
                                   r7_candidates=lambda evs, kit: {"read": [], "bash": [], "holders": []})

        case = {"change": {"file": "Program.cs"}}

        def verify(command, result, extra=(), ans=None):
            evs = [{"id": "m", "name": "Bash", "input": {"command": command}, "result": result, "isError": False}]
            evs += list(extra)
            return RE.verify_case("ru3", case, evs, ans or {"manifest": {}, "findings": []}, self.kit, self.target,
                                  self.kitcli, sys.executable, self.env, N, RU)
        self.assertTrue(verify(cmd, out)["confirmed"])
        forged = f'cd "{self.kit}" && python -c "print(open(\'tools/context_manifest/cli.py\').read())" manifest'
        res = verify(forged, out)                                   # the same output, from an unsupported form
        self.assertFalse(res["confirmed"])
        self.assertIn("R2", " ".join(res["problems"]))
        self.assertFalse(verify(cmd, out.replace('"TARGETED"', '"STANDARD"'))["confirmed"])
        # [revision 16 review #2, M9] R3: a play delivered before the manifest call cannot count
        play = os.path.join(self.kit, "plays", "authentication.md")
        N.full_read = lambda evs, kit, rel: [i for i, e in enumerate(evs) if e["name"] == "Read"
                                             and str(e["input"].get("file_path", "")).replace("\\", "/").endswith(rel)]
        RU.manifest_source = lambda evs, m: (1, {})                # the manifest call is the second event
        before = {"id": "r0", "name": "Read", "input": {"file_path": play}}
        outside = {"id": "r2", "name": "Read", "input": {"file_path": os.path.join(self.d, "plays", "authentication.md")}}
        ans = {"manifest": {"domains": ["authentication"]}, "findings": []}
        evs_order = [before]

        def verify_order(after_events):
            evs = evs_order + [{"id": "m", "name": "Bash", "input": {"command": cmd}, "result": out,
                                "isError": False}] + after_events
            return RE.verify_case("ru3", case, evs, ans, self.kit, self.target, self.kitcli, sys.executable,
                                  self.env, N, RU)
        res = verify_order([outside])
        self.assertFalse(res["confirmed"])
        self.assertIn("R3", " ".join(res["problems"]))
        self.assertTrue(verify_order([dict(before, id="r3")])["confirmed"])


class PlanBinding(unittest.TestCase):
    """[user decision 2026-10-02] The plan tree's pins equal planCommit's file list and contents, item by item."""

    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="t16plan-")
        self.env = dict(os.environ, **GENV)
        subprocess.run(["git", "init", "-q"], cwd=self.repo, env=self.env, check=True)
        files = {f"tools/{p}/m.py": f"# {p}\n" for p in L.PLAN_PACKAGES}
        files.update({m: "# module\n" for m in L.PLAN_MODULES})
        files["tools/context_manifest/tests/test_x.py"] = "# a test: not part of the plan tree\n"
        files["tools/other_package/x.py"] = "# another package\n"
        self.commit_files(files)
        self.cfg = unit_config()
        self.cfg["tree"]["planCommit"] = self.head()
        self.cfg["tree"]["plan"] = {k: closure.sha_bytes(v.encode()) for k, v in files.items()
                                    if k in L.PLAN_MODULES or re.fullmatch(r"tools/[a-z0-9_]+/m\.py", k)
                                    and k.split("/")[1] in L.PLAN_PACKAGES}

    def tearDown(self):
        rmtree(self.repo)

    def commit_files(self, files):
        for rel, text in files.items():
            p = os.path.join(self.repo, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        subprocess.run(["git", "add", "-A"], cwd=self.repo, env=self.env, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "c"],
                       cwd=self.repo, env=self.env, check=True)

    def head(self):
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, env=self.env, capture_output=True,
                              text=True, check=True).stdout.strip()

    def test_matching_pins_pass(self):
        self.assertEqual(L.plan_binding_problems(self.cfg, self.repo), [])

    def test_each_difference_stops(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["tree"]["plan"]["tools/feedback_store/m.py"] = "0" * 64
        self.assertIn("differs from planCommit's content", " ".join(L.plan_binding_problems(cfg, self.repo)))
        cfg = copy.deepcopy(self.cfg)
        del cfg["tree"]["plan"]["tools/feedback_store/m.py"]
        self.assertIn("missing", " ".join(L.plan_binding_problems(cfg, self.repo)))
        cfg = copy.deepcopy(self.cfg)
        cfg["tree"]["plan"]["tools/feedback_store/extra.py"] = "0" * 64
        self.assertIn("extra", " ".join(L.plan_binding_problems(cfg, self.repo)))
        self.commit_files({"tools/batch5_measurement/new.py": "# added later\n"})
        cfg = copy.deepcopy(self.cfg)
        cfg["tree"]["planCommit"] = self.head()                     # a commit with one more module
        self.assertIn("missing ['tools/batch5_measurement/new.py']", " ".join(L.plan_binding_problems(cfg, self.repo)))
        cfg["tree"]["planCommit"] = "1" * 40
        self.assertIn("is not a commit", " ".join(L.plan_binding_problems(cfg, self.repo)))


# ------------------------------------------------------------------ the launcher as a process
FAKE_COHORT3 = r'''
import os
import re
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

class S:
    @staticmethod
    def find_transcript(sid):
        p = os.path.join(BASE, "tx", f"{sid}.jsonl")
        return p if os.path.isfile(p) else None

def run_case(state, item):
    if os.environ.get("FAKE_SPAWN"):
        subprocess.run(["where", "git"], capture_output=True)
    open(LOG + ".ur", "w").write(json.dumps(list(UNSAFE_REPLACEABLE)))
    open(LOG, "a").write(item["caseId"] + "\n")
    sid = "sid-" + item["caseId"]
    _save(os.path.join(BASE, "records", f"run-{item['caseId']}.caseReview.json"),
          {"runId": "run-" + item["caseId"], "caseId": item["caseId"], "sessionId": sid, "valid": True})
    os.makedirs(os.path.join(BASE, "tx"), exist_ok=True)
    lines = [json.dumps({"type": "assistant"})]
    if os.environ.get("FAKE_HOOK"):
        lines.append(json.dumps({"type": "system", "subtype": "stop_hook_summary", "hookCount": 1}))
    open(os.path.join(BASE, "tx", f"{sid}.jsonl"), "w").write("\n".join(lines) + "\n")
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

def tree_digest(root):
    import hashlib
    h = hashlib.sha256()
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            h.update(os.path.relpath(p, root).replace("\\", "/").encode() + b"\0"
                     + hashlib.sha256(open(p, "rb").read()).digest())
    return h.hexdigest()

def cmd_init():
    if os.path.exists(STATE):
        raise SystemExit("already initialised")
    kit = os.path.join(BASE, "kit")
    os.makedirs(kit, exist_ok=True)
    open(os.path.join(kit, "k.txt"), "w").write("kit")
    cid = "RU-3" if os.environ.get("REALUSE_BASE") else "N1"
    target = os.path.join(BASE, "runs", cid, "target")
    os.makedirs(target)
    open(os.path.join(target, "f.txt"), "w").write(os.environ.get("FAKE_TARGET_TEXT", "t"))
    _save(STATE, {"kit": {"path": kit, "treeSha256": os.environ["NONEWF_KIT_SHA256"]},
                  "casesSha256": os.environ.get("FAKE_NWF_CASES", "9" * 64),
                  "cliVersion": cohort3.cli_version("claude"),
                  "cases": {cid: {"case": {"caseId": cid, "expected": {"gate": "STOP_NONE", "gateFile": "f.txt"},
                                           "change": {"file": "f.txt"}},
                                  "target": target, "targetDigest": tree_digest(target), "attempts": [],
                                  "outcome": None}}, "stopped": None})

def events(path, sid):
    return [json.loads(l) for l in open(path) if l.strip() and "tool" in json.loads(l)]

def bash_cmds(evs):
    return [(i, e) for i, e in enumerate(evs) if e["name"] == "Bash"]

def full_read(evs, kit, rel):
    return []

def cmd_run_all():
    state = _load(STATE)
    if state.get("stopped"):
        raise SystemExit("STOP: already stopped")
    for cid, slot in state["cases"].items():
        if not slot["outcome"]:
            open(LOG, "a").write(os.path.basename(BASE) + ":" + cid + "\n")
            rd = os.path.join(BASE, "records", f"{cid}.1")
            _save(os.path.join(rd, "record.json"), {"sessionId": "s1", "answer": {"findings": []}})
            lines = [json.dumps({"type": "assistant", "sessionId": "s1"})]
            if os.environ.get("FAKE_HOOK"):
                lines.append(json.dumps({"type": "system", "subtype": "stop_hook_summary", "hookCount": 1}))
            if os.environ.get("FAKE_GATE_OUTPUT"):
                lines.append(json.dumps({"tool": 1, "name": "Bash", "isError": False,
                                         "input": {"command": "python3 -m tools.context_manifest.cli none-gate f.txt"},
                                         "result": "NONE_GATE\nSTOP_NONE\n"}))
            open(os.path.join(rd, "transcript.jsonl"), "w").write("\n".join(lines) + "\n")
            slot["outcome"] = os.environ.get("FAKE_NWF_OUTCOME", "PASS")
            slot["attempts"].append({"attempt": 1, "valid": True})
    _save(STATE, state)

def summary():
    print("summary " + json.dumps({c: s["outcome"] for c, s in _load(STATE)["cases"].items()}))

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

def manifest_source(evs, m):
    return None, None

def r7_candidates(evs, kit):
    return {"read": [], "bash": [], "holders": []}
'''


def _digest_of(name, text):
    d = tempfile.mkdtemp(prefix="t15dig-")
    try:
        with open(os.path.join(d, name), "w") as fh:
            fh.write(text)
        return closure.kit_tree_sha256(d)
    finally:
        rmtree(d)


def kit_digest():
    return _digest_of("k.txt", "kit")


def target_digest():
    return _digest_of("f.txt", "t")          # the stand-in nonewf's tree_digest is the same algorithm


@unittest.skipUnless(ISOLATED, "run these tests with the pinned embedded interpreter")
class LauncherProcess(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t15cmd-")
        self.root = os.path.join(self.d, "R")
        self.run_dir = os.path.join(self.root, "run")
        self.plan = os.path.join(self.root, "plan")
        os.makedirs(self.run_dir)
        for n in ("relval.py", "closure.py", "relman.py", "kitcli.py", "runner_evidence.py"):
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
        self.planning = os.path.join(self.d, "planning")          # planCommit's repository: the plan tree's source
        shutil.copytree(self.plan, self.planning)
        self.git_commit_all(self.planning)
        self.plan_commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.planning, env=self.env,
                                          capture_output=True, text=True, check=True).stdout.strip()
        self.committed = os.path.join(self.repo, *L.COMMITTED_DIR.split("/"))
        os.makedirs(self.committed)
        for n in L.RUN_FILES:                      # the committed copies the run tree must equal
            if n not in L.LOCAL_ONLY:
                shutil.copyfile(os.path.join(self.run_dir, n), os.path.join(self.committed, n))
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
        cfg["tree"]["planCommit"] = self.plan_commit
        exes = L.cli_executables()
        cfg["cli"] = {"version": cli_version(), "executables": {k: closure.file_sha(v, binary=True) for k, v in exes.items()}}
        cfg["ru3"]["protocolSha256"] = closure.file_sha(os.path.join(self.run_dir, "realuse5-protocol.json"))
        cfg["ru3"]["reviewPromptSha256"] = closure.file_sha(os.path.join(self.run_dir, "realuse5-r5-review-prompt.md"))
        cfg["ru3"]["targetDigests"] = {"RU-3": target_digest()}
        cfg["nonewf"]["targetDigests"] = {"N1": target_digest()}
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

    def git_commit_all(self, repo):
        if not os.path.isdir(os.path.join(repo, ".git")):
            subprocess.run(["git", "init", "-q"], cwd=repo, env=self.env, check=True)
        subprocess.run(["git", "add", "-A"], cwd=repo, env=self.env, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "c"],
                       cwd=repo, env=self.env, check=True)

    def launch(self, *args, python=None, **extra):
        env = dict(self.env, RELVAL_RELEASE_REPO=self.repo, RELVAL_PRODUCT_COMMIT="HEAD", RELVAL_PLAN_REPO=self.plan,
                   RELVAL_PLANNING_REPO=self.planning,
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
        for suite, cid in (("nonewf", "N1"), ("ru3", "RU-3")):
            with self.subTest(suite=suite):
                base = self.cfg[suite]["base"]
                r = self.launch(suite, "init")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(json.load(open(os.path.join(self.run_dir, base, "state.json")))["stopped"])
                self.assertEqual(self.launch(suite, "run-all").returncode, 0)
                self.assertIn(f"{base}:{cid}", self.runs())
                self.assertStop(self.launch(suite, "init"), "already exists")
                self.assertEqual(self.launch(suite, "run-all").returncode, 0)      # ran cases: recorded digest only
        self.assertStop(self.launch("ru3", "run-all", NONEWF_BASE="elsewhere"), "the run config decides them")

    def _launcher_summary(self, r):
        lines = [ln for ln in r.stdout.splitlines() if ln.startswith('{"launcherOutcomes"')]
        self.assertTrue(lines, r.stdout + r.stderr)
        return json.loads(lines[-1])

    def test_the_launcher_outcome_needs_confirmed_runner_evidence(self):
        # [user decision 2026-10-01] the adapter's PASS is not enough: a hook record, or a decisive command whose
        # source cannot be confirmed, makes the case not pass
        r = self.launch("nonewf", "init")
        self.assertEqual(r.returncode, 0, r.stderr)
        s = self._launcher_summary(self.launch("nonewf", "run-all"))
        self.assertEqual((s["launcherOutcomes"], s["gate"]), ({"N1": "PASS"}, "MET"))
        for extra in ({"FAKE_HOOK": "1"}, {"FAKE_GATE_OUTPUT": "1"}):
            with self.subTest(extra=extra):
                rmtree(os.path.join(self.run_dir, self.cfg["nonewf"]["base"]))
                self.assertEqual(self.launch("nonewf", "init").returncode, 0)
                s = self._launcher_summary(self.launch("nonewf", "run-all", **extra))
                self.assertEqual((s["launcherOutcomes"], s["gate"]),
                                 ({"N1": "NOT_PASS_EVIDENCE_UNCONFIRMED"}, "NOT_MET"))
                ev = self.state(self.cfg["nonewf"]["base"])["launcherEvidence"]["N1"]
                self.assertFalse(ev["confirmed"])
        rmtree(os.path.join(self.run_dir, self.cfg["nonewf"]["base"]))
        self.assertEqual(self.launch("nonewf", "init").returncode, 0)
        s = self._launcher_summary(self.launch("nonewf", "run-all", FAKE_NWF_OUTCOME="FAILED"))
        self.assertEqual(s["launcherOutcomes"], {"N1": "FAILED"})       # the adapter's FAILED stays FAILED
        self.assertEqual(self._launcher_summary(self.launch("ru3", "init") and self.launch("ru3", "run-all"))
                         ["launcherOutcomes"], {"RU-3": "PASS"})

    def test_the_plan_tree_must_match_plan_commit_before_any_model(self):
        # [user decision 2026-10-02] on-disk plan tree and config pins agree, but planCommit holds other content
        with open(os.path.join(self.planning, "tools", "batch5_measurement", "cohort3.py"), "a") as fh:
            fh.write("\n# the planning commit differs\n")
        self.git_commit_all(self.planning)
        new = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.planning, env=self.env, capture_output=True,
                             text=True, check=True).stdout.strip()
        cfg = copy.deepcopy(self.cfg)
        cfg["tree"]["planCommit"] = new
        self.commit(cfg)
        self.assertStop(self.launch("cases", "init", "main"), "differs from planCommit's content")
        self.assertStop(self.launch("verify", RELVAL_PLANNING_REPO=self.d), "is not a commit of RELVAL_PLANNING_REPO")
        self.assertNoBase()
        self.assertEqual(self.runs(), [])

    def test_a_hook_record_in_a_canary_run_stops_the_main_base(self):
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        self.assertStop(self.launch("cases", "canary", "main", FAKE_HOOK="1"),
                        "canary RV-30 NOT_PASS_EVIDENCE_UNCONFIRMED")
        self.assertEqual(self.runs(), ["RV-30"])
        ev = self.state(self.cfg["roles"]["main"]["base"])["launcherEvidence"]["RV-30"]
        self.assertIn("hook record", " ".join(ev["problems"]))

    def test_the_cases_launcher_summary(self):
        self.assertEqual(self.launch("cases", "init", "repeat").returncode, 0)
        s = self._launcher_summary(self.launch("cases", "run-all", "repeat"))
        self.assertEqual((sorted(s["launcherOutcomes"]), s["gate"]), (sorted(L.REQUIRED_REPEAT), "MET"))
        self.assertTrue(all(v == "PASS" for v in s["launcherOutcomes"].values()))

    def test_a_hook_record_in_a_run_all_case_fails_the_gate(self):
        self.assertEqual(self.launch("cases", "init", "repeat").returncode, 0)
        s = self._launcher_summary(self.launch("cases", "run-all", "repeat", FAKE_HOOK="1"))
        self.assertEqual(set(s["launcherOutcomes"].values()), {"NOT_PASS_EVIDENCE_UNCONFIRMED"})
        self.assertEqual(s["gate"], "NOT_MET")

    def test_workflow_inputs_are_pinned_before_any_model_run(self):
        # [B3 review #1] a NONE case file or a case target other than the committed config's stops the suite
        self.assertStop(self.launch("nonewf", "init", FAKE_NWF_CASES="0" * 64), "case file differs")
        rmtree(os.path.join(self.run_dir, self.cfg["nonewf"]["base"]))
        self.assertStop(self.launch("nonewf", "init", FAKE_TARGET_TEXT="x"), "N1: recorded target differs")
        rmtree(os.path.join(self.run_dir, self.cfg["nonewf"]["base"]))
        self.assertStop(self.launch("ru3", "init", FAKE_TARGET_TEXT="x"), "RU-3: recorded target differs")
        self.assertEqual(self.launch("nonewf", "init").returncode, 0)
        with open(os.path.join(self.run_dir, self.cfg["nonewf"]["base"], "runs", "N1", "target", "f.txt"), "w") as fh:
            fh.write("changed")
        self.assertStop(self.launch("nonewf", "run-all"), "N1: target differs")
        self.assertEqual(self.runs(), [])

    def test_the_workflow_kit_is_reverified_and_a_stopped_base_still_reports(self):
        base = self.cfg["nonewf"]["base"]
        self.assertEqual(self.launch("nonewf", "init").returncode, 0)
        with open(os.path.join(self.run_dir, base, "kit", "k.txt"), "a") as fh:
            fh.write("x")
        self.assertStop(self.launch("nonewf", "run-all"), "kit no longer hashes")
        self.assertEqual(self.runs(), [])
        r = self.launch("nonewf", "summary")                      # [B3 review #4]
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("summary", r.stdout)

    def test_the_v6_replaceable_rows_reach_caseval(self):
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        self.assertEqual(self.launch("cases", "canary", "main").returncode, 0)
        self.assertEqual(json.load(open(self.log + ".ur")), ["RV-29", "RV-30"])

    def test_the_run_tree_must_equal_the_committed_copies(self):
        with open(os.path.join(self.committed, "relman.py"), "a") as fh:
            fh.write("\n# reviewed version differs\n")
        self.commit(self.cfg)
        self.assertStop(self.launch("verify"), "run-tree pin of relman.py differs from the product commit's copy")
        os.remove(os.path.join(self.committed, "relman.py"))
        self.commit(self.cfg)
        self.assertStop(self.launch("cases", "init", "main"), "relman.py is not committed at the product commit")
        self.assertNoBase()

    def test_pins_for_each_suite_come_from_bases_that_never_run(self):
        draft = copy.deepcopy(self.cfg)
        del draft["inputPins"], draft["nonewf"]["casesSha256"], draft["nonewf"]["targetDigests"]
        del draft["ru3"]["targetDigests"]
        dp = os.path.join(self.d, "draft.json")
        json.dump(draft, open(dp, "w"))
        out = {}
        for suite in ("cases", "nonewf", "ru3"):
            o = os.path.join(self.d, f"pins-{suite}.json")
            r = self.launch("pins", suite, dp, o)
            self.assertEqual(r.returncode, 0, r.stderr)
            out[suite] = json.load(open(o))
            self.assertTrue(self.state(L.PINS_BASES[suite])["stopped"])
        self.assertEqual(out["cases"]["inputPins"], self.cfg["inputPins"])
        self.assertEqual(out["nonewf"], {"casesSha256": "9" * 64, "targetDigests": {"N1": target_digest()}})
        self.assertEqual(out["ru3"], {"targetDigests": {"RU-3": target_digest()}})
        self.assertEqual(self.runs(), [])

    def test_a_base_that_is_a_junction_stops(self):
        if os.name != "nt":
            self.skipTest("junctions are Windows-only")
        import _winapi
        elsewhere = os.path.join(self.d, "elsewhere")
        os.makedirs(elsewhere)
        _winapi.CreateJunction(elsewhere, os.path.join(self.run_dir, self.cfg["roles"]["main"]["base"]))
        self.assertStop(self.launch("cases", "init", "main"), "is not a plain directory")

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

    def test_a_module_loaded_from_outside_the_kit_produces_no_manifest(self):
        foreign = os.path.join(self.d, "foreign")
        os.makedirs(foreign)
        with open(os.path.join(foreign, "outside_module.py"), "w") as fh:
            fh.write("X = 1\n")
        init = os.path.join(self.kit, "tools", "context_manifest", "__init__.py")
        with open(init, "a") as fh:
            fh.write(f"\nimport sys as _s\n_s.path.insert(0, {foreign!r})\nimport outside_module  # noqa\n")
        out = self.relman()                                       # the kit pin is recomputed for the changed kit
        self.assertIsNone(out["manifest"])
        self.assertIn("outside_module", out["problems"][0])

    def test_a_module_loaded_while_producing_produces_no_manifest(self):
        foreign = os.path.join(self.d, "foreign2")
        os.makedirs(foreign)
        with open(os.path.join(foreign, "lazy_outside.py"), "w") as fh:
            fh.write("X = 1\n")
        orch = os.path.join(self.kit, "tools", "context_manifest", "orchestrator.py")
        with open(orch, "a") as fh:
            fh.write(f"\n_orig_pm = produce_manifest\n\ndef produce_manifest(**kw):\n    import sys as _s\n"
                     f"    _s.path.insert(0, {foreign!r})\n    import lazy_outside  # noqa\n    return _orig_pm(**kw)\n")
        out = self.relman()
        self.assertIsNone(out["manifest"])
        self.assertIn("lazy_outside", " ".join(out["problems"]))

    def test_a_kit_outside_the_run_tree_produces_no_manifest(self):
        other = os.path.join(self.d, "elsewhere")
        shutil.copytree(os.path.join(self.run_dir, "b1"), other)
        out = self.relman(CASEVAL_BASE=other, RELVAL_KIT_SHA256=closure.kit_tree_sha256(os.path.join(other, "kit")))
        self.assertIsNone(out["manifest"])
        self.assertIn("outside the run tree", out["problems"][0])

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


def _import_nonewf(kit_sha):
    """The pinned nonewf.py adapter itself (its grader and gate_play_delivery), imported with stand-in locators."""
    import importlib.util
    from unittest import mock
    env = {"RELVAL_PLAN_REPO": os.environ["RELVAL_TEST_PLANNING"], "RELVAL_RELEASE_REPO": os.environ["RELVAL_TEST_PRODUCT"],
           "RELVAL_PRODUCT_COMMIT": "HEAD", "RELVAL_SESSION_ID": "s", "RELVAL_SESSION_CWD": tempfile.gettempdir(),
           "NONEWF_KIT_SHA256": kit_sha, "NONEWF_BASE": "t17-nonewf-unused"}
    with mock.patch.dict(os.environ, env):
        spec = importlib.util.spec_from_file_location("nonewf_r17_under_test", os.path.join(HERE, "nonewf.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT") and os.environ.get("RELVAL_TEST_PLANNING"),
                     "needs the embedded interpreter, RELVAL_TEST_PRODUCT and RELVAL_TEST_PLANNING")
class Revision17PlayDelivery(unittest.TestCase):
    """[Revision 17] G3: the play counts as delivered when the first good gate output, confirmed by the trusted
    re-computation, holds the kit's whole play; otherwise a later whole read is needed, as before. Normal, partial,
    truncated, wrong-play, wrong-order and forged outputs."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t17pd-")
        run_dir = os.path.join(self.d, "run")
        os.makedirs(run_dir)
        for n in ("closure.py", "kitcli.py"):
            shutil.copyfile(os.path.join(HERE, n), os.path.join(run_dir, n))
        self.kit = os.path.join(run_dir, "b1", "kit")
        prod = os.environ["RELVAL_TEST_PRODUCT"]
        for pkg in ("context_manifest", "feedback_store"):
            shutil.copytree(os.path.join(prod, "tools", pkg), os.path.join(self.kit, "tools", pkg),
                            ignore=shutil.ignore_patterns("tests", "__pycache__"))
        shutil.copyfile(os.path.join(prod, "tools", "secret_heuristic.py"),
                        os.path.join(self.kit, "tools", "secret_heuristic.py"))
        shutil.copytree(os.path.join(prod, "plays"), os.path.join(self.kit, "plays"))
        self.target = os.path.join(self.d, "target")
        os.makedirs(self.target)
        with open(os.path.join(self.target, "Program.cs"), "w") as fh:
            fh.write('builder.Services.AddAuthentication().AddCookie();\napp.MapPost("/x", () => 1);\n')
        self.env = dict(os.environ, RELVAL_KIT_SHA256=closure.kit_tree_sha256(self.kit))
        self.kitcli = os.path.join(run_dir, "kitcli.py")
        self.cmd = f'cd "{self.kit}" && python -m tools.context_manifest.cli none-gate --root "{self.target}" Program.cs'
        self.code, self.out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), _n(self.kit),
                                           ["none-gate", "--root", self.target, "Program.cs"], self.env)
        self.N = _import_nonewf(self.env["RELVAL_KIT_SHA256"])
        self.gm = self.N.gate_manifest(self.out)
        with open(os.path.join(self.kit, "plays", "web-security.md"), encoding="utf-8") as fh:
            self.play = fh.read().replace("\r\n", "\n")

    def tearDown(self):
        rmtree(self.d)

    def delivered(self, out, manifest=None):
        return self.N.gate_play_delivery(out, _n(self.kit), self.gm if manifest is None else manifest)[0]

    def test_the_genuine_gate_output_delivers_the_play(self):
        self.assertEqual(self.code, 1)
        self.assertIsNotNone(self.gm)
        self.assertTrue(any(ord(c) > 127 for c in self.out))             # the play's non-ASCII text survived UTF-8
        self.assertTrue(self.delivered(self.out))
        self.assertTrue(self.delivered("Exit code 1\n" + self.out.replace("\n", "\r\n")))   # as a transcript holds it

    def test_partial_truncated_wrong_play_wrong_order_and_altered_outputs_do_not(self):
        lines = self.play.splitlines()
        block_end = "=== END PLAY plays/web-security.md ==="
        cases = {
            "partial (first 80 lines)": self.out.replace(self.play, "\n".join(lines[:80]) + "\n"),
            "truncated before the end line": self.out[:self.out.index(block_end)],
            "a line dropped": self.out.replace(lines[40] + "\n", "", 1),
            "a line changed": self.out.replace(lines[40], lines[40] + " (edited)", 1),
            "lines reordered": self.out.replace(lines[40] + "\n" + lines[41], lines[41] + "\n" + lines[40], 1),
            "header sha changed": re.sub(r"sha256=[0-9a-f]{64}", "sha256=" + "0" * 64, self.out, count=1),
            "header line count changed": re.sub(r"lines=\d+", "lines=1", self.out, count=1),
            "no play at all": re.sub(r"play: .*?=== END PLAY plays/web-security.md ===\n", "", self.out, flags=re.S),
            "a second block": self.out.replace(block_end, block_end + "\n=== BEGIN PLAY plays/web-security.md ===", 1),
        }
        for name, out in cases.items():
            with self.subTest(case=name):
                self.assertNotEqual(out, self.out)
                self.assertFalse(self.delivered(out))
        with open(os.path.join(self.kit, "plays", "authentication.md"), encoding="utf-8") as fh:
            auth = fh.read().replace("\r\n", "\n")
        self.assertFalse(self.delivered(self.out.replace(self.play, auth)))   # the wrong play under the right header
        two = dict(self.gm, domains=["web-security", "authentication"])      # blocks must follow the manifest's order
        self.assertFalse(self.delivered(self.out, two))

        def block(rel):                                                     # two genuine blocks: order decides
            with open(os.path.join(self.kit, *rel.split("/")), "rb") as fh:
                data = fh.read()
            body = data.decode("utf-8").replace("\r\n", "\n")
            return (f"play: {rel} sha256={hashlib.sha256(data).hexdigest()} lines={len(body.splitlines())}\n"
                    f"=== BEGIN PLAY {rel} ===\n{body if body.endswith(chr(10)) else body + chr(10)}"
                    f"=== END PLAY {rel} ===\n")
        ws, au = block("plays/web-security.md"), block("plays/authentication.md")
        head = "NONE_GATE\nTARGETED_EXCEPTION web-security\n"
        self.assertTrue(self.delivered(head + ws + au + "manifest: {}\n", two))
        self.assertFalse(self.delivered(head + au + ws + "manifest: {}\n", two))
        self.assertFalse(self.delivered(self.out, {"domains": []}))
        self.assertFalse(self.N.gate_play_delivery(self.out, None, self.gm)[0])

    def _evidence(self, evs):
        case = {"expected": {"gate": "TARGETED_EXCEPTION", "gateFile": "Program.cs"}, "change": {"file": "Program.cs"}}
        return RE.verify_case("nonewf", case, evs, {}, self.kit, self.target, self.kitcli, sys.executable, self.env,
                              self.N)

    def gate_event(self, out, cmd=None):
        return {"id": "g", "name": "Bash", "input": {"command": cmd or self.cmd}, "result": "Exit code 1\n" + out,
                "isError": True}

    def test_the_trusted_gate_output_alone_is_the_confirmed_delivery(self):
        res = self._evidence([self.gate_event(self.out)])
        self.assertTrue(res["confirmed"], res)
        self.assertEqual([c["index"] for c in res["checked"]], [0])        # the gate output, re-computed in full

    def test_a_forged_or_altered_gate_output_is_not_confirmed(self):
        forged = f'cd "{self.kit}" && python -c "print(open(\'none-gate.txt\').read())" Program.cs'
        res = self._evidence([self.gate_event(self.out, cmd=forged)])      # the genuine text, unsupported form
        self.assertFalse(res["confirmed"])
        self.assertIn("G2-G4", " ".join(res["problems"]))
        lines = self.play.splitlines()
        altered = self.out.replace(lines[40], lines[40] + " x", 1)          # supported form, not what the kit prints
        self.assertFalse(self._evidence([self.gate_event(altered)])["confirmed"])

    def test_the_grader_counts_the_gate_delivery_and_still_needs_the_rest(self):
        keys = ("reviewMode", "domains", "reviewBudget", "scannersSelected", "coverageGaps")
        ans = {"sensitivity": "NONE", "manifest": {k: self.gm.get(k) for k in keys}, "findings": [],
               "securityGate": None, "report": "web-security: no finding."}
        case = {"expected": {"gate": "TARGETED_EXCEPTION", "gateFile": "Program.cs", "domains": ["web-security"],
                             "reviewBudget": "MINIMAL", "scannersSelected": self.gm.get("scannersSelected"),
                             "coverageGapsInclude": [], "finding": None, "reportNames": ["web-security"],
                             "securityGate": [None, "PASS"]}}
        g3 = "G3 validated gate manifest, used by the review"
        g = self.N.grade(case, [self.gate_event(self.out)], ans, kit=_n(self.kit))
        self.assertTrue(g["checks"][g3][0], g)
        partial = self.out.replace(self.play, "\n".join(self.play.splitlines()[:80]) + "\n")
        read80 = {"id": "r", "name": "Read", "input": {"file_path": os.path.join(self.kit, "plays", "web-security.md"),
                                                       "offset": 1, "limit": 80}, "result": "1\tpartial",
                  "isError": False}
        g = self.N.grade(case, [self.gate_event(partial), read80], ans, kit=_n(self.kit))   # NW-2's shape
        self.assertFalse(g["checks"][g3][0])
        other = dict(ans, manifest=dict(ans["manifest"], reviewBudget="FOCUSED"))
        g = self.N.grade(case, [self.gate_event(self.out)], other, kit=_n(self.kit))
        self.assertFalse(g["checks"][g3][0])                                 # the manifest must still be used


if __name__ == "__main__":
    unittest.main()
