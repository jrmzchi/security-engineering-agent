"""Regression tests for relval.py / closure.py / relman.py (revision 18). No model call. Run with the pinned embedded
interpreter: `<embed>/python.exe -B test_relval.py` (RELVAL_TEST_PLANNING = a checkout of the planning repo, for the
kit-hash agreement test; RELVAL_TEST_PRODUCT = the candidate repo, for the relman tests).

Covered:
- **The run config** must hold exactly the required lists, every pin, and nine distinct bases (revision 14's list
  tests, kept; revision 20 adds the permission base and its pin base).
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
- **Runner evidence (revision 18, content evidence; revision 16's command-form rules are replaced):**
  - a decisive gate or manifest output counts when kitcli's re-computation on the pinned kit, the case's pinned
    target and exactly its changed file, with the options of the output's own `input:` line, gives the same complete
    output and exit status, whatever command form printed it (shell variables, several lines, `python -c`);
  - shown not to count: a forged output with wrong content, a changed manifest field or digest, a wrong exit status,
    a decoy input, an echo, the first good output forged while a later one is genuine, a correct manifest the answer
    does not use, a partial, truncated or echoed play, a play before the manifest, a partial procedure.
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
PENDING = L.permval.REVIEW_PENDING                    # [revision 22] a met pre-check waiting for the user's review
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
            "nonewf": {"base": "t15-nonewf", "casesSha256": "9" * 64, "targetDigests": {"N1": "8" * 64}},
            "perm": {"base": "t15-perm", "cases": L.PERM_CASES, "casesSha256": "e" * 64,
                     "inputPins": {"PC-01": "e" * 64, "PC-02": "e" * 64}}}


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
        for name in ("tools", "closure", "relman", "caseval", "permval", L.PINS_BASES["cases"].capitalize(), "kit"):
            c = unit_config(); c["roles"]["main"]["base"] = name; bad.append(c)
        # [revision 20] the permission step: its case file, the file's hash, its two input pins, a base of its own
        c = unit_config(); del c["perm"]; bad.append(c)
        c = unit_config(); c["perm"]["cases"] = "tests/validation/other.json"; bad.append(c)
        c = unit_config(); c["perm"]["casesSha256"] = "short"; bad.append(c)
        c = unit_config(); del c["perm"]["inputPins"]["PC-02"]; bad.append(c)
        c = unit_config(); c["perm"]["inputPins"]["PC-03"] = "e" * 64; bad.append(c)
        c = unit_config(); c["perm"]["base"] = "t15-main"; bad.append(c)
        c = unit_config(); c["perm"]["base"] = L.PINS_BASES["perm"]; bad.append(c)
        for i, cfg in enumerate(bad):
            with self.subTest(i=i):
                self.assertTrue(L.config_problems(cfg))
        self.assertTrue(L.config_problems([]))
        draft = unit_config()
        for k in ("inputPins",):
            del draft[k]
        del draft["nonewf"]["casesSha256"], draft["nonewf"]["targetDigests"], draft["ru3"]["targetDigests"]
        del draft["perm"]["inputPins"]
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

    def test_the_permission_base(self):
        # [revision 20] exactly PC-01 then PC-02, and every evidence anchor resolved in the materialised workspace
        cfg = unit_config()
        good = {"launcher": {"configSha256": "f" * 64, "suite": "perm", "role": None}, "kit": {"treeSha256": "c" * 64},
                "cliVersion": "2.1.282 (Claude Code)",
                "plan": [{"caseId": "PC-01", "case": "a"}, {"caseId": "PC-02", "case": "b"}],
                "cases": {"a": {"evidenceRanges": {"question": [[16, 16]]}},
                          "b": {"evidenceRanges": {"question": [[18, 18]]}}}}
        self.assertEqual(L.base_problems(good, cfg, "f" * 64, "perm", None), [])
        for change in (lambda s: s.update(plan=s["plan"][::-1]), lambda s: s.update(plan=s["plan"][:1]),
                       lambda s: s["cases"]["b"].update(evidenceRanges={"question": [None]}),
                       lambda s: s["cases"]["b"].update(evidenceRanges={"question": []}),
                       lambda s: s["cases"]["a"].pop("evidenceRanges"),
                       lambda s: s["launcher"].update(suite="cases")):
            s = copy.deepcopy(good)
            change(s)
            self.assertTrue(L.base_problems(s, cfg, "f" * 64, "perm", None))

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
        self.assertEqual(L.parse_args(["pins", "perm", "d", "o"])[:2], ("pins", "perm"))
        self.assertEqual(L.parse_args(["perm", "run-all"])[:3], ("perm", "run-all", None))
        for bad in ([], ["init", "main"], ["cases", "canary", "repeat"], ["cases", "init"], ["ru3", "canary"],
                    ["perm", "canary"], ["perm", "init", "main"],
                    ["cases", "init", "main", "x"], ["pins", "a"], ["pins", "d", "o"], ["pins", "other", "d", "o"],
                    # [revision 22] no command runs more than one suite, so none crosses the review pause
                    ["run-all"], ["all", "run-all"], ["front", "run-all"], ["perm", "run-all", "cases"],
                    ["perm", "run-all", "main"], ["nonewf", "run-all", "perm"], ["cases", "run-all", "main", "perm"]):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    L.parse_args(bad)

    def test_r22_the_launcher_gate_waits_for_the_review(self):
        for outcomes, cases, stopped, gate in (
                ({"N1": "PASS"}, {"N1": 1}, None, "MET"),
                ({"N1": PENDING}, {"N1": 1}, None, PENDING),
                ({"N1": PENDING, "N2": "PASS"}, {"N1": 1, "N2": 1}, None, PENDING),
                ({"N1": PENDING, "N2": "FAILED"}, {"N1": 1, "N2": 1}, None, "NOT_MET"),
                ({"N1": PENDING}, {"N1": 1, "N2": 1}, None, "NOT_MET"),         # N2 has no outcome yet
                ({"N1": PENDING}, {"N1": 1}, "a stop", "NOT_MET"),
                ({"N1": "PASS"}, {}, None, "NOT_MET")):
            with self.subTest(outcomes=outcomes, cases=cases, stopped=stopped):
                s = L.launcher_summary({"launcherOutcomes": outcomes, "cases": cases, "stopped": stopped})
                self.assertEqual(s["gate"], gate)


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


def _kit_copy(kit):
    """The product's kit code and plays, as an exported kit holds them (no tests)."""
    prod = os.environ["RELVAL_TEST_PRODUCT"]
    for pkg in ("context_manifest", "feedback_store"):
        shutil.copytree(os.path.join(prod, "tools", pkg), os.path.join(kit, "tools", pkg),
                        ignore=shutil.ignore_patterns("tests", "__pycache__"))
    shutil.copyfile(os.path.join(prod, "tools", "secret_heuristic.py"), os.path.join(kit, "tools", "secret_heuristic.py"))
    shutil.copytree(os.path.join(prod, "plays"), os.path.join(kit, "plays"))


class RunnerEvidenceUnit(unittest.TestCase):
    """[Revision 18] The parts of content evidence that need no kit: the recorded output, the `input:` line and its
    binding to the case's input, echoes, hooks."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t18re-")
        self.target = os.path.join(self.d, "target")
        os.makedirs(os.path.join(self.target, "src"))
        open(os.path.join(self.target, "src", "app.py"), "w").write("x = 1\n")

    def tearDown(self):
        rmtree(self.d)

    def test_the_recorded_output_and_its_exit_status(self):
        self.assertEqual(RE.recorded_output({"result": "NONE_GATE\nSTOP_NONE\n", "isError": False}),
                         (0, "NONE_GATE\nSTOP_NONE\n"))
        self.assertEqual(RE.recorded_output({"result": "Exit code 1\r\nNONE_GATE\r\n", "isError": True}),
                         (1, "NONE_GATE\n"))
        self.assertIsNone(RE.recorded_output({"result": "Permission for this tool use was denied.", "isError": True})[0])
        self.assertIsNone(RE.recorded_output({"result": None, "isError": False})[0])

    def test_the_input_line_is_bound_to_the_pinned_target_and_changed_file(self):
        d = {"files": [{"path": "src/app.py", "sha256": "0" * 64}]}
        args, why = RE.described_argv("none-gate", d, self.target, "src/app.py")
        self.assertEqual(args, ["none-gate", "--root", self.target, "src/app.py"], why)
        absolute = {"files": [{"path": os.path.join(self.target, "src", "app.py"), "sha256": None}]}
        self.assertIsNotNone(RE.described_argv("none-gate", absolute, self.target, "src/app.py")[0])
        decoy = os.path.join(self.d, "decoy", "src", "app.py")
        bad = {
            "another file": {"files": [{"path": "src/other.py"}]},
            "a decoy outside the target": {"files": [{"path": decoy}]},
            "two files": {"files": [{"path": "src/app.py"}, {"path": "src/app.py"}]},
            "no files": {"files": []},
            "extra gate option": {"files": [{"path": "src/app.py"}], "mode": "TARGETED"},
            "a path escaping the target": {"files": [{"path": "../target/src/../../x"}]},
        }
        for why, desc in bad.items():
            with self.subTest(why=why):
                self.assertIsNone(RE.described_argv("none-gate", desc, self.target, "src/app.py")[0])
        m = {"mode": "TARGETED", "sensitivity": "HIGH", "domains": ["authentication", "api-security"],
             "factorAdjustment": 1, "evidence": ["a", "--root"], "files": [{"path": "src/app.py", "sha256": None}]}
        args, why = RE.described_argv("manifest", m, self.target, "src/app.py")
        self.assertEqual(args, ["manifest", "--mode", "TARGETED", "--sensitivity", "HIGH", "--factor-adjustment", "1",
                                "--domains", "authentication,api-security", "--evidence", "a", "--evidence", "--root",
                                "--root", self.target, "src/app.py"], why)
        for k, v in (("factorAdjustment", True), ("factorAdjustment", "1"), ("domains", "authentication"),
                     ("evidence", [1]), ("mode", None)):
            with self.subTest(option=k, value=v):
                self.assertIsNone(RE.described_argv("manifest", dict(m, **{k: v}), self.target, "src/app.py")[0])
        self.assertIsNone(RE.described_argv("manifest", {k: v for k, v in m.items() if k != "evidence"},
                                            self.target, "src/app.py")[0])

    def test_input_description(self):
        self.assertEqual(RE.input_description('NONE_GATE\nSTOP_NONE\ninput: {"files":[]}\n')[0], {"files": []})
        for out in ("NONE_GATE\nSTOP_NONE\n", 'input: {"files":[]}\ninput: {"files":[]}\n', "input: [1]\n",
                    "input: {x\n"):
            with self.subTest(out=out):
                self.assertIsNone(RE.input_description(out)[0])

    def test_echoes_read_only_what_the_call_executes(self):
        line = "TARGETED_EXCEPTION web-security and some more text"
        self.assertTrue(RE.echoes({"name": "Bash", "input": {"command": f"echo '{line}'"}}, "x\n" + line))
        self.assertFalse(RE.echoes({"name": "Bash", "input": {"command": "python -m x", "description": line}},
                                   line), "a Bash description runs nothing")
        self.assertFalse(RE.echoes({"name": "Bash", "input": {"command": "echo short"}}, "short"))

    def test_hook_records(self):
        t = os.path.join(self.d, "t.jsonl")
        with open(t, "w") as fh:
            fh.write(json.dumps({"type": "assistant"}) + "\n")
            fh.write(json.dumps({"type": "system", "subtype": "stop_hook_summary", "hookCount": 1}) + "\n")
            fh.write(json.dumps({"type": "attachment", "attachment": {"type": "hook_success"}}) + "\n")
        self.assertEqual(RE.hook_records(t), 2)


def _import_adapters(kit_sha):
    """The pinned nonewf.py and realuse5.py adapters themselves, imported from a scratch copy with stand-in locators
    and a stand-in RU-3 protocol (the real one is local only). Returns (N, RU); RU.N is a separate nonewf instance."""
    import importlib.util
    from unittest import mock
    d = tempfile.mkdtemp(prefix="t18ad-")
    for n in ("nonewf.py", "realuse5.py"):
        shutil.copyfile(os.path.join(HERE, n), os.path.join(d, n))
    proto = json.dumps({"source": {"repo": d}, "reviewer": {"model": "m", "modelAlias": "m", "effort": "high",
                                                             "timeoutSeconds": 1}, "kitSha256": kit_sha, "cases": []})
    open(os.path.join(d, "realuse5-protocol.json"), "w", newline="\n").write(proto)
    open(os.path.join(d, "realuse5-r5-review-prompt.md"), "w", newline="\n").write("prompt\n")
    env = {"RELVAL_PLAN_REPO": os.environ["RELVAL_TEST_PLANNING"], "RELVAL_RELEASE_REPO": os.environ["RELVAL_TEST_PRODUCT"],
           "RELVAL_PRODUCT_COMMIT": "HEAD", "RELVAL_SESSION_ID": "s", "RELVAL_SESSION_CWD": tempfile.gettempdir(),
           "NONEWF_KIT_SHA256": kit_sha, "NONEWF_BASE": "t18-unused", "REALUSE_BASE": "t18-unused",
           "REALUSE_PROTOCOL_SHA256": hashlib.sha256(proto.encode()).hexdigest(),
           "REALUSE_REVIEW_PROMPT_SHA256": hashlib.sha256(b"prompt\n").hexdigest()}
    mods = []
    with mock.patch.dict(os.environ, env), mock.patch.object(sys, "path", [d] + sys.path), \
            mock.patch.dict(sys.modules):
        sys.modules.pop("nonewf", None)
        for name in ("nonewf", "realuse5"):
            spec = importlib.util.spec_from_file_location(name, os.path.join(d, f"{name}.py"))
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            mods.append(mod)
    return mods[0], mods[1], d


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT") and os.environ.get("RELVAL_TEST_PLANNING"),
                     "needs the embedded interpreter, RELVAL_TEST_PRODUCT and RELVAL_TEST_PLANNING")
class Revision18ContentEvidence(unittest.TestCase):
    """[Revision 18, user decision 2026-10-08] Content evidence: the validator judges what the runner's tools returned
    and never the shell command's literal paths, variable names or line breaks. Covered: commands built with shell
    variables, multi-line commands, forged outputs with wrong content, a correct manifest the answer does not use, a
    partial play, deliveries at the wrong point, a decoy input, a changed exit status, an echo."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="t18ce-")
        run_dir = os.path.join(self.d, "run")
        os.makedirs(run_dir)
        for n in ("closure.py", "kitcli.py"):
            shutil.copyfile(os.path.join(HERE, n), os.path.join(run_dir, n))
        self.kit = os.path.join(run_dir, "b1", "kit")
        _kit_copy(self.kit)
        self.target = os.path.join(self.d, "target")
        os.makedirs(self.target)
        with open(os.path.join(self.target, "Program.cs"), "w") as fh:
            fh.write('builder.Services.AddAuthentication().AddCookie();\napp.MapPost("/x", () => 1);\n')
        with open(os.path.join(self.target, "app.py"), "w") as fh:
            fh.write("token = request.args.get('token')\n")
        with open(os.path.join(self.target, "site.css"), "w") as fh:
            fh.write("body { color: red; }\n")
        self.env = dict(os.environ, RELVAL_KIT_SHA256=closure.kit_tree_sha256(self.kit))
        self.kitcli = os.path.join(run_dir, "kitcli.py")
        self.N, self.RU, self.adapters = _import_adapters(self.env["RELVAL_KIT_SHA256"])
        self.margs = ["manifest", "--mode", "TARGETED", "--sensitivity", "HIGH", "--domains", "authentication",
                      "--root", self.target, "app.py"]
        self.mcode, self.mout = self.run_cli(self.margs)
        self.gcode, self.gout = self.run_cli(["none-gate", "--root", self.target, "Program.cs"])
        self.man = json.loads(re.search(r"^manifest: (.*)$", self.mout, re.M).group(1))

    def tearDown(self):
        rmtree(self.d)
        rmtree(self.adapters)

    def run_cli(self, args):
        code, out = RE.recompute(self.kitcli, sys.executable, _n(self.kit), args, self.env)
        self.assertIsNotNone(code, out)
        return code, out

    def text(self, rel):
        with open(os.path.join(self.kit, *rel.split("/")), encoding="utf-8") as fh:
            return fh.read().replace("\r\n", "\n")

    @staticmethod
    def bash(command, code, out, i="b"):
        return {"id": i, "name": "Bash", "input": {"command": command, "description": "x"},
                "result": ("Exit code %d\n" % code + out) if code else out, "isError": bool(code)}

    @staticmethod
    def read(path, text, i="r"):
        body = "".join(f"{n:>6}\t{ln}\n" for n, ln in enumerate(text.split("\n"), 1))
        return {"id": i, "name": "Read", "input": {"file_path": path}, "result": body, "isError": False}

    def variable_forms(self, sub_args):
        """The same call as the r17 RU-3 runner wrote it (shell variables, several lines), and three other forms."""
        q = " ".join(f'"{a}"' if " " in a else a for a in sub_args)
        return {
            "shell variables, several lines": (f'KIT="{self.kit}"\nTARGET="{self.target}"\ncd "$KIT"\n'
                                               f'python -m tools.context_manifest.cli {q.replace(self.target, "$TARGET")}'),
            "one line with variables": f'K={self.kit}; cd "$K" && python -m tools.context_manifest.cli {q}',
            "an interpreter path and env": f'cd "{self.kit}" && PYTHONPATH=. /usr/bin/python3 -B -m tools.context_manifest.cli {q}',
            "a python -c wrapper": f'python -c "import runpy,sys; sys.argv=[\'cli\']+sys.argv[1:]; runpy.run_module(\'tools.context_manifest.cli\')" {q}',
        }

    @staticmethod
    def seq(evs):
        """The events one after another, as a transcript records sequential calls: each call, then its result, each
        call from its own assistant message."""
        out = []
        for k, e in enumerate(evs):
            out.append(dict(e, usePos=e.get("usePos", 2 * k + 1), resultPos=e.get("resultPos", 2 * k + 2),
                            msgId=e.get("msgId", f"m{k}")))
        return out

    def ru3(self, evs, ans):
        return RE.verify_case("ru3", {"change": {"file": "app.py"}}, self.seq(evs), ans, self.kit, self.target,
                              self.kitcli, sys.executable, self.env, self.RU.N, self.RU)

    def grade(self, evs, ans):
        return self.RU.grade_review({"caseId": "RU-3"}, self.seq(evs), ans, kit=_n(self.kit))

    def nwf(self, evs, gate="TARGETED_EXCEPTION", change="Program.cs", finding=None):
        case = {"expected": {"gate": gate, "gateFile": change, "finding": finding}, "change": {"file": change}}
        return RE.verify_case("nonewf", case, self.seq(evs), {}, self.kit, self.target, self.kitcli, sys.executable,
                              self.env, self.N)

    def answer(self, **change):
        m = {k: self.man.get(k) for k in ("reviewMode", "sensitivity", "domains", "reviewBudget", "scannersSelected")}
        m.update(change)
        return {"sensitivity": "HIGH", "manifest": dict(m, coverageGaps=self.man.get("scannersSelected")),
                "findings": [], "securityGate": None, "report": ""}

    # -- the decisive manifest output (R2) ------------------------------------------------------------------

    def test_a_genuine_output_counts_whatever_the_command_form(self):
        play = os.path.join(self.kit, "plays", "authentication.md")
        for form, cmd in self.variable_forms(self.margs[1:]).items():
            with self.subTest(form=form):
                evs = [self.bash(cmd, self.mcode, self.mout), self.read(play, self.text("plays/authentication.md"))]
                res = self.ru3(evs, self.answer())
                self.assertTrue(res["confirmed"], res)
                self.assertEqual((res["evidence"], res["executionEvidence"][:15]), ("content", "not established"))
                g = self.grade(evs, self.answer())
                self.assertTrue(g["checks"]["R2 manifest output (content: exit 0, MANIFEST_OK, validated), used by the answer"][0], g)
                self.assertTrue(g["checks"]["R3 each selected domain's play delivered whole after the manifest"][0], g)

    def test_a_forged_output_with_wrong_content_is_not_evidence(self):
        cmd = self.variable_forms(self.margs[1:])["shell variables, several lines"]
        forged = {
            "a manifest field": self.mout.replace('"reviewBudget":"ELEVATED"', '"reviewBudget":"STANDARD"'),
            "a domain added": self.mout.replace('"domains":["authentication"]', '"domains":["authentication","web-security"]'),
            "the input line's digest": re.sub(r'"sha256":"[0-9a-f]{64}"', '"sha256":"' + "0" * 64 + '"', self.mout),
            "the input line's options": re.sub(r'^(input: .*)"sensitivity":"HIGH"', r'\1"sensitivity":"LOW"', self.mout,
                                               flags=re.M),
            "no input line": re.sub(r"^input: .*\n", "", self.mout, flags=re.M),
            "a line dropped": self.mout.replace("producedBy: built_in\n", ""),
        }
        r2 = "R2 manifest output (content: exit 0, MANIFEST_OK, validated), used by the answer"

        def outcome(e, out):
            """(the adapter's R2, the launcher's evidence) when the answer uses the output's own manifest."""
            m = re.search(r"^manifest: (.*)$", out, re.M)
            om = json.loads(m.group(1)) if m else {}
            ans = self.answer(**{k: om.get(k) for k in self.N.USED_KEYS})
            g = self.grade([e], ans)
            return g["checks"][r2][0], self.ru3([e], ans)
        for why, out in forged.items():
            with self.subTest(why=why):
                self.assertNotEqual(out, self.mout)
                adapter_r2, res = outcome(self.bash(cmd, 0, out), out)
                self.assertFalse(adapter_r2 and res["confirmed"], res)
                if adapter_r2:                          # the adapter took it as the source: the launcher rejects it
                    self.assertIn("R2", " ".join(res["problems"]))
                if why == "no input line":
                    self.assertFalse(adapter_r2, "R2's manifest output carries its input line")
        self.assertEqual(outcome(self.bash(cmd, 0, self.mout), self.mout)[0], True)
        adapter_r2, res = outcome(self.bash(cmd, 2, self.mout), self.mout)      # another exit status
        self.assertFalse(adapter_r2, "R2 counts only an output that exited 0")
        echo = self.bash("cat <<'EOF'\n" + self.mout + "EOF", 0, self.mout)    # a literal echo of the genuine text
        adapter_r2, res = outcome(echo, self.mout)                               # the genuine text, echoed
        self.assertTrue(adapter_r2)
        self.assertFalse(res["confirmed"])
        self.assertIn("own input", json.dumps(res["checked"]))

    def test_a_genuine_output_for_another_input_is_not_evidence(self):
        decoy = os.path.join(self.d, "decoy")
        os.makedirs(decoy)
        with open(os.path.join(decoy, "app.py"), "w") as fh:
            fh.write("token = 1\n")
        for args in (self.margs[:-2] + [decoy, "app.py"], self.margs[:-1] + ["site.css"],
                     self.margs[:-1] + ["app.py", "site.css"]):
            with self.subTest(args=args):
                code, out = self.run_cli(args)
                self.assertEqual(code, 0, out)
                om = json.loads(re.search(r"^manifest: (.*)$", out, re.M).group(1))
                ans = self.answer(**{k: om.get(k) for k in self.N.USED_KEYS})
                evs = [self.bash("python -m tools.context_manifest.cli manifest", code, out)]
                self.assertEqual(self.RU.manifest_source(evs, ans["manifest"])[0], 0)   # the adapter's R2 source
                res = self.ru3(evs, ans)
                self.assertFalse(res["confirmed"], res)
                self.assertIn("R2", " ".join(res["problems"]))
        with open(os.path.join(decoy, "app.py"), "w") as fh:          # the same bytes elsewhere: the same content,
            fh.write("token = request.args.get('token')\n")           # so content evidence holds (not provenance)
        code, out = self.run_cli(self.margs[:-2] + [decoy, "app.py"])
        self.assertEqual((code, out), (self.mcode, self.mout))
        res = self.ru3([self.bash("x", code, out)], self.answer())
        self.assertTrue(res["checked"][0]["confirmed"], res)
        self.assertNotIn("R2", " ".join(res["problems"]))

    def test_a_correct_manifest_the_answer_does_not_use_fails_r2(self):
        evs = [self.bash("python -m tools.context_manifest.cli manifest ...", self.mcode, self.mout)]
        key = "R2 manifest output (content: exit 0, MANIFEST_OK, validated), used by the answer"
        for field, value in (("reviewBudget", "STANDARD"), ("domains", ["authentication", "api-security"]),
                             ("sensitivity", "MODERATE"), ("scannersSelected", [])):
            with self.subTest(field=field):
                g = self.grade(evs, self.answer(**{field: value}))
                self.assertFalse(g["checks"][key][0], g)
                self.assertEqual(self.RU.manifest_source(evs, self.answer(**{field: value})["manifest"]), (None, None))

    # -- deliveries (R3, R7, G3, G8) ---------------------------------------------------------------------

    def test_a_partial_truncated_or_echoed_play_is_not_delivered(self):
        play = self.text("plays/authentication.md")
        lines = play.split("\n")
        path = os.path.join(self.kit, "plays", "authentication.md")
        whole = f'KIT="{self.kit}"\ncat "$KIT/plays/authentication.md"'
        self.assertEqual(self.N.delivered([self.bash(whole, 0, play)], play), [0])
        self.assertEqual(self.N.delivered([self.read(path, play)], play), [0])
        bad = {
            "first half": self.bash(whole, 0, "\n".join(lines[:len(lines) // 2])),
            "a line dropped": self.bash(whole, 0, play.replace(lines[5] + "\n", "", 1)),
            "a truncation marker": self.bash(whole, 0, play + "\n... [12 lines truncated] ...\n"),
            "too long for the CLI's Bash limit": self.bash(whole, 0, play + "x" * 30000),
            "echoed by its own command": self.bash("cat <<'EOF'\n" + play + "\nEOF", 0, play),
            "another tool": {"id": "g", "name": "Grep", "input": {}, "result": play, "isError": False},
        }
        for why, e in bad.items():
            with self.subTest(why=why):
                self.assertEqual(self.N.delivered([e], play), [])
        half = len(lines) // 2                                              # two halves are not one delivery
        self.assertEqual(self.N.delivered([self.bash(whole, 0, "\n".join(lines[:half])),
                                           self.bash(whole, 0, "\n".join(lines[half:]))], play), [])

    def test_r3_needs_the_play_after_the_manifest_output(self):
        play = os.path.join(self.kit, "plays", "authentication.md")
        man = self.bash("python -m tools.context_manifest.cli manifest", self.mcode, self.mout, i="m")
        early = self.read(play, self.text("plays/authentication.md"), i="r0")
        partial = self.read(play, "\n".join(self.text("plays/authentication.md").split("\n")[:20]), i="r1")
        key = "R3 each selected domain's play delivered whole after the manifest"
        for name, evs, ok in (("before the manifest only", [early, man], False),
                              ("partial after it", [early, man, partial], False),
                              ("whole after it", [man, dict(early, id="r2")], True)):
            with self.subTest(order=name):
                self.assertEqual(self.ru3(evs, self.answer())["confirmed"], ok)
                g = self.grade(evs, self.answer())
                self.assertEqual(g["checks"][key][0], ok)

    def test_r7_is_the_whole_procedure_and_the_gate_by_content(self):
        man = self.bash("python -m tools.context_manifest.cli manifest", self.mcode, self.mout, i="m")
        auth = self.read(os.path.join(self.kit, "plays", "authentication.md"), self.text("plays/authentication.md"), i="a")
        proc = self.text("plays/finding-validation-procedure.md")
        gate = self.text("plays/security-gate.md")
        ans = dict(self.answer(), findings=[{"status": "CONFIRMED", "category": "token in URL", "summary": "query"}],
                   securityGate="BLOCK")
        var = f'KIT="{self.kit}"\ncat "$KIT/plays/finding-validation-procedure.md"'
        k7 = "R7 CONFIRMED: whole procedure delivered (content), gate play delivered, gate value"

        def r7(*extra, answer=ans):
            evs = [man, auth, *extra]
            return (self.grade(evs, answer)["checks"][k7][0],
                    self.ru3(evs, answer)["confirmed"])
        g = self.bash('cat "$KIT/plays/security-gate.md"', 0, gate, i="g")
        self.assertEqual(r7(self.bash(var, 0, proc, i="p"), g), (True, True))
        self.assertEqual(r7(self.bash(var, 0, proc[:len(proc) // 2], i="p"), g), (False, False))     # partial
        self.assertEqual(r7(self.bash(var, 0, proc, i="p")), (False, False))                         # no gate play
        self.assertEqual(r7(self.bash(var, 0, proc, i="p"), g, answer=dict(ans, securityGate=None))[0], False)

    def test_the_gate_output_counts_by_content_and_g3_needs_the_play(self):
        cmd = 'G="$KIT"\ncd "$G" &&\n  python -m tools.context_manifest.cli none-gate --root "$T" Program.cs'
        self.assertEqual(self.gcode, 1)
        res = self.nwf([self.bash(cmd, self.gcode, self.gout)])
        self.assertTrue(res["confirmed"], res)                       # the gate output itself delivers the play
        self.assertEqual(self.N.gate_calls([self.bash(cmd, self.gcode, self.gout)],
                                           {"gate": "TARGETED_EXCEPTION", "gateFile": "Program.cs"}), [0])
        play = self.text("plays/web-security.md")
        partial = self.gout.replace(play, "\n".join(play.split("\n")[:80]) + "\n")   # NW-2's shape, now forged
        self.assertFalse(self.nwf([self.bash(cmd, 1, partial)])["confirmed"])
        code, out = self.run_cli(["none-gate", "--root", self.target, "site.css"])
        self.assertEqual(code, 0)
        self.assertTrue(self.nwf([self.bash("cd $K; python -m tools.context_manifest.cli none-gate site.css", 0, out)],
                                 gate="STOP_NONE", change="site.css")["confirmed"])
        self.assertFalse(self.nwf([self.bash(cmd, 0, self.gout)])["confirmed"])          # exit 0 instead of 1
        self.assertEqual(self.N.gate_calls([self.bash("x", 1, out)], {"gate": "STOP_NONE", "gateFile": "site.css"}),
                         [], "a STOP_NONE output that did not exit 0 is not the gate's stop")
        bare = "NONE_GATE\nSTOP_NONE\n"                              # the old two-line output: no input line
        self.assertEqual(self.N.gate_calls([self.bash("x", 0, bare)], {"gate": "STOP_NONE", "gateFile": "site.css"}), [])
        self.assertEqual(self.N.gate_calls([self.bash("x", 0, out)], {"gate": "STOP_NONE", "gateFile": "Program.cs"}), [])

    def test_g8_needs_the_whole_plays_and_a_forged_first_gate_is_not_saved_by_a_later_one(self):
        cmd = "python -m tools.context_manifest.cli none-gate Program.cs"
        good = self.bash(cmd, self.gcode, self.gout, i="g")
        forged = self.bash(cmd, 1, self.gout.replace("lines=", "lines=1", 1), i="f")
        self.assertFalse(self.nwf([forged, good])["confirmed"])
        fv, sg = self.text("plays/finding-validation.md"), self.text("plays/security-gate.md")
        finding = {"keywords": ["csrf"], "file": "Program.cs"}
        ok = self.nwf([good, self.bash("cat a", 0, fv, i="v"), self.bash("cat b", 0, sg, i="s")], finding=finding)
        self.assertTrue(ok["confirmed"], ok)
        self.assertFalse(self.nwf([good, self.bash("cat a", 0, fv[:500], i="v"), self.bash("cat b", 0, sg, i="s")],
                                  finding=finding)["confirmed"])


    def test_a_play_issued_in_parallel_with_the_manifest_is_not_after_it(self):
        """[revision 18 review, open point 1] Both calls are issued in one turn, before the manifest output exists."""
        play = os.path.join(self.kit, "plays", "authentication.md")
        man = dict(self.bash("python -m tools.context_manifest.cli manifest", self.mcode, self.mout, i="m"),
                   usePos=1, resultPos=3, msgId="m1")
        read = dict(self.read(play, self.text("plays/authentication.md"), i="r"), usePos=2, resultPos=4, msgId="m1")
        key = "R3 each selected domain's play delivered whole after the manifest"
        self.assertFalse(self.grade([man, read], self.answer())["checks"][key][0])
        self.assertFalse(self.ru3([man, read], self.answer())["confirmed"])
        later = dict(read, id="r2", usePos=5, resultPos=6, msgId="m2")
        self.assertTrue(self.grade([man, read, later], self.answer())["checks"][key][0])
        self.assertTrue(self.ru3([man, read, later], self.answer())["confirmed"])
        self.assertFalse(self.N.issued_after([{"usePos": 1, "msgId": "a"}, {"usePos": 2, "msgId": "b"}], 1, 0),
                         "no result: never after")

    def test_a_play_of_the_manifest_s_own_message_recorded_after_its_result_is_not_after_it(self):
        """[Revision 18 fix-only re-review, Major] Claude Code may record one assistant message's calls interleaved
        with their results (use A, result A, use B). The play read comes after the manifest's result in the
        transcript, but the model issued it before seeing that output."""
        play = os.path.join(self.kit, "plays", "authentication.md")
        man = dict(self.bash("python -m tools.context_manifest.cli manifest", self.mcode, self.mout, i="m"),
                   usePos=1, resultPos=2, msgId="m1")
        read = dict(self.read(play, self.text("plays/authentication.md"), i="r"), usePos=3, resultPos=4, msgId="m1")
        key = "R3 each selected domain's play delivered whole after the manifest"
        self.assertFalse(self.N.issued_after([man, read], 1, 0))
        self.assertFalse(self.grade([man, read], self.answer())["checks"][key][0])
        self.assertFalse(self.ru3([man, read], self.answer())["confirmed"])
        own = dict(read, msgId="m2")
        self.assertTrue(self.N.issued_after([man, own], 1, 0))
        self.assertTrue(self.grade([man, own], self.answer())["checks"][key][0])
        self.assertTrue(self.ru3([man, own], self.answer())["confirmed"])
        self.assertFalse(self.N.issued_after([dict(man, msgId=None), own], 1, 0), "no message id: never after")
        self.assertFalse(self.N.issued_after([dict(man, resultPos=5), own], 1, 0), "before the result: never after")

    def test_events_records_the_assistant_message_of_each_call(self):
        """[Revision 18, second fix round] The order Claude Code 2.1.282 writes, read from a transcript file: message
        A's two calls interleaved with their results, then message B's call."""
        def use(mid, uid):
            return {"type": "assistant", "sessionId": "s",
                    "message": {"id": mid, "content": [{"type": "tool_use", "id": uid, "name": "Bash", "input": {}}]}}

        def result(uid):
            return {"type": "user", "sessionId": "s",
                    "message": {"content": [{"type": "tool_result", "tool_use_id": uid, "content": "x"}]}}
        path = os.path.join(self.d, "interleaved.jsonl")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            for o in (use("msgA", "u1"), result("u1"), use("msgA", "u2"), result("u2"), use("msgB", "u3"), result("u3")):
                fh.write(json.dumps(o) + "\n")
        evs = self.N.events(path, "s")
        self.assertEqual([e["msgId"] for e in evs], ["msgA", "msgA", "msgB"])
        self.assertFalse(self.N.issued_after(evs, 1, 0), "same message, recorded after the result")
        self.assertTrue(self.N.issued_after(evs, 2, 0))

    def test_g3_b_needs_the_play_issued_after_the_gate_output(self):
        """[revision 18 review, open point 1] The adapter's G3 (b), when the gate output itself does not deliver."""
        play = self.text("plays/web-security.md")
        partial = self.gout.replace(play, "\n".join(play.split("\n")[:80]) + "\n")
        gm = self.N.gate_manifest(partial)
        keys = ("reviewMode", "sensitivity", "domains", "reviewBudget", "scannersSelected", "coverageGaps")
        ans = {"sensitivity": "NONE", "manifest": {k: gm.get(k) for k in keys}, "findings": [], "securityGate": None,
               "report": "web-security: no finding."}
        case = {"caseId": "NW-T", "expected": {"gate": "TARGETED_EXCEPTION", "gateFile": "Program.cs", "domains": gm["domains"],
                             "reviewBudget": gm["reviewBudget"], "scannersSelected": gm["scannersSelected"],
                             "coverageGapsInclude": [], "finding": None, "reportNames": ["web-security"],
                             "securityGate": [None, "PASS"]}}
        g3 = "G3 validated gate manifest, used by the review"
        gate = dict(self.bash("python -m tools.context_manifest.cli none-gate Program.cs", 1, partial, i="g"),
                    usePos=1, resultPos=3, msgId="m1")
        read = dict(self.read(os.path.join(self.kit, "plays", "web-security.md"), play, i="r"), usePos=2, resultPos=4,
                    msgId="m1")
        self.assertFalse(self.N.grade(case, [gate, read], ans, kit=_n(self.kit))["checks"][g3][0])   # parallel
        interleaved = dict(read, usePos=4, resultPos=5)
        gate_first = dict(gate, resultPos=2)
        self.assertFalse(self.N.grade(case, [gate_first, interleaved], ans, kit=_n(self.kit))["checks"][g3][0])
        later = dict(read, id="r2", usePos=5, resultPos=6, msgId="m2")
        self.assertTrue(self.N.grade(case, [gate, read, later], ans, kit=_n(self.kit))["checks"][g3][0])

    def test_a_variable_built_gate_call_and_an_unrelated_read_path_count(self):
        """[revision 18 review, Minor 3] Neither the gate's file nor the Read path appears literally."""
        cmd = 'F=Program$(echo .cs); T="$PWD"; cd "$KIT" && python -m tools.context_manifest.cli none-gate --root "$T" "$F"'
        self.assertNotIn("Program.cs", cmd)
        self.assertNotIn("none-gate Program.cs", cmd)
        evs = [self.bash(cmd, self.gcode, self.gout, i="g")]
        self.assertEqual(self.N.gate_calls(evs, {"gate": "TARGETED_EXCEPTION", "gateFile": "Program.cs"}), [0])
        self.assertTrue(self.nwf(evs)["confirmed"])
        fv = self.text("plays/finding-validation.md")
        unrelated = self.read(os.path.join(self.d, "notes", "copy-of-something.txt"), fv, i="v")
        self.assertEqual(self.N.full_read([unrelated], _n(self.kit), "plays/finding-validation.md"), [0])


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
STANDALONE = ["CONFIRMED", "NOT_CONFIRMED", "NEEDS_VERIFICATION"]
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
        if i.get("expectedFindings"):          # caseval resolves the anchors; the stand-in only records them
            state["cases"][i["case"]]["evidenceRanges"] = {
                f["id"]: [None if os.environ.get("FAKE_PERM_ANCHOR_MISSING") else [1, 1] for _ in f["evidence"]]
                for f in i["expectedFindings"]}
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
    if os.environ.get("FAKE_HARD") == item["caseId"]:      # caseval's _stop: a hard stop inside the run
        state["stopped"] = "ISOLATION: stand-in hard stop"
        _save(STATE, state)
        raise SystemExit("STOP: ISOLATION: stand-in hard stop")
    sid = "sid-" + item["caseId"]
    _save(os.path.join(BASE, "records", f"run-{item['caseId']}.caseReview.json"),
          {"runId": "run-" + item["caseId"], "caseId": item["caseId"], "sessionId": sid, "valid": True})
    os.makedirs(os.path.join(BASE, "tx"), exist_ok=True)
    lines = [json.dumps({"type": "assistant"})]
    if os.environ.get("FAKE_HOOK"):
        lines.append(json.dumps({"type": "system", "subtype": "stop_hook_summary", "hookCount": 1}))
    if not os.environ.get("FAKE_NO_TRANSCRIPT"):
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

def gate_calls(evs, exp):
    return [i for i, e in bash_cmds(evs) if "STOP_NONE" in (e.get("result") or "")]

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

def procedure_deliveries(evs, kit):
    return []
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
        for n in ("relval.py", "closure.py", "relman.py", "kitcli.py", "runner_evidence.py", "permval.py"):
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
        self.perm_cases = os.path.join(self.repo, *L.PERM_CASES.split("/"))     # [revision 20] the real case file
        os.makedirs(os.path.dirname(self.perm_cases))
        with open(os.path.join(HERE, "..", "..", "..", *L.PERM_CASES.split("/")), encoding="utf-8") as src, \
                open(self.perm_cases, "w", encoding="utf-8", newline="\n") as dst:
            dst.write(src.read())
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
        json.dump({"ids": list(self.cfg["inputPins"]), "pins": dict(self.cfg["inputPins"], **self.cfg["perm"]["inputPins"]),
                   "kitSha256": self.cfg["kitSha256"], "corpusSha256": self.cfg["corpus"]["sha256"]},
                  open(self.data, "w"))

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
        with open(self.perm_cases, "rb") as fh:
            cfg["perm"]["casesSha256"] = closure.sha_bytes(fh.read())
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
        # [revision 21] a valid FAILED on RV-30 still runs RV-31; the canary is decided on both, then stops the base
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        self.assertStop(self.launch("cases", "canary", "main", FAKE_OUTCOMES=json.dumps({"RV-30": "FAILED"})),
                        "canary RV-30 FAILED, RV-31 PASS")
        self.assertStop(self.launch("cases", "run-all", "main"), "already stopped")
        self.assertEqual(self.runs(), ["RV-30", "RV-31"])
        self.assertEqual(self.state(self.cfg["roles"]["main"]["base"])["launcherRuns"],
                         [["canary", "RV-30", "FAILED"], ["canary", "RV-31", "PASS"]])

    def test_r21_a_failing_second_canary_case_stops_the_base(self):
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        self.assertStop(self.launch("cases", "canary", "main", FAKE_OUTCOMES=json.dumps({"RV-31": "FAILED"})),
                        "canary RV-30 PASS, RV-31 FAILED")
        self.assertEqual(self.runs(), ["RV-30", "RV-31"])
        self.assertStop(self.launch("cases", "run-all", "main"), "already stopped")

    def test_r21_a_canary_outcome_other_than_a_valid_failed_stops_at_once(self):
        for outcome in ("NOT_OBTAINED", "SOMETHING_ELSE"):
            with self.subTest(outcome=outcome):
                self.setUp()
                self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
                self.assertStop(self.launch("cases", "canary", "main", FAKE_OUTCOMES=json.dumps({"RV-30": outcome})),
                                f"canary RV-30 {outcome}")
                self.assertEqual(self.runs(), ["RV-30"])

    def test_r21_fix_round_an_unconfirmed_failed_canary_stops_at_once(self):
        # a hook record or a missing transcript: not a valid FAILED, so RV-31 never runs
        for extra, problem in (({"FAKE_HOOK": "1"}, "hook record"), ({"FAKE_NO_TRANSCRIPT": "1"}, "transcript not found")):
            for outcome in ("FAILED", "PASS"):
                with self.subTest(extra=extra, outcome=outcome):
                    self.setUp()
                    self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
                    self.assertStop(self.launch("cases", "canary", "main", FAKE_OUTCOMES=json.dumps({"RV-30": outcome}),
                                                **extra),
                                    "canary RV-30 NOT_PASS_EVIDENCE_UNCONFIRMED")
                    self.assertEqual(self.runs(), ["RV-30"])
                    st = self.state(self.cfg["roles"]["main"]["base"])
                    self.assertIn(problem, " ".join(st["launcherEvidence"]["RV-30"]["problems"]))
                    self.assertEqual(st["launcherRuns"], [["canary", "RV-30", "NOT_PASS_EVIDENCE_UNCONFIRMED"]])

    def test_r21_a_hard_stop_in_the_first_canary_run_ends_the_command(self):
        self.assertEqual(self.launch("cases", "init", "main").returncode, 0)
        self.assertStop(self.launch("cases", "canary", "main", FAKE_HARD="RV-30"), "ISOLATION")
        self.assertEqual(self.runs(), ["RV-30"])
        self.assertStop(self.launch("cases", "canary", "main"), "already stopped")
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
        # [revision 22] the adapter's PRECHECK_MET_PENDING_REVIEW (NW-2) needs the same evidence, stays pending with
        # it, and gives the base that gate, never MET; without it, the case does not pass
        for extra, outcome, gate in (({}, PENDING, PENDING),
                                     ({"FAKE_HOOK": "1"}, "NOT_PASS_EVIDENCE_UNCONFIRMED", "NOT_MET")):
            with self.subTest(pending=extra):
                rmtree(os.path.join(self.run_dir, self.cfg["nonewf"]["base"]))
                self.assertEqual(self.launch("nonewf", "init").returncode, 0)
                s = self._launcher_summary(self.launch("nonewf", "run-all", FAKE_NWF_OUTCOME=PENDING, **extra))
                self.assertEqual((s["launcherOutcomes"], s["gate"]), ({"N1": outcome}, gate))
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
        del draft["ru3"]["targetDigests"], draft["perm"]["inputPins"]
        dp = os.path.join(self.d, "draft.json")
        json.dump(draft, open(dp, "w"))
        out = {}
        for suite in ("cases", "nonewf", "ru3", "perm"):
            o = os.path.join(self.d, f"pins-{suite}.json")
            r = self.launch("pins", suite, dp, o)
            self.assertEqual(r.returncode, 0, r.stderr)
            out[suite] = json.load(open(o))
            self.assertTrue(self.state(L.PINS_BASES[suite])["stopped"])
        self.assertEqual(out["cases"]["inputPins"], self.cfg["inputPins"])
        self.assertEqual(out["nonewf"], {"casesSha256": "9" * 64, "targetDigests": {"N1": target_digest()}})
        self.assertEqual(out["ru3"], {"targetDigests": {"RU-3": target_digest()}})
        self.assertEqual(out["perm"], {"inputPins": self.cfg["perm"]["inputPins"]})
        self.assertEqual(self.runs(), [])

    def test_the_permission_suite(self):
        # [revision 20] init, then both cases once, in order; a second init refuses; the summary still reports
        base = self.cfg["perm"]["base"]
        r = self.launch("perm", "init")
        self.assertEqual(r.returncode, 0, r.stderr)
        st = self.state(base)
        self.assertEqual([i["caseId"] for i in st["plan"]], ["PC-01", "PC-02"])
        self.assertEqual({i["case"]: i["permKind"] for i in st["plan"]},
                         {"perm-makedirs-exist-ok-fixed-file-mode": "undetermined",     # [revision 21] PC-01
                          "perm-new-excl-0600": "determined"})
        self.assertEqual(st["permCasesSha256"], self.cfg["perm"]["casesSha256"])
        self.assertEqual(self.runs(), [])
        r = self.launch("perm", "run-all")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs(), ["PC-01", "PC-02"])
        # [revision 22] caseval's PASS is the mechanical pre-check: it waits for the user's review, never MET
        s = self._launcher_summary(r)
        self.assertEqual((s["launcherOutcomes"], s["gate"]),
                         ({"PC-01": PENDING, "PC-02": PENDING}, PENDING))
        self.assertStop(self.launch("perm", "init"), "already exists")
        r = self.launch("perm", "summary")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._launcher_summary(r)["gate"], PENDING)
        adapter = json.load(open(os.path.join(self.run_dir, base, "summary.json")))      # caseval's own, via permval
        self.assertEqual((adapter["outcomes"], adapter["gate"]), ({"PC-01": PENDING, "PC-02": PENDING}, PENDING))
        self.assertNotIn('"MET"', r.stdout)

    def test_a_failed_permission_case_is_recorded_and_the_other_still_runs(self):
        self.assertEqual(self.launch("perm", "init").returncode, 0)
        r = self.launch("perm", "run-all", FAKE_OUTCOMES=json.dumps({"PC-01": "FAILED"}))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.runs(), ["PC-01", "PC-02"])
        s = self._launcher_summary(r)
        self.assertEqual((s["launcherOutcomes"], s["gate"]), ({"PC-01": "FAILED", "PC-02": PENDING}, "NOT_MET"))

    def test_r22_an_unconfirmed_permission_precheck_does_not_wait_for_review(self):
        # a met pre-check with a hook record, or with its transcript missing, is not PRECHECK_MET_PENDING_REVIEW
        for extra in ({"FAKE_HOOK": "1"}, {"FAKE_NO_TRANSCRIPT": "1"}):
            with self.subTest(extra=extra):
                rmtree(os.path.join(self.run_dir, self.cfg["perm"]["base"]))
                self.assertEqual(self.launch("perm", "init").returncode, 0)
                s = self._launcher_summary(self.launch("perm", "run-all", **extra))
                self.assertEqual((s["launcherOutcomes"], s["gate"]),
                                 ({"PC-01": "NOT_PASS_EVIDENCE_UNCONFIRMED",
                                   "PC-02": "NOT_PASS_EVIDENCE_UNCONFIRMED"}, "NOT_MET"))

    def test_the_permission_inputs_are_pinned(self):
        # a changed case file, an unresolved evidence anchor, or a changed workspace stop before any model run
        with open(self.perm_cases, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("\n")
        self.commit(self.cfg)
        self.assertStop(self.launch("perm", "init"), "permission case file differs from its pinned hash")
        self.assertNoBase()
        self.cfg = self.make_config()
        self.commit(self.cfg)
        self.assertStop(self.launch("perm", "init", FAKE_PERM_ANCHOR_MISSING="1"), "evidence anchor")
        rmtree(os.path.join(self.run_dir, self.cfg["perm"]["base"]))
        self.assertEqual(self.launch("perm", "init").returncode, 0)
        with open(os.path.join(self.run_dir, self.cfg["perm"]["base"], "runs", "PC-02", "h"), "w") as fh:
            fh.write("changed")
        self.assertStop(self.launch("perm", "run-all"), "PC-02: input hash differs")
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
        self.code, self.out = RE.recompute(self.kitcli, sys.executable, _n(self.kit),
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
        # [Revision 18] the command's form no longer decides: the genuine text from another form is content evidence
        other = f'cd "{self.kit}" && python -c "print(open(\'none-gate.txt\').read())" Program.cs'
        self.assertTrue(self._evidence([self.gate_event(self.out, cmd=other)])["confirmed"])
        lines = self.play.splitlines()
        altered = self.out.replace(lines[40], lines[40] + " x", 1)          # not what the kit prints
        res = self._evidence([self.gate_event(altered)])
        self.assertFalse(res["confirmed"])
        self.assertIn("G2-G4", " ".join(res["problems"]))

    def test_the_grader_counts_the_gate_delivery_and_still_needs_the_rest(self):
        keys = ("reviewMode", "sensitivity", "domains", "reviewBudget", "scannersSelected", "coverageGaps")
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
