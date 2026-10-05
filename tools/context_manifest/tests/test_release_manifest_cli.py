"""[V4 release hardening, RU-3 fix] The supported manifest command, and the read-in-full validation entry.

RU-3 (a real-use check) showed two process gaps:
- an ad-hoc script printed a validated manifest and then exited 1, and its output was used anyway;
- only the middle of plays/finding-validation.md was read, skipping the per-candidate procedure at its start.
These tests pin the fixes: `cli manifest` prints a manifest only when the whole command succeeds, and
plays/finding-validation-procedure.md holds the procedure verbatim and is the entry the skills require.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, REPO)
from tools.context_manifest import cli, none_gate, orchestrator  # noqa: E402

FIX = os.path.join(REPO, "tests", "fixtures")


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return fh.read().replace("\r\n", "\n")


def _flat(text):
    return re.sub(r"\s+", " ", text)


def _run(args):
    # hermetic: no TYPESAFE_API_KEY, so produce_manifest() never builds a Jev client (review m1)
    env = {k: v for k, v in os.environ.items() if k != "TYPESAFE_API_KEY"}
    out = io.StringIO()
    with redirect_stdout(out), mock.patch.dict(os.environ, env, clear=True), \
            mock.patch("tools.context_manifest.jev_client.JevClient", side_effect=AssertionError("Jev client built")):
        code = cli.main(["manifest", *args])
    return code, out.getvalue()


def _manifest(out):
    lines = [ln for ln in out.splitlines() if ln.startswith("manifest: ")]
    return json.loads(lines[-1][len("manifest: "):]) if lines else None


OK_ARGS = ["--mode", "TARGETED", "--sensitivity", "HIGH", "--domains", "authentication", "--root", FIX, "idor_unsafe.cs"]


class ManifestCommandTests(unittest.TestCase):
    def test_success_prints_ok_and_a_validated_manifest(self):
        code, out = _run(OK_ARGS)
        self.assertEqual((code, out.splitlines()[0]), (0, "MANIFEST_OK"))
        m = _manifest(out)
        self.assertIs(m["validity"]["passed"], True)
        self.assertEqual((m["reviewMode"], m["sensitivity"]), ("TARGETED", "HIGH"))
        self.assertIn("authentication", m["domains"])
        self.assertEqual(m["targetChange"]["files"], ["idor_unsafe.cs"])
        self.assertTrue(out.splitlines()[-1].startswith("manifest: "))
        self.assertIn("jevOutcome: no_token", out.splitlines())   # the hermetic _run really kept Jev out

    def test_it_uses_produce_manifest_with_the_files_texts(self):
        with mock.patch.object(orchestrator, "produce_manifest", wraps=orchestrator.produce_manifest) as spy:
            code, _ = _run(["--mode", "STANDARD", "--sensitivity", "MODERATE", "--root", FIX, "csrf_samesite_lax_deceptive.cs"])
        self.assertEqual(code, 0)
        kw = spy.call_args.kwargs
        self.assertEqual(kw["review_mode"], "STANDARD")
        self.assertEqual(list(kw["scope_texts"]), ["csrf_samesite_lax_deceptive.cs"])
        self.assertIn("ConfigureApplicationCookie", kw["scope_texts"]["csrf_samesite_lax_deceptive.cs"])

    def test_the_signal_floor_still_applies(self):
        code, out = _run(["--mode", "TARGETED", "--sensitivity", "LOW", "--root", FIX, "csrf_samesite_lax_deceptive.cs"])
        self.assertEqual(code, 0)
        self.assertIn("web-security", _manifest(out)["domains"])

    def test_a_failure_after_the_manifest_is_built_prints_no_manifest(self):
        # the RU-3 shape: the manifest exists, then something fails before the command succeeds
        with mock.patch.object(none_gate, "manifest_line", side_effect=RuntimeError("late failure")):
            code, out = _run(OK_ARGS)
        self.assertEqual(code, 2)
        self.assertNotIn("MANIFEST_OK", out)
        self.assertIsNone(_manifest(out))
        self.assertNotIn('"domains"', out)
        self.assertTrue(out.startswith("MANIFEST_ERROR"))

    def test_builder_and_validation_failures_print_no_manifest(self):
        real = orchestrator.produce_manifest

        def invalid(**kw):
            res = real(**kw)
            res.manifest["validity"] = {"passed": False, "failedChecks": ["forced"], "checkedBy": "test"}
            return res
        for name, patch in (("builder raises", mock.patch.object(orchestrator, "produce_manifest",
                                                                  side_effect=orchestrator.OrchestrationError("x"))),
                            ("not validated", mock.patch.object(orchestrator, "produce_manifest", side_effect=invalid))):
            with self.subTest(case=name), patch:
                code, out = _run(OK_ARGS)
                self.assertEqual(code, 2)
                self.assertIsNone(_manifest(out))
                self.assertNotIn("MANIFEST_OK", out)

    def test_bad_arguments_print_no_manifest_and_never_exit_0(self):
        for args in ([], ["-h"], ["--help"], ["--mode", "DEEP", "--sensitivity", "HIGH", "a.cs"],
                     ["--mode", "TARGETED", "--sensitivity", "SEVERE", "--root", FIX, "idor_unsafe.cs"],
                     ["--mode", "TARGETED", "--sensitivity", "HIGH", "--domains", "nonsense", "--root", FIX, "idor_unsafe.cs"],
                     ["--mode", "TARGETED", "--sensitivity", "HIGH", "--root", FIX, "missing.cs"],
                     ["--mode", "TARGETED", "--sensitivity", "HIGH", "--factor-adjustment", "x", "--root", FIX, "idor_unsafe.cs"],
                     ["--mode", "TARGETED", "--sensitivity"]):
            with self.subTest(args=args):
                code, out = _run(args)
                self.assertEqual(code, 2)
                self.assertIsNone(_manifest(out))

    def test_no_file_content_is_printed(self):
        code, out = _run(OK_ARGS)
        self.assertEqual(code, 0)
        self.assertNotIn(_read("tests", "fixtures", "idor_unsafe.cs").splitlines()[3], out)


class ValidationEntryTests(unittest.TestCase):
    ENTRY = _read("plays", "finding-validation-procedure.md")
    PLAY = _read("plays", "finding-validation.md")

    def test_the_entry_is_the_play_sections_verbatim(self):
        body = self.ENTRY.split("<!-- BEGIN verbatim from plays/finding-validation.md -->\n", 1)[1]
        body = body.split("<!-- END verbatim from plays/finding-validation.md -->", 1)[0]
        want = self.PLAY[self.PLAY.index("## Purpose\n"):self.PLAY.index("## Baseline origin\n")].rstrip("\n") + "\n"
        self.assertEqual(body, want)

    def test_the_entry_keeps_every_procedure_step_and_is_short(self):
        for step in ("Reconstruct the attack path", "Confirm attacker control", "Confirm code reachability",
                     "Confirm sink behavior", "Inspect sanitization", "Inspect validation", "Inspect authorization",
                     "Inspect framework protections", "Inspect environmental constraints", "Determine realistic impact",
                     "## Result", "## Confidence model", "## Severity model", "## Attack path requirement (HIGH/CRITICAL)"):
            with self.subTest(step=step):
                self.assertIn(step, self.ENTRY)
        self.assertLess(len(self.ENTRY), 20000)
        # [CHANGED, V4 final B4 fix round] This was `len(ENTRY) < len(PLAY) / 2`, a proxy for "the entry holds the
        # procedure, not the whole play". The play's Evidence Reuse procedure was removed (user decision 2), so the
        # play shrank while the entry did not change, and the proxy no longer measured that. Checked directly
        # instead: none of the play's sections after the copied range is in the entry.
        for later in ("## Baseline origin", "## Vulnerability chaining", "## Rejected findings", "## Feedback Learning",
                      "## Remediation requirements", "## Verification requirements", "## Safe testing",
                      "## Failure handling"):
            with self.subTest(section=later):
                self.assertIn(later, self.PLAY)
                self.assertNotIn(later, self.ENTRY)

    def test_every_validator_path_requires_the_entry(self):
        # review M1: the independent validator role and its wrappers, not only the skills
        for parts, phrase in ((("agents", "security-validator.md"), "Before validating any candidate, read `plays/finding-validation-procedure.md` in full"),
                              (("integrations", "claude", "agents", "security-validator.md"), "plays/finding-validation-procedure.md"),
                              (("agents", "security-team-lead.md"), "the validator reads `plays/finding-validation-procedure.md` in full first"),
                              (("skills", "security-review", "references", "quick-reference.md"), "`plays/finding-validation-procedure.md` (read in full)")):
            with self.subTest(file="/".join(parts)):
                self.assertIn(phrase, _flat(_read(*parts)))

    def test_the_skills_require_reading_the_entry_in_full(self):
        sv = _flat(_read("skills", "security-validate", "SKILL.md"))
        self.assertIn("Before validating any candidate, read `plays/finding-validation-procedure.md` in full", sv)
        self.assertIn("The list below is only an index of that procedure, not a substitute for it.", sv)
        sr = _flat(_read("skills", "security-review", "SKILL.md"))
        self.assertIn("Its procedure is `plays/finding-validation-procedure.md`: read that whole file before validating any candidate.", sr)
        self.assertIn("Reading only part of `plays/finding-validation.md` does not apply the procedure.", sr)
        self.assertIn("also in `plays/finding-validation-procedure.md`, verbatim", _flat(self.PLAY))

    def test_step_1_names_the_command_and_the_exit_rule(self):
        sr = _flat(_read("skills", "security-review", "SKILL.md"))
        self.assertIn("python -m tools.context_manifest.cli manifest --mode <QUICK|STANDARD|TARGETED>", sr)
        self.assertIn("**A manifest is usable only from a command that exited 0 with `MANIFEST_OK`.**", sr)
        self.assertIn("exits non-zero, discard everything it printed, even a manifest that looks complete", sr)
        self.assertIn("manifest", cli._COMMANDS)


if __name__ == "__main__":
    unittest.main()
