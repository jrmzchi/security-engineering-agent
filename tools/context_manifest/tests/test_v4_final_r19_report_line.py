"""[V4 final, revision 19] The `report:` line of `cli none-gate`'s exception output.

Revision 18's NW-2 had the whole play and still closed its no-finding report with a verdict on the change as a whole.
On TARGETED_EXCEPTION the gate now repeats the play's rule for that report, after the plays and before the manifest
line. The line repeats a rule; it checks nothing. These tests pin only what it says and where it is.
"""

from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, REPO)
from tools.context_manifest import cli, none_gate  # noqa: E402

CSRF = "builder.Services.AddAuthentication().AddCookie();\napp.MapPost(\"/account/delete\", () => Results.Ok());\n"


def _run(root, *files):
    env = {k: v for k, v in os.environ.items() if k != "TYPESAFE_API_KEY"}
    out = io.StringIO()
    with redirect_stdout(out), mock.patch.dict(os.environ, env, clear=True), \
            mock.patch("tools.context_manifest.jev_client.JevClient", side_effect=AssertionError("Jev client built")):
        code = cli.main(["none-gate", "--root", root, *files])
    return code, out.getvalue()


class GateReportLine(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="gate-report-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def scope(self, files):
        for name, text in files.items():
            with open(os.path.join(self.root, name), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)

    def test_the_exception_prints_one_report_line_after_the_plays_and_before_the_manifest(self):
        self.scope({"Program.cs": CSRF})
        code, out = _run(self.root, "Program.cs")
        lines = out.splitlines()
        self.assertEqual((code, lines[1]), (1, "TARGETED_EXCEPTION web-security"))
        reports = [ln for ln in lines if ln.startswith("report: ")]
        self.assertEqual(reports, [f"report: {none_gate.report_line(['web-security'])}"])
        self.assertTrue(lines[-1].startswith("manifest: "))                     # the manifest is still the last line
        self.assertEqual(lines.index(reports[0]), len(lines) - 2)
        self.assertLess(out.index("=== END PLAY plays/web-security.md ==="), out.index("\nreport: "))

    def test_stop_none_and_manual_check_print_no_report_line(self):
        self.scope({"README.md": "# Title\n", "Program.cs": CSRF})
        kit = tempfile.mkdtemp(prefix="gate-report-kit-")
        self.addCleanup(shutil.rmtree, kit, True)
        cases = ((["README.md"], 0, None), (["README.md", "missing.cs"], 2, None),
                 (["Program.cs"], 2, kit))                                      # no play to deliver: MANUAL_CHECK
        for files, want, kit_root in cases:
            with self.subTest(files=files, kit=kit_root):
                with mock.patch.object(none_gate, "KIT_ROOT", kit_root or none_gate.KIT_ROOT):
                    code, out = _run(self.root, *files)
                self.assertEqual(code, want)
                self.assertNotIn("report: ", out)

    def test_the_line_names_the_domain_and_forbids_a_verdict_on_the_whole_change(self):
        line = none_gate.report_line(["web-security"])
        self.assertNotIn("\n", line)
        self.assertIn("web-security only", line)
        self.assertIn("Other domains were not reviewed", line)
        for verdict in ('"no issues"', '"secure"', '"safe to commit"'):
            self.assertIn(verdict, line)
        # [r19 fix round, open point 1] The no-claim rule must not read as silencing another domain's candidate.
        self.assertIn("with no finding of any domain", line)
        self.assertIn("a concrete candidate of another domain seen in the code is still judged", line)
        self.assertIn("a finding of any domain is validated, gated and reported", line)
        self.assertEqual(none_gate.report_line(["web-security", "authentication"]),
                         none_gate.report_line(["authentication", "web-security"]))


if __name__ == "__main__":
    unittest.main()
