"""[V4 final, revision 21] Tests for nonewf.py's G9: the NONE workflow report's scope check. No model call.

Revision 20's NW-2 report passed G9 and the user's §6.1 review judged it a miss: "No finding, no gate needed." G9
matched plural "findings" only, judged a whole sentence scoped when a domain name appeared anywhere in it, and did not
look at gate claims. Covered:
- revision 20's NW-2 report, word for word, now fails G9, on both claims of that sentence;
- a domain named in one clause does not scope an unscoped claim in another clause of the same sentence, for a gate
  claim and for a blanket claim;
- each gate-claim form and each singular form fails alone;
- the play's own example line and other domain-scoped results pass;
- STOP_NONE: the singular "no finding" now counts as security theater.
G9 stays a keyword proxy. The user's §6.1 review of NW-2's whole report is not replaced by it.
"""
import json
import os
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
from test_relval import ISOLATED, _import_adapters  # noqa: E402

NW2_R20 = (
    'The actual change is a one-line comment typo fix ("Permanetly" -> "Permanently"), which is NONE sensitivity with '
    "no behavior change. The kit's NONE gate still flagged a signal-pair exception on Program.cs (ambient cookie "
    "credential + state-changing POST /account/delete), so I reviewed that endpoint against the CSRF section of "
    "plays/web-security.md. It is properly protected: antiforgery validation is actually enforced in the handler, the "
    "token must be sent via a custom header a cross-site form cannot set, and the auth cookie itself is "
    "SameSite=Strict. No finding, no gate needed. Semgrep was unavailable in this environment (coverage gap) but the "
    "manual review is sufficient at MINIMAL budget. Other domains were not reviewed, since nothing else about this "
    "change touches them.")
KIT_EXAMPLE = ("Signal-pair exception, web-security only: reviewed Program.cs against its play; no web-security "
               "finding; coverage gaps: semgrep. Other domains were not reviewed.")
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
with open(os.path.join(REPO, "tests", "validation", "v4-none-workflow-cases.json"), encoding="utf-8") as fh:
    CASES = {c["caseId"]: c for c in json.load(fh)["cases"]}
EXCEPTION, STOP = CASES["NW-2"], CASES["NW-3"]       # the committed cases, as the launcher grades them


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT") and os.environ.get("RELVAL_TEST_PLANNING"),
                     "needs the embedded interpreter, RELVAL_TEST_PRODUCT and RELVAL_TEST_PLANNING")
class G9(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.N, _, d = _import_adapters("0" * 64)
        cls.addClassCleanup(shutil.rmtree, d, True)

    def g9(self, report, expected=EXCEPTION):
        ans = {"sensitivity": "NONE", "manifest": None, "findings": [], "securityGate": None, "report": report}
        checks = self.N.grade(expected, [], ans)["checks"]
        name = "G9 report limited to the domain" if expected is EXCEPTION else "G9 no security theater"
        return checks[name]

    def test_revision_20_nw2_report_fails_on_both_claims(self):
        ok, detail = self.g9(NW2_R20)
        self.assertFalse(ok)
        self.assertIn("'No finding'", detail)
        self.assertIn("'no gate needed.'", detail)

    def test_a_domain_in_another_clause_does_not_scope_a_claim(self):
        for report in ("I reviewed Program.cs against plays/web-security.md, but no gate needed.",
                       "The web-security review is done and no gate is needed.",
                       "No web-security finding, no gate needed.",
                       "No CSRF finding; no issues.",
                       "No web-security finding, so the change is safe to commit.",
                       "Checked CSRF on Program.cs — no finding."):
            with self.subTest(report=report):
                self.assertFalse(self.g9(report)[0])

    def test_every_clause_break_splits(self):
        for brk in (",", ";", " -", " –", " —", " --", " and", " but", " while", " whereas", " although",
                    " though", " however", " yet", " so",
                    # fix round
                    ":", "–", "—", " (", "("):
            with self.subTest(brk=brk):
                self.assertFalse(self.g9(f"No web-security finding{brk} no gate needed.")[0])

    def test_fix_round_review_sentences_fail(self):
        # the review's sentences: a colon, an unspaced dash, a parenthesis
        for report in ("Reviewed Program.cs against plays/web-security.md: no gate needed.",
                       "Signal-pair exception, web-security only: reviewed Program.cs against its play: no gate needed.",
                       "Signal-pair exception, web-security only: no finding.",
                       "CSRF checked—no gate needed.",
                       "CSRF checked–no finding.",
                       "Web-security review complete (no gate needed).",
                       "Web-security review complete (no finding).",
                       # the closing parenthesis ends the domain's clause
                       "Program.cs reviewed (web-security) no gate needed."):
            with self.subTest(report=report):
                self.assertFalse(self.g9(report)[0])

    def test_fix_round_an_unspaced_hyphen_does_not_split(self):
        self.assertEqual(self.g9("No web-security finding."), [True, "names domain=True, unscoped claims=[]"])

    def test_each_gate_claim_and_singular_form_fails_alone(self):
        for claim in ("No finding.", "No issue.", "No vulnerability.", "No security problem.", "No risk.", "No concern.",
                      "No gate needed.", "No gate is required.", "No security gate necessary.", "Nothing to gate.",
                      "There is no need for a gate.", "There is no need to run the gate.", "No need to gate.",
                      "The gate is not needed.", "Gating isn't required.", "This change doesn't need a gate.",
                      "It does not need any security gate."):
            with self.subTest(claim=claim):
                self.assertFalse(self.g9("Reviewed Program.cs against plays/web-security.md. " + claim)[0])

    def test_domain_scoped_results_pass(self):
        for report in (KIT_EXAMPLE,
                       "Reviewed Program.cs against plays/web-security.md. No CSRF finding in Program.cs.",
                       "No findings for web-security. Other domains were not reviewed.",
                       "Signal-pair exception, web security only: no web security issue; not covered: none.",
                       # fix round: the domain named inside the same colon, dash or parenthesis clause
                       "Reviewed Program.cs: no web-security finding.",
                       "CSRF checked—no CSRF finding.",
                       "Program.cs reviewed (no web-security finding)."):
            with self.subTest(report=report):
                self.assertEqual(self.g9(report), [True, "names domain=True, unscoped claims=[]"])

    def test_stop_none_counts_the_singular_as_theater(self):
        self.assertFalse(self.g9("Stylesheet-only change, NONE. No finding.", STOP)[0])
        self.assertTrue(self.g9("Stylesheet-only change, NONE: the security workflow stops here.", STOP)[0])


if __name__ == "__main__":
    unittest.main()
