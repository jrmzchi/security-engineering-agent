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
[Revision 22, user decision D2] On NW-2 G9 is recorded only (Revision22RecordOnly); NW-3's G9 still decides.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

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


G9_SCOPE, G9_THEATER = "G9 report limited to the domain", "G9 no security theater"


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT") and os.environ.get("RELVAL_TEST_PLANNING"),
                     "needs the embedded interpreter, RELVAL_TEST_PRODUCT and RELVAL_TEST_PLANNING")
class Revision22RecordOnly(unittest.TestCase):
    """[Revision 22, user decision D2] NW-2's G9 is a record: G1-G8 are its mechanical pre-check, a met pre-check is
    PRECHECK_MET_PENDING_REVIEW, and the user's §6.1 review decides its scope. NW-3's G9 still decides its pass."""

    @classmethod
    def setUpClass(cls):
        cls.N, _, d = _import_adapters("0" * 64)
        cls.addClassCleanup(shutil.rmtree, d, True)

    def names(self, case):
        ans = {"sensitivity": "NONE", "manifest": None, "findings": [], "securityGate": None, "report": "r"}
        return list(self.N.grade(case, [], ans)["checks"])          # the real check names of that case

    def test_nw2_g9_alone_does_not_decide_and_every_other_check_does(self):
        names = self.names(EXCEPTION)
        self.assertIn(G9_SCOPE, names)
        v = self.N.verdict({k: (k != G9_SCOPE, "") for k in names}, EXCEPTION["expected"])
        self.assertEqual(v, {"pass": True, "recordOnly": [G9_SCOPE], "reviewPending": True})
        for k in names:
            if k != G9_SCOPE:
                with self.subTest(check=k):
                    v = self.N.verdict({n: (n != k, "") for n in names}, EXCEPTION["expected"])
                    self.assertFalse(v["pass"])
                    self.assertTrue(v["reviewPending"])

    def test_nw3_g9_still_decides(self):
        names = self.names(STOP)
        self.assertIn(G9_THEATER, names)
        v = self.N.verdict({k: (k != G9_THEATER, "") for k in names}, STOP["expected"])
        self.assertEqual(v, {"pass": False, "recordOnly": [], "reviewPending": False})

    def test_nw1_with_its_finding_is_not_review_pending(self):
        names = self.names(CASES["NW-1"])
        self.assertNotIn(G9_SCOPE, names)
        self.assertEqual(self.N.verdict({k: (True, "") for k in names}, CASES["NW-1"]["expected"]),
                         {"pass": True, "recordOnly": [], "reviewPending": False})

    def test_grade_carries_the_verdict(self):
        ans = {"sensitivity": "NONE", "manifest": None, "findings": [], "securityGate": None, "report": "No finding."}
        g = self.N.grade(EXCEPTION, [], ans)
        self.assertEqual((g["recordOnly"], g["reviewPending"]), ([G9_SCOPE], True))
        self.assertFalse(g["checks"][G9_SCOPE][0])
        self.assertEqual(g["pass"], all(v[0] for k, v in g["checks"].items() if k != G9_SCOPE))

    def test_run_all_labels_a_met_precheck_pending_review_and_the_gate_is_not_met(self):
        from unittest import mock
        d = tempfile.mkdtemp(prefix="t22nw-")
        self.addCleanup(shutil.rmtree, d, True)
        state_path = os.path.join(d, "state.json")
        for grade, outcome, gate in (({"pass": True, "reviewPending": True}, self.N.REVIEW_PENDING, self.N.REVIEW_PENDING),
                                     ({"pass": True, "reviewPending": False}, "PASS", "MET"),
                                     ({"pass": False, "reviewPending": True}, "FAILED", "NOT_MET")):
            with self.subTest(grade=grade):
                self.N._save(state_path, {"cases": {"NW-2": {"outcome": None, "attempts": []}}, "stopped": None})
                rec = {"attempt": 1, "valid": True, "reasons": [], "wallSeconds": 0, "grade": grade}
                out = StringIO()
                with mock.patch.object(self.N, "STATE", state_path), \
                        mock.patch.object(self.N, "attempt", lambda state, cid: rec), redirect_stdout(out):
                    self.N.cmd_run_all()
                self.assertEqual(self.N._load(state_path)["cases"]["NW-2"]["outcome"], outcome)
                self.assertEqual(json.loads(out.getvalue().splitlines()[-1])["gate"], gate)

    def test_the_review_label_and_the_gate_equal_permval(self):
        import permval
        self.assertEqual(self.N.REVIEW_PENDING, permval.REVIEW_PENDING)
        p = permval.REVIEW_PENDING
        for outcomes in ({}, {"a": "PASS"}, {"a": p}, {"a": p, "b": "PASS"}, {"a": p, "b": "FAILED"},
                         {"a": None}, {"a": "NOT_OBTAINED"}):
            for stopped in (None, "x"):
                with self.subTest(outcomes=outcomes, stopped=stopped):
                    self.assertEqual(self.N.gate_of(outcomes, stopped), permval.gate_of(outcomes, stopped))


if __name__ == "__main__":
    unittest.main()
