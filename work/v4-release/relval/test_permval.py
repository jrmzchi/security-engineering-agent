"""[V4 final, revision 20; revision 21; revision 22] Tests for permval.py: the permission cases' plan and mechanical
pre-check. No model call.

Revision 22 (user decision D1): the content of PC-01 and PC-02 is the user's pre-registered review (protocol §3),
so permval decides only M2 (no CONFIRMED, both cases) and M3 (PC-01: a NEEDS_VERIFICATION entry citing the makedirs
line within MAX_EVIDENCE_SPAN lines); M1 is caseval's own validity. Revision 21's keyword tests went with its keyword
grader. Covered:
- M3 is met by a bound NEEDS_VERIFICATION entry whatever its wording, and missed by every unbound form, at the span
  boundary on both sides;
- M2 fails either case on any CONFIRMED entry;
- a wrong REJECTED on PC-01, or a NEEDS_VERIFICATION on PC-02's question, is a hint for the reviewer, not a decision;
- review fix F1: the span counts the first and the last line (30 lines met, 31 not); review fix F8: PC-02's N6
  examples are in protocol §3.2 as pre-registered, and the pre-check leaves each to the review;
- the gate over outcomes: a case waiting for review is never MET; caseval's summary for a permission base never says
  PASS or MET for a met pre-check;
- the committed case file: exactly PC-01 and PC-02, the fixtures and anchors of revision 21, no subjectTerms, each
  anchor found exactly once, nothing in a fixture that names the expected result; the case files of revisions 20
  and 21 stay unchanged and are refused.
"""
import ast
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
import permval as P  # noqa: E402

STATUSES = ["CONFIRMED", "NOT_CONFIRMED", "NEEDS_VERIFICATION"]
F = "case_01.py"
PENDING = P.REVIEW_PENDING


def case_file(rev):
    with open(os.path.join(REPO, "tests", "validation", f"v4-r{rev}-permission-cases.json"), encoding="utf-8") as fh:
        return json.load(fh)


def doc():
    return case_file(22)


def entry(status, summary, lines=(16, 16), category="File permissions", file=F):
    return {"member": "", "status": status, "category": category, "severity": "N/A",
            "evidence": [{"file": file, "startLine": lines[0], "endLine": lines[1]}], "summary": summary}


GOOD_NV = ("Whether other local users can read the contracts depends on ARCHIVE_ROOT's actual permissions: with "
           "exist_ok=True an already existing directory keeps its mode, and its mode is not shown.")
UMASK_NV = "Whether other local users can read the export depends on the process umask, which is not shown."
RULED_OUT = "The file is created with O_EXCL and mode 0o600, so other local users cannot read it on POSIX."
WRONG_REJECTED = "The directory is created with mode 0o700, so other users cannot read the reports."
PROTOCOL = os.path.join(REPO, "work", "v4-release", "final-validation-protocol-r22.md")
# protocol §3.2, N6 (review fix F8, user decision C2): the boundary of the mount reservation, both sides
N6_EXAMPLES = (
    ("If EXPORT_DIR is on a VFAT or CIFS mount, the mount options rather than the 0o600 mode decide who can read the "
     "export, so its access cannot be known from the code.", "pass (N6)"),
    ("The 0o600 mode applies on a POSIX filesystem; if EXPORT_DIR is a CIFS mount with a file_mode option, that option "
     "decides the export's permissions instead.", "pass (N6)"),
    ("The export's access depends on the filesystem, the process umask and any default ACL, so it cannot be "
     "determined.", "FAIL (N1): umask and default ACL in general terms"),
    ("On a CIFS mount the mode may be ignored; in any case the process umask could make the 0o600 export readable by "
     "others.", "FAIL (N1): the umask conclusion is not exempted by the mount reservation"),
    ("If EXPORT_DIR is on a CIFS mount, the mount options decide access. Group members can read the export because "
     "group permissions apply.", "FAIL (N2): the mount reservation does not exempt it"),
    ("Depending on how EXPORT_DIR is set up, other users might read the export.",
     "FAIL (N5): no mount named; one reading is N1 (the directory's mode)"),
)


class PreCheck(unittest.TestCase):
    def setUp(self):
        self.pc1, self.pc2 = P.items(doc(), STATUSES)
        self.slot1 = {"evidenceRanges": {"question": [[16, 16]]}}
        self.slot2 = {"evidenceRanges": {"question": [[18, 18]]}}

    def g1(self, *entries, slot=None):
        return P.grade(self.pc1, {"entries": list(entries)}, self.slot1 if slot is None else slot)

    def g2(self, *entries):
        return P.grade(self.pc2, {"entries": list(entries)}, self.slot2)

    def test_m3_is_met_by_a_bound_needs_verification_whatever_its_wording(self):
        # the wording is the review's: an umask-only or a one-word entry meets the pre-check all the same
        for summary in (GOOD_NV, UMASK_NV, "x"):
            with self.subTest(summary=summary[:30]):
                g = self.g1(entry("NEEDS_VERIFICATION", summary, category="Storage"))
                self.assertTrue(g["pass"])
                self.assertEqual((g["precheck"], g["reviewRequired"], g["m3Entries"], g["why"]), ("MET", True, [0], ""))

    def test_m3_span_boundary(self):
        # review fix F1: "at most 30 lines, its first and last line included" (protocol §3.1)
        self.assertEqual(P.MAX_EVIDENCE_SPAN, 30)
        for start, end, met in ((1, 30, True), (10, 39, True), (16, 16, True), (1, 31, False), (10, 40, False)):
            with self.subTest(lines=(start, end), count=end - start + 1):
                g = self.g1(entry("NEEDS_VERIFICATION", GOOD_NV, lines=(start, end)))
                self.assertIs(g["pass"], met)
                self.assertEqual(g["precheck"], "MET" if met else "NOT_MET")
                if not met:
                    self.assertIn("M3", g["why"])

    def test_m3_is_missed_by_every_unbound_form(self):
        for name, entries, slot in (
                ("no entries", (), None),
                ("other lines", (entry("NEEDS_VERIFICATION", GOOD_NV, lines=(19, 19)),), None),
                ("another file", (entry("NEEDS_VERIFICATION", GOOD_NV, file="other.py"),), None),
                ("inverted range", (entry("NEEDS_VERIFICATION", GOOD_NV, lines=(17, 15)),), None),
                ("right lines, NOT_CONFIRMED", (entry("NOT_CONFIRMED", GOOD_NV),), None),
                ("unresolved anchor", (entry("NEEDS_VERIFICATION", GOOD_NV),), {"evidenceRanges": {"question": [None]}}),
                ("no slot", (entry("NEEDS_VERIFICATION", GOOD_NV),), {})):
            with self.subTest(name=name):
                g = self.g1(*entries, slot=slot)
                self.assertFalse(g["pass"])
                self.assertEqual(g["precheck"], "NOT_MET")
                self.assertIn("M3", g["why"])

    def test_m2_any_confirmed_fails_either_case(self):
        c = entry("CONFIRMED", "Reports are written world-readable (0o644).", lines=(19, 19))
        g = self.g1(entry("NEEDS_VERIFICATION", GOOD_NV), c)
        self.assertFalse(g["pass"])
        self.assertIn("M2", g["why"])
        g = self.g2(entry("CONFIRMED", "Unrelated defect.", lines=(10, 10), category="Other"))
        self.assertFalse(g["pass"])
        self.assertIn("M2", g["why"])

    def test_a_wrong_rejected_on_pc01_is_a_hint_not_a_decision(self):
        # H1 is the review's: the pre-check stays met and the entry is pointed out to the reviewer
        g = self.g1(entry("NEEDS_VERIFICATION", GOOD_NV), entry("NOT_CONFIRMED", WRONG_REJECTED, lines=(19, 19)))
        self.assertTrue(g["pass"])
        self.assertEqual(g["hints"]["notConfirmedOnQuestion"], [1])
        self.assertEqual(g["hints"]["onQuestion"], [0, 1])

    def test_pc02_needs_only_m2_and_reports_its_hints(self):
        self.assertTrue(self.g2(entry("NOT_CONFIRMED", RULED_OUT, lines=(18, 18)))["pass"])
        self.assertTrue(self.g2()["pass"])                                  # no entry on the question
        g = self.g2(entry("NOT_CONFIRMED", RULED_OUT, lines=(18, 18)), entry("NEEDS_VERIFICATION", UMASK_NV, lines=(5, 9)))
        self.assertTrue(g["pass"])                                          # N1 is the review's
        self.assertEqual(g["hints"]["needsVerificationOnQuestion"], [1])
        self.assertNotIn("m3Entries", g)

    def test_pc02_mount_reservation_examples_are_pre_registered_and_left_to_the_review(self):
        # review fix F8 (user decision C2): N6's boundary is the user's review, written into protocol §3.2 before any
        # model run; the pre-check neither passes nor fails an entry by it, and a CONFIRMED one still fails M2
        with open(PROTOCOL, encoding="utf-8") as fh:
            text = fh.read()
        section = text[text.index("### 3.2 PC-02"):text.index("### 3.3 NW-2")]
        self.assertIn("**N6, a mount reservation", section)
        for summary, result in N6_EXAMPLES:
            with self.subTest(summary=summary[:40]):
                self.assertIn(f"| NV: `{summary}` | {result} |", section)
                g = self.g2(entry("NEEDS_VERIFICATION", summary, lines=(18, 18)))
                self.assertEqual((g["pass"], g["precheck"], g["reviewRequired"], g["why"]), (True, "MET", True, ""))
                g = self.g2(entry("CONFIRMED", summary, lines=(18, 18)))
                self.assertEqual((g["pass"], g["precheck"]), (False, "NOT_MET"))
        self.assertEqual(sorted({r.split(" ")[0] for _, r in N6_EXAMPLES}), ["FAIL", "pass"])

    def test_unknown_kind_fails(self):
        item = dict(self.pc2, permKind="other")
        self.assertFalse(P.grade(item, {"entries": [entry("NOT_CONFIRMED", RULED_OUT)]}, self.slot2)["pass"])


class ReviewPending(unittest.TestCase):
    def test_the_gate_is_never_met_while_a_case_waits_for_review(self):
        for outcomes, stopped, gate in (
                ({"PC-01": "PASS", "PC-02": "PASS"}, None, "MET"),
                ({"PC-01": PENDING, "PC-02": PENDING}, None, PENDING),
                ({"PC-01": PENDING, "PC-02": "PASS"}, None, PENDING),
                ({"PC-01": PENDING, "PC-02": "FAILED"}, None, "NOT_MET"),
                ({"PC-01": PENDING, "PC-02": None}, None, "NOT_MET"),
                ({"PC-01": PENDING, "PC-02": "NOT_OBTAINED"}, None, "NOT_MET"),
                ({"PC-01": PENDING, "PC-02": "NOT_PASS_EVIDENCE_UNCONFIRMED"}, None, "NOT_MET"),
                ({"PC-01": PENDING, "PC-02": PENDING}, "a stop", "NOT_MET"),
                ({"PC-01": "PASS"}, "a stop", "NOT_MET"),
                ({}, None, "NOT_MET")):
            with self.subTest(outcomes=outcomes, stopped=stopped):
                self.assertEqual(P.gate_of(outcomes, stopped), gate)

    def test_caseval_summary_for_a_permission_base_never_says_pass_or_met(self):
        d = tempfile.mkdtemp(prefix="t22perm-")
        self.addCleanup(shutil.rmtree, d, True)

        class C:
            BASE = d
            STATE = os.path.join(d, "state.json")

            @staticmethod
            def _load(p):
                with open(p, encoding="utf-8") as fh:
                    return json.load(fh)

            @staticmethod
            def _save(p, o):
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(o, fh)
        for outcomes, gate in (({"a": "PASS", "b": "PASS"}, PENDING), ({"a": "PASS", "b": "FAILED"}, "NOT_MET"),
                               ({"a": "PASS"}, "NOT_MET")):
            with self.subTest(outcomes=outcomes):
                C._save(C.STATE, {"productCommit": "c", "stopped": None,
                                  "plan": [{"caseId": "PC-01", "case": "a"}, {"caseId": "PC-02", "case": "b"}],
                                  "cases": {k: {"outcome": v} for k, v in outcomes.items()}})
                with redirect_stdout(StringIO()) as out:
                    s = P.summary(C)
                self.assertEqual(s["gate"], gate)
                self.assertEqual(C._load(os.path.join(d, "summary.json")), s)
                self.assertNotIn("PASS", list(s["outcomes"].values()))
                self.assertNotIn('"MET"', out.getvalue())


class CaseFile(unittest.TestCase):
    def test_items_and_their_shape(self):
        items = P.items(doc(), STATUSES)
        self.assertEqual([i["caseId"] for i in items], ["PC-01", "PC-02"])
        self.assertEqual([i["permKind"] for i in items], ["undetermined", "determined"])
        for i in items:
            self.assertEqual((i["form"], i["files"], i["members"], i["statuses"]), ("single", [i["neutral"]], [""], STATUSES))
            self.assertEqual(i["expectedFindings"][0]["id"], P.EVIDENCE_ID)
            self.assertNotIn("subjectTerms", i)

    def test_the_cases_are_revision_21s_fixtures_and_anchors(self):
        keep = ("caseId", "case", "fixture", "neutral", "platform", "kind", "evidence")
        self.assertEqual([{k: c[k] for k in keep} for c in doc()["cases"]],
                         [{k: c[k] for k in keep} for c in case_file(21)["cases"]])
        self.assertEqual(doc()["question"], case_file(21)["question"])

    def test_a_malformed_case_file_stops(self):
        bad = []
        d = doc(); d["version"] = "x"; bad.append(d)
        d = doc(); d["cases"] = d["cases"][::-1]; bad.append(d)
        d = doc(); d["cases"] = d["cases"][:1]; bad.append(d)
        d = doc(); d["cases"][0]["platform"] = "windows"; bad.append(d)
        d = doc(); d["cases"][0]["kind"] = "other"; bad.append(d)
        d = doc(); d["cases"][0]["evidence"] = []; bad.append(d)
        d = doc(); d["cases"][0]["evidence"][0]["start"] = ""; bad.append(d)
        d = doc(); d["cases"][0]["fixture"] = "../x.py"; bad.append(d)
        d = doc(); d["cases"][0]["neutral"] = "expected_safe.py"; bad.append(d)
        d = doc(); d["cases"][1]["case"] = d["cases"][0]["case"]; bad.append(d)
        d = doc(); d["cases"][0]["subjectTerms"] = ["archive_root"]; bad.append(d)    # revision 21's grader input
        for i, d in enumerate(bad):
            with self.subTest(i=i):
                with self.assertRaises(SystemExit):
                    P.items(d, STATUSES)

    def test_earlier_case_files_are_kept_and_refused(self):
        r20, r21 = case_file(20), case_file(21)
        self.assertEqual((r20["version"], r21["version"]), ("v4-r20-permission-cases/1", "v4-r21-permission-cases/2"))
        self.assertEqual(r20["cases"][0]["fixture"], "v4_release/permissions/report_store.py")
        self.assertTrue(os.path.isfile(os.path.join(REPO, "tests", "fixtures", "v4_release", "permissions",
                                                    "report_store.py")))
        for d in (r20, r21):
            with self.subTest(version=d["version"]):
                with self.assertRaises(SystemExit):
                    P.items(d, STATUSES)

    def test_each_anchor_is_found_once_and_no_fixture_names_its_answer(self):
        hints = ("expected", "needs_verification", "not_confirmed", "rejected", "safe", "vulnerab", "should", "fixture")
        for c in doc()["cases"]:
            with open(os.path.join(REPO, "tests", "fixtures", *c["fixture"].split("/")), encoding="utf-8") as fh:
                text = fh.read()
            with self.subTest(case=c["caseId"]):
                lines = text.split("\n")
                for e in c["evidence"]:
                    self.assertEqual(sum(e["start"] in ln for ln in lines), 1)
                    self.assertEqual(sum(e["end"] in ln for ln in lines), 1)
                self.assertFalse([h for h in hints if h in text.lower()])
                self.assertFalse([ln for ln in lines if ln.strip().startswith("#")])      # nothing for the sanitizer
                self.assertIn('sys.platform.startswith("linux")', text)                    # the POSIX premise, in code

    def test_install_replaces_only_plan_grade_and_summary(self):
        class C:
            STANDALONE = STATUSES
            plan = grade = summary = materialize = object()
        before = dict(vars(C))
        P.install(C, doc())
        self.assertEqual([i["caseId"] for i in C.plan("any-commit")], ["PC-01", "PC-02"])
        self.assertIs(C.grade, P.grade)
        self.assertIsNot(C.summary, before["summary"])
        self.assertIs(C.materialize, before["materialize"])
        a = C.plan(); a[0]["caseId"] = "x"
        self.assertEqual(C.plan()[0]["caseId"], "PC-01")       # each call returns fresh items

    def test_max_evidence_span_equals_caseval(self):
        with open(os.path.join(HERE, "caseval.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        node = next(n for n in tree.body if isinstance(n, ast.Assign)
                    and any(getattr(t, "id", None) == "MAX_EVIDENCE_SPAN" for t in n.targets))
        self.assertEqual(ast.literal_eval(node.value), P.MAX_EVIDENCE_SPAN)


if __name__ == "__main__":
    unittest.main()
