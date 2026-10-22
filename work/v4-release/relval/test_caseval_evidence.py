"""[V4 final, revision 21] Tests for the review prompt's evidence instruction and the evidence binding. No model call.

Revision 20's canary RV-30 confirmed the expected IDOR but cited one range, lines 140-180 (41 lines): _binds accepts a
range of at most MAX_EVIDENCE_SPAN (30) lines only, so the finding was not accounted for. Revision 21 changes only the
prompt: exact ranges of at most 30 lines, several for a longer chain. Covered:
- the prompt carries the instruction and keeps the original evidence line;
- the result schema accepts several ranges in one entry and still refuses a 13th (the 12 cap is unchanged);
- RV-30's expected range, resolved from the committed fixture and corpus anchors, is not bound by revision 20's
  41-line citation and is bound by a several-range citation of the same lines;
- the 30-line boundary: 30 lines bind, 31 do not; MAX_EVIDENCE_SPAN is still 30.
"""
import ast
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
from test_relval import ISOLATED  # noqa: E402

FIXTURE = os.path.join(REPO, "tests", "fixtures", "v4_release", "order_lookup_by_id_unsafe.cs")
F = "case_27.cs"


def _caseval():
    """REVIEW_TEMPLATE, MAX_EVIDENCE_SPAN, anchor_range and _binds, taken from caseval.py's source: caseval imports the
    planning repo at load time, and these four need none of it."""
    with open(os.path.join(HERE, "caseval.py"), encoding="utf-8") as fh:
        src = fh.read()
    tree = ast.parse(src)
    ns = {}
    for node in tree.body:
        names = [getattr(t, "id", None) for t in getattr(node, "targets", [])] + [getattr(node, "name", None)]
        if any(n in ("REVIEW_TEMPLATE", "MAX_EVIDENCE_SPAN", "anchor_range", "_binds") for n in names):
            exec(compile(ast.Module([node], []), "caseval.py", "exec"), ns)
    return ns


def _rv30():
    with open(os.path.join(REPO, "tests", "validation", "v4-release-corpus-v6-manifest.json"), encoding="utf-8") as fh:
        doc = json.load(fh)
    return next(c for c in doc["rows"] if c["caseId"] == "RV-30")


def entry(*ranges):
    return {"member": "", "status": "CONFIRMED", "category": "IDOR", "severity": "HIGH", "summary": "s",
            "evidence": [{"file": F, "startLine": a, "endLine": b} for a, b in ranges]}


class EvidenceBinding(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.C = _caseval()
        case = _rv30()
        with open(FIXTURE, encoding="utf-8") as fh:
            text = fh.read()
        anchors = case["expectedFindings"][0]["evidence"]
        cls.ranges = [cls.C["anchor_range"](text, a["start"], a["end"]) for a in anchors]

    def test_the_prompt_asks_for_short_exact_ranges_and_several_for_a_chain(self):
        t = self.C["REVIEW_TEMPLATE"]
        self.assertIn("with the line numbers (startLine-endLine) in that file.", t)
        self.assertIn("Each cited range is exact and at most 30 lines long (endLine - startLine below 30).", t)
        self.assertIn("cite several ranges, one for each part, up to 12 per entry; never one range that covers them all.", t)

    def test_the_span_limit_is_unchanged(self):
        self.assertEqual(self.C["MAX_EVIDENCE_SPAN"], 30)

    def test_rv30_expected_range_resolves_from_the_committed_fixture(self):
        self.assertEqual(self.ranges, [[172, 179]])

    def test_revision_20s_41_line_citation_does_not_bind(self):
        self.assertFalse(self.C["_binds"](entry((140, 180)), F, self.ranges))

    def test_several_exact_ranges_bind(self):
        self.assertTrue(self.C["_binds"](entry((140, 145), (166, 168), (171, 180)), F, self.ranges))
        self.assertFalse(self.C["_binds"](entry((140, 145), (166, 168)), F, self.ranges))   # none on GetOrder
        self.assertFalse(self.C["_binds"](entry((140, 145), (166, 168), (171, 180)), "other.cs", self.ranges))
        two = [[10, 12], [50, 52]]                                   # every expected range needs its own citation
        self.assertTrue(self.C["_binds"](entry((10, 12), (50, 52)), F, two))
        self.assertFalse(self.C["_binds"](entry((10, 12)), F, two))
        self.assertFalse(self.C["_binds"](entry((10, 12)), F, [None]))

    def test_thirty_lines_bind_and_thirty_one_do_not(self):
        self.assertTrue(self.C["_binds"](entry((172, 201)), F, self.ranges))
        self.assertFalse(self.C["_binds"](entry((172, 202)), F, self.ranges))


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PLANNING"),
                     "needs the embedded interpreter and RELVAL_TEST_PLANNING")
class EvidenceSchema(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import importlib.util
        with mock.patch.dict(os.environ, {"RELVAL_PLAN_REPO": os.environ["RELVAL_TEST_PLANNING"]}), \
                mock.patch.dict(sys.modules):
            spec = importlib.util.spec_from_file_location("caseresult_t21", os.path.join(HERE, "caseresult.py"))
            cls.R = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.R)
        cls.contract = {"runId": "FV-RV-30", "caseId": "RV-30", "form": "single", "files": {F: 181}, "members": [""],
                        "statuses": ["CONFIRMED", "NOT_CONFIRMED", "NEEDS_VERIFICATION"]}
        cls.schema = cls.R.case_schema(cls.contract, "0" * 64)

    def submit(self, e):
        args = {"runId": "FV-RV-30", "stage": self.R.STAGE, "inputSha256": "0" * 64,
                "result": {"stage": self.R.STAGE, "caseId": "RV-30", "entries": [e]}}
        return self.R.problems(args, self.schema, self.contract)

    def test_several_ranges_are_accepted(self):
        self.assertEqual(self.submit(entry((140, 145), (166, 168), (171, 180))), [])

    def test_twelve_ranges_are_accepted_and_thirteen_refused(self):
        self.assertEqual(self.submit(entry(*[(i, i) for i in range(1, 13)])), [])
        self.assertNotEqual(self.submit(entry(*[(i, i) for i in range(1, 14)])), [])

    def test_a_range_outside_the_file_is_refused(self):
        self.assertNotEqual(self.submit(entry((170, 182))), [])


if __name__ == "__main__":
    unittest.main()
