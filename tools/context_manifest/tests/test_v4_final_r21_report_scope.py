"""[V4 final, revision 21] The exception's no-finding report names its domain in the result and makes no gate claim.

Revision 20's NW-2 closed with "No finding, no gate needed.": a bare "no finding" and a gate claim, both read as a
verdict on the whole change. The play and the gate's `report:` line now both say so. These tests pin only the words;
nothing here checks a report.
"""

from __future__ import annotations

import os
import re
import sys
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, REPO)
from tools.context_manifest import none_gate  # noqa: E402


def _play_bullet():
    with open(os.path.join(REPO, "plays", "security-change-detection.md"), encoding="utf-8") as fh:
        text = fh.read()
    start = text.index("- no finding: one line naming the check")
    return re.sub(r"\s+", " ", text[start:text.index("### LOW", start)])


class ReportScope(unittest.TestCase):

    def test_the_play_requires_the_domain_in_the_result_and_forbids_a_gate_claim(self):
        bullet = _play_bullet()
        self.assertIn('"no web-security finding", never a bare "no finding"', bullet)
        self.assertIn("a domain named elsewhere in the sentence does not scope it", bullet)
        self.assertIn('Do not say whether a gate is needed ("no gate needed")', bullet)
        self.assertIn("The gate's `report:` line repeats this rule", bullet)

    def test_the_report_line_repeats_both_rules_for_its_domains(self):
        line = none_gate.report_line(["web-security"])
        self.assertNotIn("\n", line)
        self.assertIn('("no web-security finding", never a bare "no finding")', line)
        self.assertIn('do not say whether a gate is needed (no "no gate needed")', line)
        both = none_gate.report_line(["web-security", "authentication"])
        self.assertIn('("no authentication, web-security finding", never a bare "no finding")', both)


if __name__ == "__main__":
    unittest.main()
