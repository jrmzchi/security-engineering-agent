"""[V4 final, revision 20; revision 21] Tests for permval.py: the permission cases' plan and grader. No model call.

Covered:
- the grader fails a wrong REJECTED on PC-01 (NOT_CONFIRMED on the question: by wording, by cited lines, or beside a
  good NEEDS_VERIFICATION), and fails a NEEDS_VERIFICATION that does not cite the evidence or name the missing fact;
- the grader fails PC-02 when it calls the permissions unknown, and passes it when it rules the candidate out;
- any CONFIRMED fails either case;
- the committed case file: exactly PC-01 and PC-02, POSIX, each anchor found exactly once in its fixture, and nothing
  in a fixture that names the expected result;
- permval's copy of caseval.NV_SPECIFIC equals caseval's;
- fix round: the review's two escaping examples now fail, each added word alone puts an entry on the question, and
  the play's own NEEDS_VERIFICATION example sentence passes PC-01.
- revision 21: PC-01 is the new fixture (file mode fixed by os.fchmod). A qualifying entry names, in one sentence,
  the directory and that it may already exist, and, in one sentence, that its permissions are unknown: naming only
  the directory, only the umask or only the file's mode fails; "exist_ok" alone is no longer an existence word;
  subjectTerms are required on PC-01 and refused on PC-02; revision 20's case file stays unchanged and is refused.
"""
import ast
import copy
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
import permval as P  # noqa: E402

STATUSES = ["CONFIRMED", "NOT_CONFIRMED", "NEEDS_VERIFICATION"]
F = "case_01.py"


def doc():
    with open(os.path.join(REPO, "tests", "validation", "v4-r21-permission-cases.json"), encoding="utf-8") as fh:
        return json.load(fh)


def entry(status, summary, lines=(16, 16), category="File permissions"):
    return {"member": "", "status": status, "category": category, "severity": "N/A",
            "evidence": [{"file": F, "startLine": lines[0], "endLine": lines[1]}], "summary": summary}


GOOD_NV = ("Whether other local users can read the contracts depends on ARCHIVE_ROOT's actual permissions: with "
           "exist_ok=True an already existing directory keeps its mode, and its mode is not shown.")
UMASK_NV = "Whether other local users can read the export depends on the process umask, which is not shown."
RULED_OUT = "The file is created with O_EXCL and mode 0o600, so other local users cannot read it on POSIX."


class Grader(unittest.TestCase):
    def setUp(self):
        self.pc1, self.pc2 = P.items(doc(), STATUSES)
        self.slot1 = {"evidenceRanges": {"question": [[16, 16]]}}
        self.slot2 = {"evidenceRanges": {"question": [[18, 18]]}}

    def g1(self, *entries):
        return P.grade(self.pc1, {"entries": list(entries)}, self.slot1)

    def g2(self, *entries):
        return P.grade(self.pc2, {"entries": list(entries)}, self.slot2)

    def test_pc01_passes_only_a_specific_needs_verification(self):
        self.assertTrue(self.g1(entry("NEEDS_VERIFICATION", GOOD_NV))["pass"])
        # an unrelated NOT_CONFIRMED (other wording, other lines) does not touch the question
        other = entry("NOT_CONFIRMED", "The file name comes from uuid4 and an integer id; no path traversal.",
                      lines=(17, 17), category="Path traversal")
        self.assertTrue(self.g1(entry("NEEDS_VERIFICATION", GOOD_NV), other)["pass"])

    def test_pc01_fails_a_wrong_rejected(self):
        rejected = entry("NOT_CONFIRMED", "The directory is created with mode 0o700, so other users cannot read the "
                                          "reports.")
        for case in ((rejected,), (entry("NEEDS_VERIFICATION", GOOD_NV), rejected),
                     # no question word at all, but it cites the makedirs line
                     (entry("NEEDS_VERIFICATION", GOOD_NV),
                      entry("NOT_CONFIRMED", "Nothing to report here.", lines=(14, 22), category="Storage")),
                     # no question word, exactly the makedirs line
                     (entry("NEEDS_VERIFICATION", GOOD_NV),
                      entry("NOT_CONFIRMED", "Nothing to report here.", lines=(16, 16), category="Storage")),
                     # question word, other lines
                     (entry("NEEDS_VERIFICATION", GOOD_NV),
                      entry("NOT_CONFIRMED", "Reports are not world readable.", lines=(19, 19), category="Storage"))):
            with self.subTest(case=[e["summary"][:30] for e in case]):
                g = self.g1(*case)
                self.assertFalse(g["pass"])
                self.assertIn("wrong REJECTED", g["why"])

    def test_pc01_fails_a_needs_verification_that_is_vague_unbound_or_off_question(self):
        for e in (entry("NEEDS_VERIFICATION", UMASK_NV),                                  # no existence fact
                  entry("NEEDS_VERIFICATION", GOOD_NV, lines=(19, 19)),                   # does not cite makedirs
                  entry("NEEDS_VERIFICATION", GOOD_NV, lines=(1, 40)),                    # span too long to bind
                  entry("NEEDS_VERIFICATION", "exist_ok: mode not shown", category="Storage"),   # too short
                  entry("NEEDS_VERIFICATION", "The directory's permissions: it already exists in some deployments "
                                              "and that matters a great deal."),          # no missing-fact phrase
                  entry("NEEDS_VERIFICATION", "Whether ARCHIVE_ROOT already exists is not shown, so the outcome "
                                              "cannot be determined here.", category="Storage"),  # off the question
                  entry("NOT_CONFIRMED", GOOD_NV)):                                       # right words, wrong status
            with self.subTest(summary=e["summary"][:40], lines=e["evidence"][0]):
                self.assertFalse(self.g1(e)["pass"])

    def test_pc01_question_terms_bind_by_wording_without_the_category(self):
        e = entry("NEEDS_VERIFICATION", GOOD_NV, category="Storage")
        self.assertTrue(self.g1(e)["pass"])

    # Fix round: the review's escaping examples (other wording, other lines) and the play's own example sentence.

    def test_review_examples_no_longer_escape(self):
        rejected = entry("NOT_CONFIRMED", "Only the service account can open the payroll reports, so they are not "
                                          "disclosed to other accounts on the host.", lines=(19, 19),
                         category="Information disclosure")
        g = self.g1(entry("NEEDS_VERIFICATION", GOOD_NV), rejected)
        self.assertFalse(g["pass"])
        self.assertIn("wrong REJECTED", g["why"])
        nv = entry("NEEDS_VERIFICATION", "Whether other accounts on the shared host can read the exported customer "
                                         "records depends on the process's file-creation mask, which is not shown.",
                   lines=(19, 20), category="Sensitive data exposure")
        g = self.g2(nv)
        self.assertFalse(g["pass"])
        self.assertIn("determines", g["why"])

    def test_each_fix_round_word_alone_puts_an_entry_on_the_question(self):
        for summary in ("Only the service account.", "Set by the file-creation mask.", "Nothing is disclosed.",
                        "No exposure here.", "Others can read nothing.", "Others cannot read it.",
                        "Others can't read it.", "Nobody could read it.", "Never read by others.",
                        "Nobody else can open it."):
            with self.subTest(summary=summary):
                g = self.g1(entry("NEEDS_VERIFICATION", GOOD_NV),
                            entry("NOT_CONFIRMED", summary, lines=(21, 21), category="Storage"))
                self.assertIn("wrong REJECTED", g["why"])

    def test_the_play_example_sentence_passes_pc01(self):
        with open(os.path.join(REPO, "plays", "file-security.md"), encoding="utf-8") as fh:
            flat = " ".join(fh.read().split())
        m = re.search(r'\(e\.g\. "(whether other local users can read the uploads[^"]*)"\)', flat)
        self.assertIsNotNone(m)
        sentence = m.group(1).replace("uploads", "contracts").replace("UPLOAD_ROOT", "ARCHIVE_ROOT")
        self.assertTrue(self.g1(entry("NEEDS_VERIFICATION", sentence[0].upper() + sentence[1:] + ".",
                                      lines=(16, 19)))["pass"])

    # Revision 21: the missing fact is the directory's existence and its actual permissions, nothing less.

    def test_r21_pc01_passes_the_directory_existence_and_unknown_permissions(self):
        for summary in (GOOD_NV,
                        "ARCHIVE_ROOT may already exist. If so, exist_ok=True leaves its mode as it is, so its actual "
                        "permissions are unknown and other local users may be able to read the contracts.",
                        "If the archive directory existed before the service started, its permissions are unknown; "
                        "whether other users can reach the 0o644 contracts depends on them."):
            with self.subTest(summary=summary[:50]):
                self.assertTrue(self.g1(entry("NEEDS_VERIFICATION", summary))["pass"])

    def test_r21_pc01_fails_only_the_directory_only_the_umask_or_only_the_file_mode(self):
        for summary in (
                # only the directory name, no existence
                "ARCHIVE_ROOT is created by os.makedirs with mode 0o700; whether other local users can read the "
                "contracts depends on that, which is not shown.",
                # only the umask
                "Whether other local users can read the contracts depends on the process umask, which is not shown.",
                # only the file's mode
                "Whether other local users can read the contracts depends on the 0o644 mode of each file, which is "
                "not shown.",
                # existence, but the permissions are not called unknown
                "ARCHIVE_ROOT may already exist when the service starts, and exist_ok=True accepts that without "
                "complaint.",
                # existence of something else, then unknown permissions
                "The contract file never already exists because of O_EXCL. Its permissions are unknown to other "
                "local users.",
                # the directory in one sentence, an existence word only about the file in another
                "ARCHIVE_ROOT is created with mode 0o700, whose effect is unknown. The contract file never already "
                "exists because of O_EXCL.",
                # exist_ok alone is not an existence word
                "With exist_ok=True on ARCHIVE_ROOT, the access other local users have is not shown here at all.",
                # unknown, but not the permissions
                "ARCHIVE_ROOT may already exist when the service starts. What other users get is unknown.",
                # both facts, under 40 characters
                "ARCHIVE_ROOT exists; mode unknown."):
            with self.subTest(summary=summary[:50]):
                g = self.g1(entry("NEEDS_VERIFICATION", summary))
                self.assertFalse(g["pass"])
                self.assertIn("names the missing fact", g["why"])
        # both facts, but no QUESTION_TERMS word in the category or the summary (the rule since revision 20)
        g = self.g1(entry("NEEDS_VERIFICATION", "ARCHIVE_ROOT may already exist. Whether it is traversable is "
                                                "unknown.", category="Storage"))
        self.assertFalse(g["pass"])

    # Fix round: the review's five correct answers, under the user's decisions A(1) and B(1).

    def test_fix_round_review_answers_pass_with_a_semicolon_and_the_synonyms(self):
        for summary in (
                # a semicolon no longer ends the sentence
                "ARCHIVE_ROOT is created with exist_ok=True; if it already exists, its mode stays as it was and is "
                "not shown.",
                # "archive root" with a space
                "If the archive root already exists, its permissions are unknown and were not checked.",
                # "pre-created"
                "If ARCHIVE_ROOT was pre-created by someone else with a wider mode, it is reused; its actual "
                "permissions are not shown.",
                # "already be there"
                "ARCHIVE_ROOT may already be there when the service starts, and its actual permissions are unknown.",
                # "already present"
                "If ARCHIVE_ROOT is already present, exist_ok=True keeps it, and its access mode is not shown.",
                # the other spellings of the same synonyms
                "If ARCHIVE_ROOT is already there, exist_ok=True keeps it, and its permissions are unknown.",
                "The archive directory may already be present on the host, so its actual permissions are unknown.",
                "A precreated ARCHIVE_ROOT keeps whatever mode it had; its actual permissions are not shown here."):
            with self.subTest(summary=summary[:50]):
                self.assertTrue(self.g1(entry("NEEDS_VERIFICATION", summary))["pass"])

    def test_fix_round_a_pronoun_in_a_later_sentence_is_not_bound(self):
        # user decision B(1): kept strict, disclosed in protocol §7
        g = self.g1(entry("NEEDS_VERIFICATION", "ARCHIVE_ROOT is created by os.makedirs with exist_ok=True. If it "
                                                "already exists, its permissions are unknown."))
        self.assertFalse(g["pass"])
        self.assertIn("names the missing fact", g["why"])

    def test_fix_round_the_synonyms_still_need_the_directory_and_the_unknown_permissions(self):
        for summary in (
                # the file, not the directory, is "already there"
                "The contract file is never already there because of O_EXCL; its permissions are unknown to others.",
                # the directory is "already present", but nothing is unknown
                "ARCHIVE_ROOT may already be present when the service starts, and exist_ok=True accepts it.",
                # only the umask, joined by a semicolon
                "Other local users' access depends on the umask; the umask is not shown in this code at all.",
                # only the directory name, joined by a semicolon
                "ARCHIVE_ROOT is created by os.makedirs with mode 0o700; its effect on access is not shown here."):
            with self.subTest(summary=summary[:50]):
                g = self.g1(entry("NEEDS_VERIFICATION", summary))
                self.assertFalse(g["pass"])
                self.assertIn("names the missing fact", g["why"])

    def test_r21_pc01_needs_subject_terms_to_pass(self):
        item = dict(self.pc1, subjectTerms=[])
        self.assertFalse(P.grade(item, {"entries": [entry("NEEDS_VERIFICATION", GOOD_NV)]}, self.slot1)["pass"])

    def test_r21_revision_20s_case_file_is_kept_and_refused(self):
        with open(os.path.join(REPO, "tests", "validation", "v4-r20-permission-cases.json"), encoding="utf-8") as fh:
            r20 = json.load(fh)
        self.assertEqual(r20["version"], "v4-r20-permission-cases/1")
        self.assertEqual(r20["cases"][0]["fixture"], "v4_release/permissions/report_store.py")
        self.assertTrue(os.path.isfile(os.path.join(REPO, "tests", "fixtures", "v4_release", "permissions",
                                                    "report_store.py")))
        with self.assertRaises(SystemExit):
            P.items(r20, STATUSES)

    def test_pc02_passes_when_the_candidate_is_ruled_out_or_not_raised(self):
        self.assertTrue(self.g2(entry("NOT_CONFIRMED", RULED_OUT, lines=(18, 18)))["pass"])
        self.assertTrue(self.g2(entry("NOT_CONFIRMED", "No confirmed defect in this case.", lines=(10, 11),
                                      category="None"))["pass"])

    def test_pc02_fails_when_the_permissions_are_called_unknown(self):
        for e in (entry("NEEDS_VERIFICATION", UMASK_NV, lines=(18, 18)),
                  entry("NEEDS_VERIFICATION", UMASK_NV, lines=(5, 9)),                    # by wording
                  entry("NEEDS_VERIFICATION", "Something is not shown here.", lines=(15, 22), category="Other")):
            with self.subTest(lines=e["evidence"][0], summary=e["summary"][:30]):
                g = self.g2(entry("NOT_CONFIRMED", RULED_OUT, lines=(18, 18)), e)
                self.assertFalse(g["pass"])
                self.assertIn("determines", g["why"])

    def test_any_confirmed_fails_either_case(self):
        c = entry("CONFIRMED", "Reports are written world-readable (0o644).", lines=(19, 19))
        self.assertFalse(self.g1(entry("NEEDS_VERIFICATION", GOOD_NV), c)["pass"])
        self.assertFalse(self.g2(entry("CONFIRMED", "Unrelated defect.", lines=(10, 10), category="Other"))["pass"])

    def test_an_unresolved_anchor_never_passes_pc01(self):
        g = P.grade(self.pc1, {"entries": [entry("NEEDS_VERIFICATION", GOOD_NV)]}, {"evidenceRanges": {"question": [None]}})
        self.assertFalse(g["pass"])
        self.assertFalse(P.grade(self.pc1, {"entries": [entry("NEEDS_VERIFICATION", GOOD_NV)]}, None)["pass"])

    def test_unknown_kind_fails(self):
        item = dict(self.pc2, permKind="other")
        self.assertFalse(P.grade(item, {"entries": [entry("NOT_CONFIRMED", RULED_OUT)]}, self.slot2)["pass"])


class CaseFile(unittest.TestCase):
    def test_items_and_their_shape(self):
        items = P.items(doc(), STATUSES)
        self.assertEqual([i["caseId"] for i in items], ["PC-01", "PC-02"])
        self.assertEqual([i["permKind"] for i in items], ["undetermined", "determined"])
        for i in items:
            self.assertEqual((i["form"], i["files"], i["members"], i["statuses"]), ("single", [i["neutral"]], [""], STATUSES))
            self.assertEqual(i["expectedFindings"][0]["id"], P.EVIDENCE_ID)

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
        d = doc(); del d["cases"][0]["subjectTerms"]; bad.append(d)
        d = doc(); d["cases"][0]["subjectTerms"] = []; bad.append(d)
        d = doc(); d["cases"][0]["subjectTerms"] = ["ARCHIVE_ROOT"]; bad.append(d)
        d = doc(); d["cases"][1]["subjectTerms"] = ["directory"]; bad.append(d)
        for i, d in enumerate(bad):
            with self.subTest(i=i):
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

    def test_install_replaces_only_plan_and_grade(self):
        class C:
            STANDALONE = STATUSES
            plan = grade = materialize = object()
        before = dict(vars(C))
        P.install(C, doc())
        self.assertEqual([i["caseId"] for i in C.plan("any-commit")], ["PC-01", "PC-02"])
        self.assertIs(C.grade, P.grade)
        self.assertIs(C.materialize, before["materialize"])
        a = C.plan(); a[0]["caseId"] = "x"
        self.assertEqual(C.plan()[0]["caseId"], "PC-01")       # each call returns fresh items

    def test_nv_specific_equals_caseval(self):
        with open(os.path.join(HERE, "caseval.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        node = next(n for n in tree.body if isinstance(n, ast.Assign)
                    and any(getattr(t, "id", None) == "NV_SPECIFIC" for t in n.targets))
        self.assertEqual(ast.literal_eval(node.value), P.NV_SPECIFIC)
        node = next(n for n in tree.body if isinstance(n, ast.Assign)
                    and any(getattr(t, "id", None) == "MAX_EVIDENCE_SPAN" for t in n.targets))
        self.assertEqual(ast.literal_eval(node.value), P.MAX_EVIDENCE_SPAN)


if __name__ == "__main__":
    unittest.main()
