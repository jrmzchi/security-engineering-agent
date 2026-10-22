"""[V4 final, revision 20] The permissions rule in `plays/file-security.md`: new paths versus existing ones.

Revision 19 left two gaps in that rule. An explicit `0o600` on a file the call itself creates was filed under "does
not determine" (noise on safe code). And "a parent directory created or set with an explicit restrictive mode" let
`os.makedirs(d, mode=0o700, exist_ok=True)` read as determining, although an existing `d` keeps its mode and an
intermediate directory never gets it: a wrong REJECTED. These tests pin the corrected wording both ways.

Deterministic text checks only. Whether a reviewer applies the rule, and so whether a wrong REJECTED still happens,
needs a review run.
"""

from __future__ import annotations

import os
import re
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _section():
    with open(os.path.join(REPO, "plays", "file-security.md"), encoding="utf-8") as fh:
        text = fh.read().replace("\r\n", "\n")
    start = text.index("## File and directory permissions")
    return text[start:text.index("\n## ", start + 1)]


def _flat(text):
    return re.sub(r"\s+", " ", text)


class NewVersusExistingPaths(unittest.TestCase):

    def setUp(self):
        self.section = _section()
        self.flat = _flat(self.section)
        blocks = re.findall(r"```text\n(.*?)```", self.section, re.S)
        self.kinds, self.judge = blocks[0], _flat(blocks[1])

    def test_a_mode_counts_only_for_a_path_the_call_creates(self):
        self.assertIn("A mode applies only to a path the call itself creates", self.flat)
        new, existing = self.kinds.split("Existing, or not shown to be new", 1)
        # exist_ok=True may appear under "New" only as "without exist_ok=True"
        for m in re.finditer(r"exist_ok=True", new):
            self.assertTrue(new[:m.start()].rstrip().endswith("without"), new[max(0, m.start() - 40):m.end()])
        self.assertIn("O_EXCL", new)
        flat_existing = _flat(existing)
        self.assertIn("os.makedirs(d, mode=..., exist_ok=True)", flat_existing)
        self.assertIn("an existing d keeps its mode", flat_existing)
        self.assertIn("every intermediate directory that os.makedirs or Path.mkdir(parents=True) creates: it does not "
                      "get `mode`", flat_existing)

    def test_a_restrictive_mode_on_an_existing_path_is_never_evidence_for_rejected(self):
        self.assertIn("Existing path, or an intermediate directory: not determined: a restrictive mode in the call is "
                      "not evidence, because it was not applied", self.judge)
        self.assertIn("not REJECTED because a usual umask is restrictive or because the call passes a restrictive "
                      "mode to an existing path", self.judge)
        self.assertIn("a parent directory that is new (as above) with a mode that grants nothing to group or other",
                      self.judge)

    def test_a_new_path_with_no_group_or_other_bits_is_determined(self):
        self.assertIn("New path whose mode grants nothing to group or other (0o600, 0o700): determined, other local "
                      "users cannot read or write it", self.judge)
        self.assertIn("New path whose mode grants group or other bits (0o644, 0o666, 0o777), or no mode given",
                      self.judge)

    def test_posix_and_windows_evidence_are_kept_apart(self):
        self.assertIn("POSIX (Linux, macOS). The umask only removes bits", self.judge)
        self.assertIn("Windows. Mode bits do not control access", self.judge)
        self.assertIn("os.open(p, ..., 0o600) leaves the file as open as its parent", self.judge)
        self.assertIn("Platform not shown: a conclusion from mode bits holds for POSIX only.", self.judge)

    def test_the_replaced_wording_is_gone(self):
        self.assertNotIn("a parent directory created or set with an explicit restrictive mode", self.flat)
        self.assertNotIn("Path.mkdir(mode=...)), and no umask", self.flat)
        self.assertNotIn("a mode given that the umask still narrows", self.flat)
        self.assertNotIn("Determined also by: an os.chmod to a fixed mode, an os.umask call", self.flat)

    # Fix round (review findings on the r20 candidate)

    def test_umask_evidence_counts_only_for_a_path_the_call_creates(self):
        self.assertIn("Determined also by, for any path: an os.chmod to a fixed mode, or a parent directory that is "
                      "new (as above)", self.judge)
        self.assertIn("Determined also by, for a path the call creates only (an existing path keeps its mode): an "
                      "os.umask call, a systemd UMask=", self.judge)
        any_path = self.judge.split("for any path:", 1)[1].split("Determined also by", 1)[0]
        self.assertNotIn("umask", any_path.lower())

    def test_the_windows_exception_names_the_tempfile_directories(self):
        self.assertIn("tempfile.mkdtemp() and tempfile.TemporaryDirectory() (which call os.mkdir(d, 0o700)) get an "
                      "ACL limited to the owner", self.judge)

    def test_the_needs_verification_example_names_whether_the_path_exists(self):
        self.assertIn("on whether UPLOAD_ROOT already exists and on its permissions, which are not shown", self.judge)


if __name__ == "__main__":
    unittest.main()
