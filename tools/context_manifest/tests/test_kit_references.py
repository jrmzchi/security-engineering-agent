"""[V4 final release plan, batch A] Path references in the exported kit's Markdown resolve inside the kit.

The exported kit is what the release validation runs on. Its paths are those of the export function
(`tools/batch25_measurement/workspace.export_kit` on `v4-planning`, `KIT_PATHS`): the root `AGENTS.md`,
`CLAUDE.md` and `README.md`, and `agents/`, `integrations/`, `plays/`, `references/`, `scripts/`,
`skills/`, `templates/` and `tools/`, without `tools/*/tests`. `KIT_PATHS` below is a copy of that list;
if the export changes, change it here too.

Two rules, decided by the user on 2026-10-23:
- a reference into the kit must resolve, so a broken operating reference fails this test;
- `work/` is not exported, so a `work/` reference may only be a design or release record named as such,
  with "not exported with the kit" stated next to it.

References into `tests/` and `tools/*/tests` are not checked: they are not exported either, and were
outside batch A's scope. That is a known gap, not a pass.
"""

from __future__ import annotations

import os
import re
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

KIT_PATHS = ("AGENTS.md", "CLAUDE.md", "README.md", "agents", "integrations", "plays", "references", "scripts",
             "skills", "templates", "tools")
KIT_DIRS = ("agents", "integrations", "plays", "references", "scripts", "skills", "templates", "tools")
REF = re.compile(r"(?<![\w./<-])((?:agents|integrations|plays|references|scripts|skills|templates|tools|work|tests)"
                 r"/[\w.\-/]*)")
DISCLOSURE = "not exported with the kit"
WINDOW = 3

# References that are meant not to resolve, each with its reason.
NOT_FILES = {
    # Placeholder paths in plays/repository-consistency.md's sample output and its "negated reference" example.
    "agents/X.md": "placeholder",
    "plays/example.md": "placeholder",
    "skills/example/SKILL.md": "placeholder",
    # integrations/claude/agents/*.md: "there is no separate agents/<name>.md" for these capabilities.
    "agents/adversarial-validation.md": "negated",
    "agents/attack-chain-analysis.md": "negated",
    "agents/attack-surface-map.md": "negated",
    "agents/project-security-baseline.md": "negated",
    "agents/security-change-detection.md": "negated",
    "agents/security-gate.md": "negated",
    "agents/security-impact-analysis.md": "negated",
    # README.md: "reading the plain skills/plays" (prose, not a path).
    "skills/plays": "prose",
}


def kit_markdown(root=REPO):
    """(kit-relative path, text) for each Markdown file the export would carry."""
    out = []
    for top in KIT_PATHS:
        path = os.path.join(root, top)
        if os.path.isfile(path):
            if top.endswith(".md"):
                out.append((top, _read(path)))
            continue
        for dp, dn, fn in os.walk(path):
            rel_dir = os.path.relpath(dp, root).replace("\\", "/")
            dn[:] = [d for d in dn if d != "__pycache__" and not (rel_dir.startswith("tools") and d == "tests"
                                                                 and rel_dir.count("/") == 1)]
            for f in fn:
                if f.endswith(".md"):
                    out.append((f"{rel_dir}/{f}", _read(os.path.join(dp, f))))
    return out


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().replace("\r\n", "\n")


def _exists(root, ref):
    target = os.path.join(root, ref.rstrip("/"))
    return os.path.exists(target) or os.path.exists(target + ".md")


def _not_exported(ref):
    return ref.startswith("tests/") or ref == "tests" or re.match(r"tools/[\w-]+/tests(/|$)", ref) is not None


def problems(files, root=REPO):
    """(where, ref, why) for each reference that breaks a rule above."""
    found = []
    for rel, text in files:
        lines = text.split("\n")
        for i, line in enumerate(lines):
            for m in REF.finditer(line):
                ref = m.group(1).rstrip(".,;:)")
                if line[m.end():m.end() + 1] in ("<", "*", "{", "$") or ref.endswith("-"):
                    continue  # a placeholder (`tools/<name>/`, `scripts/*/scan.*`) or a word broken across lines
                where = f"{rel}:{i + 1}"
                if ref.startswith("work/"):
                    window = " ".join(lines[max(0, i - WINDOW):i + WINDOW + 1])
                    window = re.sub(r"\s+", " ", window)
                    if DISCLOSURE not in window:
                        found.append((where, ref, "work/ reference without 'not exported with the kit'"))
                    if re.search(r"\bare included\b", window):
                        found.append((where, ref, "work/ reference called 'included'"))
                elif _not_exported(ref) or ref in NOT_FILES:
                    continue
                elif not _exists(root, ref):
                    found.append((where, ref, "does not resolve inside the kit"))
    return found


class KitReferenceTests(unittest.TestCase):
    def test_the_scan_covers_the_kit(self):
        files = dict(kit_markdown())
        self.assertGreater(len(files), 50)
        for rel in ("README.md", "AGENTS.md", "skills/security-review/SKILL.md", "tools/README.md"):
            self.assertIn(rel, files)
        self.assertFalse(any(rel.startswith("work/") or "/tests/" in rel for rel in files))

    def test_every_reference_in_the_exported_kit_resolves_or_is_a_disclosed_record(self):
        self.assertEqual(problems(kit_markdown()), [])

    def test_the_allow_list_still_matches_something(self):
        refs = set()
        for _, text in kit_markdown():
            refs.update(m.group(1).rstrip(".,;:)") for m in REF.finditer(text))
        self.assertEqual(sorted(set(NOT_FILES) - refs), [])
        for ref in NOT_FILES:
            self.assertFalse(_exists(REPO, ref), ref)


class CheckerSelfTests(unittest.TestCase):
    """The checker reports what it is meant to report; a vacuous checker would pass the test above."""

    def test_a_missing_kit_file_is_reported(self):
        found = problems([("plays/x.md", "See `plays/no-such-play.md` first.\n")])
        self.assertEqual([(w, r) for w, r, _ in found], [("plays/x.md:1", "plays/no-such-play.md")])

    def test_a_work_reference_needs_the_disclosure(self):
        bare = problems([("README.md", "Rules: `work/v4-planning/v4-design.md` section 5.\n")])
        self.assertEqual(len(bare), 1)
        disclosed = problems([("README.md", "Design record `work/v4-planning/v4-design.md`, in the source\n"
                                            "repository and not exported with the kit.\n")])
        self.assertEqual(disclosed, [])

    def test_a_work_reference_called_included_is_reported(self):
        found = problems([("tools/README.md", "`work/v4-planning/v4-design.md` is not exported with the kit\n"
                                              "but the specs are included.\n")])
        self.assertEqual([why for _, _, why in found], ["work/ reference called 'included'"])

    def test_package_tests_and_work_are_not_part_of_the_scan(self):
        rels = [rel for rel, _ in kit_markdown()]
        self.assertFalse(any(re.match(r"tools/[\w-]+/tests/", rel) for rel in rels))


if __name__ == "__main__":
    unittest.main()
