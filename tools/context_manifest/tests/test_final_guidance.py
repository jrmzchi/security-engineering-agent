"""[V4 final] Guidance consistency checks that tell the corrected rules from the ones they replace.

Each class pins one rule both ways: the corrected wording must be present where the rule is stated, and the
replaced, contradicting wording must be gone. Deterministic text checks only -- whether a reviewer applies a rule
correctly needs a review run.
- Code outside the reviewed scope that decides an outcome (a callee, middleware, hosting): neither a control nor
  its absence is assumed.
- Chaining: every element of a chain is a recorded finding.
- Safe testing: the adversarial pass never tests live; live testing only by the user's explicit authorization.
- The four copies of the TARGETED scanner map are identical, and the dependency documents follow it.
- The attack-path rule keeps the exposure-type exception wherever it is restated.
- Confidence wording, and the supported manifest command and its fallbacks.
- Heading references: every `<file>.md`'s "<text>" reference names text that exists in that file.
"""

from __future__ import annotations

import os
import re
import sys
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from tools.context_manifest import validator  # noqa: E402
from tools.context_manifest.domains import ALL_DOMAINS  # noqa: E402

SKIP_DIRS = {".git", "node_modules", "bin", "obj", "output", "__pycache__", "work"}


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return fh.read().replace("\r\n", "\n")


def _flat(text):
    return re.sub(r"\s+", " ", text)


FV = ("plays", "finding-validation.md")
PROC = ("plays", "finding-validation-procedure.md")


class OutOfScopeDecidingCodeTests(unittest.TestCase):
    RULE = "**Rule — code outside the review scope that decides the outcome.**"

    def test_the_rule_is_in_the_play_and_in_the_verbatim_procedure(self):
        for parts in (FV, PROC):
            with self.subTest(file="/".join(parts)):
                t = _flat(_read(*parts))
                self.assertIn(self.RULE, t)
                self.assertIn("Such code is neither assumed to provide a control nor assumed to lack one.", t)
                self.assertIn("the outcome depends on code the scope does not contain -> NEEDS_VERIFICATION, naming "
                              "that code and what it would have to show", t)
                self.assertIn("the deciding code or configuration is in the scope -> judge it on that evidence: a "
                              "control shown absent on the path is CONFIRMED; a control shown present on every path "
                              "is REJECTED", t)
                self.assertIn('"Reaches the object" in the authorization branch above means the reviewed code shows '
                              "THIS object being returned or acted on", t)

    def test_the_sentence_other_files_cite_now_exists_in_the_play(self):
        cited = "A control, middleware or execution path the review scope does not contain is not assumed to exist, " \
                "and an impact that depends on it is not CONFIRMED"
        self.assertIn(cited, _flat(_read(*FV)))
        self.assertIn("are not assumed to exist (plays/finding-validation.md)", _flat(_read("plays", "file-security.md")))

    def test_the_review_skill_points_at_both_scope_rules(self):
        t = _flat(_read("skills", "security-review", "SKILL.md"))
        self.assertIn('"Rule — a sink whose callers are outside the review scope"', t)
        self.assertIn('"Rule — code outside the review scope that decides the outcome"', t)


class ChainingTests(unittest.TestCase):
    def test_every_element_of_a_chain_is_a_recorded_finding(self):
        fv = _flat(_read(*FV))
        self.assertIn("**Every element of a chain is itself a recorded finding.**", fv)
        self.assertIn("predictable identifiers (recorded as its own INFORMATIONAL finding)", fv)
        self.assertNotIn("IDOR + predictable file ID + sensitive file download", fv)
        aca = _flat(_read("plays", "attack-chain-analysis.md"))
        self.assertNotIn("independently-confirmed", aca)
        self.assertIn("every step must be an actual finding with its own record", aca)
        self.assertIn("Every component is a finding with its own record; one that is not CONFIRMED (LOW confidence, "
                      "or `NEEDS_VERIFICATION`) bounds the chain's own Confidence", aca)

    def test_the_v3_chain_case_lists_findings_as_its_steps_and_keeps_its_expectation(self):
        t = _flat(_read("tests", "validation", "v3-attack-chain-test-cases.md"))
        self.assertIn("**Ordered steps** (each step is one of the two component findings, by its record)", t)
        self.assertNotIn("(3) iterate step 2", t)
        self.assertIn("**Confidence**: HIGH — both component findings are independently CONFIRMED", t)


class SafeTestingAuthorityTests(unittest.TestCase):
    def test_live_testing_only_by_the_users_explicit_request_and_never_inside_the_adversarial_pass(self):
        self.assertIn("Active testing against a live, in-scope target requires the user to explicitly provide the "
                      "authorized environment and request that testing", _flat(_read(*FV)))
        play = _flat(_read("plays", "adversarial-validation.md"))
        self.assertIn("This pass itself never tests against a live system.", play)
        self.assertIn("any live testing then happens only as that section allows — the user explicitly provides the "
                      "authorized environment and requests it — and outside this pass", play)
        skill = _flat(_read("skills", "adversarial-validation", "SKILL.md"))
        self.assertIn("live testing happens only as `plays/finding-validation.md`'s \"Safe testing and validation "
                      "boundaries\" allows (the user explicitly provides and requests it), never inside this pass", skill)


_PLAY_TOOL_NAMES = {"semgrep": "semgrep", "trivy": "trivy", "gitleaks": "gitleaks", "osv-scanner": "osv-scanner",
                    "ecosystem-native audit": "ecosystem-native"}


def _play_scanner_map():
    """The play's table, every tool named in it. A row's tool list ends at a "(" (the rest is a note), and an
    unknown tool name is an error -- so a tool added to the play alone makes the comparison fail."""
    t = _read("plays", "scanner-selection.md")
    block = t[t.index("Domain                   Tool(s) that run"):]
    block = block[:block.index("```")]
    rows, cur = {}, None
    for line in block.split("\n")[2:]:
        if not line.strip():
            continue
        if not line.startswith(" "):
            cur, tools = line.split(None, 1)
            rows[cur] = tools
        else:
            rows[cur] += " " + line.strip()
    out = {}
    for domain, text in rows.items():
        out[domain] = set()
        for part in text.split("(", 1)[0].split(","):
            key = part.strip().lower()
            if key not in _PLAY_TOOL_NAMES:
                raise AssertionError(f"unknown tool {key!r} in the play's row for {domain}")
            out[domain].add(_PLAY_TOOL_NAMES[key])
    return out


def _ps1_map():
    t = _read("scripts", "windows", "scan.ps1")
    body = t[t.index("$DomainToolMap = [ordered]@{"):]
    body = body[:body.index("\n    }")]
    return {m.group(1): set(re.findall(r"'([\w-]+)'", m.group(2)))
            for m in re.finditer(r"'([\w-]+)'\s*=\s*@\(([^)]*)\)", body)}


def _sh_map():
    t = _read("scripts", "macos", "scan.sh")
    body = t[t.index("declare -A DOMAIN_TOOLS=("):]
    body = body[:body.index("\n)")]
    return {m.group(1): set(m.group(2).split()) for m in re.finditer(r'\[([\w-]+)\]="([^"]*)"', body)}


class ScannerMapTests(unittest.TestCase):
    def test_the_four_copies_are_identical_and_cover_every_domain(self):
        play, ps1, sh = _play_scanner_map(), _ps1_map(), _sh_map()
        code = {k: set(v) for k, v in validator.SCANNER_DOMAIN_MAP.items()}
        self.assertEqual(set(play), set(ALL_DOMAINS))
        self.assertEqual(play, code)
        self.assertEqual(ps1, code)
        self.assertEqual(sh, code)
        order = re.search(r"DOMAIN_ORDER=\(([^)]*)\)", _read("scripts", "macos", "scan.sh")).group(1).split()
        self.assertEqual(sorted(order), sorted(ALL_DOMAINS))

    def test_the_dependency_documents_follow_the_map_for_trivy(self):
        self.assertEqual(validator.SCANNER_DOMAIN_MAP["dependency-security"], {"osv-scanner", "ecosystem-native"})
        for parts in (("plays", "dependency-security.md"), ("skills", "dependency-audit", "SKILL.md"),
                      ("agents", "dependency-auditor.md")):
            with self.subTest(file="/".join(parts)):
                t = _flat(_read(*parts))
                self.assertIn("Trivy", t)
                self.assertIn("configuration-security", t)
        self.assertNotIn("1. Run all applicable tools for the detected ecosystems.", _read("plays", "dependency-security.md"))


class AttackPathExceptionTests(unittest.TestCase):
    def test_every_restatement_keeps_the_exposure_type_exception(self):
        for parts in (("AGENTS.md",), ("README.md",), ("skills", "security-validate", "SKILL.md"),
                      ("skills", "security-review", "SKILL.md")):
            with self.subTest(file="/".join(parts)):
                t = _flat(_read(*parts))
                self.assertIn("Attack path requirement (HIGH/CRITICAL)", t)
        agents = _flat(_read("AGENTS.md"))
        self.assertIn("vulnerable operation -> security boundary crossed -> impact", agents)
        self.assertIn("a confirmed active credential leak, a reachable known-CVE dependency, a confirmed production "
                      "misconfiguration", agents)
        self.assertNotIn("attacker -> entry point -> controlled data -> sink -> impact.", agents)


class ConfidenceAndManifestWordingTests(unittest.TestCase):
    def test_low_confidence_is_never_presented_as_confirmed(self):
        for parts in (FV, PROC):
            t = _flat(_read(*parts))
            self.assertIn("**A LOW-confidence finding is never presented as a confirmed vulnerability.**", t)
            self.assertNotIn("must not normally be presented as confirmed", t)
        self.assertNotIn("is not HIGH/CRITICAL confidence", _flat(_read("skills", "security-review", "SKILL.md")))
        self.assertNotIn("never allows a LOW-confidence candidate", _flat(_read("plays", "security-gate.md")))

    def test_the_supported_manifest_command_and_one_list_of_fallbacks(self):
        sr = _flat(_read("skills", "security-review", "SKILL.md"))
        for old in ("is not a documented CLI for this purpose", "the ONLY fallback condition"):
            self.assertNotIn(old, sr)
        self.assertIn("**Fallbacks**, and only these: (a) no working Python 3 interpreter is available", sr)
        self.assertIn("(b) the supported command (below) cannot produce a validated manifest", sr)
        self.assertNotIn("not invoked via the CLI above", _flat(_read("tools", "README.md")))
        self.assertNotIn("(the only fallback condition,", _flat(_read("plays", "review-budget.md")))


# `<path>.md`'s "<text>", `skills/<name>`'s "<text>" (that skill's SKILL.md), and the same without backticks.
_REF = re.compile(r"(?<![\w/])`?((?:plays|skills|agents|integrations|templates|references|tests|tools)/[\w./-]*[\w-]|[A-Z]+\.md)`?'s\s+[\"“]([^\"”]{3,90})[\"”]")


def _norm(s):
    return re.sub(r"\s+", " ", re.sub(r"[`*_]", "", s)).strip().lower()


class ReferenceTests(unittest.TestCase):
    def test_every_quoted_section_or_rule_reference_names_text_in_its_file(self):
        bad, seen = [], 0
        for d, dirs, files in os.walk(REPO):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            for f in files:
                if not f.endswith(".md"):
                    continue
                p = os.path.join(d, f)
                with open(p, encoding="utf-8") as fh:
                    flat = _flat(fh.read())
                for m in _REF.finditer(flat):
                    path = m.group(1)
                    if path.startswith("skills/") and not path.endswith(".md"):
                        path = path.rstrip("/") + "/SKILL.md"
                    elif not path.endswith(".md"):
                        continue                       # a code file, or a directory other than a skill
                    seen += 1
                    target = next((c for c in (os.path.join(REPO, path), os.path.join(d, path)) if os.path.isfile(c)), None)
                    if target is None:
                        bad.append((os.path.relpath(p, REPO), path, "no such file"))
                        continue
                    with open(target, encoding="utf-8") as fh:
                        text = fh.read()
                    cited = _norm(m.group(2))
                    if len(cited.split()) <= 1:
                        # a one-word citation must name a heading or a bold step label, not merely occur somewhere
                        heads = [_norm(h) for h in re.findall(r"(?m)^#+ (.+)$", text)]
                        labels = [_norm(x) for x in re.findall(r"\*\*([^*\n]{1,80})\*\*", text)]
                        ok = any(h.startswith(cited) for h in heads + labels)
                    else:
                        ok = cited in _norm(text)
                    if not ok:
                        bad.append((os.path.relpath(p, REPO), path, m.group(2)))
        self.assertGreater(seen, 100)
        self.assertEqual(bad, [])

    def test_the_enterprise_identity_traces_cite_sections_not_line_numbers(self):
        doc = _read("tests", "validation", "v4-enterprise-identity-test-cases.md")
        play = _read("plays", "enterprise-identity-security.md")
        rows = [ln for ln in doc.split("\n") if re.match(r"^\| [TXR]\d+ \|", ln)]
        self.assertEqual(len(rows), 13 + 4 + 6)
        for ln in rows:
            self.assertNotRegex(ln, r"\(?(?:play )?:\d+(?:[-–]\d+)?\)|\bline \d+", ln[:8])
        heads = {h.strip() for h in re.findall(r"(?m)^#{2,3} (.+)$", play)}
        cited = set(re.findall(r"\(§ ([^)]+)\)", doc))
        self.assertTrue(cited)
        self.assertEqual(cited - heads, set())


if __name__ == "__main__":
    unittest.main()
