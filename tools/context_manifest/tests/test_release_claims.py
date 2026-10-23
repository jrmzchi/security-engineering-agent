"""[V4 final release plan, plan A] The public entry points state the release's validation scope, and nothing more.

The scope was decided by the user on 2026-10-23 (`work/v4-release/v4-final-release-plan.md`, section 1):
- the formal validation entry is the Claude Code CLI;
- Codex, and any other agent, is an unvalidated entry point;
- macOS is a platform this release did not validate;
- AD/SSO is review guidance only, Jev is experimental with no live-API validation, and Evidence Reuse is not provided;
- before pins and validation, the README's "Release status" may only call this version a candidate, pending
  validation.

Each class pins one claim both ways: the scoped wording is present where the claim is made, and the replaced,
unqualified wording is gone. Deterministic text checks only; they say nothing about whether the kit works on an
unvalidated entry or platform.
"""

from __future__ import annotations

import os
import re
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

ENTRY = "The formal validation entry for this release is the Claude Code CLI"
CODEX = "Codex is an unvalidated entry point"
MACOS = "macOS is a platform this release did not validate"
CANDIDATE = "a candidate, pending validation"


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as fh:
        return fh.read().replace("\r\n", "\n")


def _flat(text):
    return re.sub(r"\s+", " ", text)


def _section(text, heading):
    """The body of a `## ` section, up to the next `## ` heading."""
    m = re.search(r"(?m)^## " + re.escape(heading) + r"\s*$", text)
    if m is None:
        return None
    rest = text[m.end():]
    nxt = re.search(r"(?m)^## ", rest)
    return rest[:nxt.start()] if nxt else rest


class ReleaseStatusTests(unittest.TestCase):
    def setUp(self):
        self.readme = _read("README.md")
        self.status = _section(self.readme, "Release status")

    def test_the_readme_has_a_release_status_section_before_what_this_project_does(self):
        self.assertIsNotNone(self.status)
        self.assertLess(self.readme.index("## Release status"), self.readme.index("## What this project does"))

    def test_the_status_calls_this_version_a_candidate_pending_validation_and_claims_no_release(self):
        flat = _flat(self.status)
        self.assertIn(CANDIDATE, flat)
        for claim in ("RELEASE_READY", "has been validated", "was validated", "is released", "validated at"):
            self.assertNotIn(claim, flat)

    def test_the_published_v4_results_are_not_evidence_for_this_candidate(self):
        flat = _flat(self.status)
        self.assertIn("`6536968`", flat)
        self.assertIn("not evidence for this candidate", flat)
        self.assertIn("RU-3 failed, and the result stands", flat)

    def test_the_status_states_the_validation_scope(self):
        flat = _flat(self.status)
        for phrase in (ENTRY, CODEX, MACOS):
            self.assertIn(phrase, flat)


class EntryPointTests(unittest.TestCase):
    def test_the_readme_intro_scopes_its_cross_agent_design_statement(self):
        intro = _flat(self.__class__._intro())
        self.assertIn(ENTRY, intro)
        self.assertIn(CODEX, intro)
        self.assertIn(MACOS, intro)
        self.assertNotIn("It is designed to be used the same way from OpenAI Codex or Claude Code", intro)

    @staticmethod
    def _intro():
        readme = _read("README.md")
        return readme[:readme.index("## ")]

    def test_supported_agents_and_platforms_mark_what_this_release_did_not_validate(self):
        readme = _read("README.md")
        agents = _flat(_section(readme, "Supported agents"))
        self.assertRegex(agents, r"OpenAI Codex — reads `AGENTS\.md` \(an unvalidated entry point")
        self.assertRegex(agents, r"Any other agent [^-]*\(unvalidated")
        self.assertIn("formal validation entry", agents)
        systems = _flat(_section(readme, "Supported operating systems"))
        self.assertRegex(systems, r"macOS \(`scripts/macos/\*\.sh`\) — not validated by this release")
        self.assertIn(CODEX, _flat(_section(readme, "Codex setup")))

    def test_agents_md_and_the_codex_integration_do_not_present_codex_as_validated(self):
        agents_md = _flat(_read("AGENTS.md"))
        self.assertIn("the release validation covers only the Claude Code CLI", agents_md)
        self.assertNotIn("execute local commands — Codex included.", agents_md)
        codex = _flat(_read("integrations", "codex", "README.md"))
        self.assertIn(CODEX, codex)
        self.assertNotIn("documents both supported agents symmetrically", codex)


class ExcludedClaimTests(unittest.TestCase):
    """The exclusions that the README already states stay stated."""

    def test_ad_sso_jev_and_evidence_reuse_stay_scoped(self):
        flat = _flat(_read("README.md"))
        self.assertIn("It has not been validated against a live AD, Entra ID, ADFS or Kerberos environment", flat)
        self.assertIn("Jev has also not been exercised against the live TypeSafe API in the release validation", flat)
        self.assertIn("**Evidence Reuse: not provided in this release.**", flat)

    def test_permission_conclusions_follow_the_three_way_rule(self):
        limits = _flat(_section(_read("README.md"), "Limitations"))
        self.assertIn("CONFIRMED or REJECTED only when the evidence in scope determines the result", limits)
        self.assertIn("NEEDS_VERIFICATION when a needed fact", limits)


class JevBoundaryTests(unittest.TestCase):
    """The kit's two statements of what Jev may and may not decide agree, and both cite the in-kit statement.

    The kit cites `README.md`'s "V4 components" Jev bullet as the authority. The design record that once
    stated the boundary (`v4-design.md` section 5) is not exported with the kit and lists a different set, so
    the kit must not cite it as the boundary.
    """

    NEVER = re.compile(r"never (?:about|decides) (findings, exploitability, chains, remediation or the gate)")

    def setUp(self):
        self.skill = _flat(_read("skills", "security-review", "SKILL.md"))
        components = _section(_read("README.md"), "V4 components")
        self.assertIsNotNone(components)
        m = re.search(r"\*\*Jev \(optional, experimental\)\.\*\*(.*?)(?:\n- \*\*|\Z)", components, re.S)
        self.assertIsNotNone(m)
        self.readme_jev = _flat(m.group(1))

    def test_the_never_lists_are_the_same(self):
        skill = self.NEVER.search(self.skill)
        readme = self.NEVER.search(self.readme_jev)
        self.assertIsNotNone(skill)
        self.assertIsNotNone(readme)
        self.assertEqual(skill.group(1), readme.group(1))

    def test_the_permitted_lists_name_the_same_four_things(self):
        skill = re.search(r"Jev is only ever asked about (.*?) never about", self.skill)
        readme = re.search(r"Jev may (.*?); it never", self.readme_jev)
        self.assertIsNotNone(skill)
        self.assertIsNotNone(readme)
        for clause in (skill.group(1), readme.group(1)):
            for thing in ("sensitivity", "domains", "budget", "order"):
                self.assertIn(thing, clause)
        self.assertIn("priority order", skill.group(1))
        self.assertIn("order domains", readme.group(1))

    def test_the_kit_cites_the_in_kit_statement_not_the_design_record(self):
        tools_readme = _flat(_read("tools", "README.md"))
        cite = "`README.md`'s \"V4 components\", the Jev bullet"
        self.assertIn(cite, self.skill)
        self.assertIn(cite, tools_readme)
        for text in (self.skill, tools_readme):
            self.assertNotRegex(text, r"v4-design\.md`? section 5")


if __name__ == "__main__":
    unittest.main()
