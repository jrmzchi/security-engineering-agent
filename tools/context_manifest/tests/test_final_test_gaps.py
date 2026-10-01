"""[V4 final] Test gaps found by the AD/SSO and Jev audits (backlog P6).

1. **A responding Jev that omits a signal-floor domain.** Earlier tests dropped a domain that item 0 itself
   implicated, or used a client that never answered. Here the fake Jev answers a well-formed response. Item 0's
   classification does not contain `web-security`; only the scope's signals (signal_floor.py, CSRF-AMBIENT) add it.
   Jev's candidate leaves it out. The candidate must be refused (`below_floor`), and the built-in manifest must
   still carry `web-security`.
2. **Code checks for the EI fixtures the verdicts depend on.** The semantic verdict is traced by hand in
   tests/validation/v4-enterprise-identity-test-cases.md (T9, T11, T12). This file pins the code facts those traces
   cite. It does not prove the verdict: an edit outside those facts can still change the expected result.
"""

from __future__ import annotations

import os
import re
import unittest

from .. import jev_adapter, orchestrator, signal_floor
from ..validator import Classification
from .jev_fakes import CountingFactory, FakeJevClient, answer_payload, ok

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
EI = os.path.join(REPO, "tests", "fixtures", "enterprise_identity")
FAKE_TOKEN = "fake-test-token-not-a-real-credential"

# Both CSRF-AMBIENT halves, in two files of the same scope: a cookie credential and a state-changing endpoint.
SCOPE = {
    "Startup.cs": "services.AddAuthentication().AddCookie();",
    "InvoiceController.cs": '[HttpPost("invoices/{id}/approve")]\npublic IActionResult Approve(int id) { return Ok(); }',
}
ITEM0 = Classification(sensitivity=None, implicated_domains=frozenset({"authentication", "authorization"}))


def _code(name):
    """The fixture as a reviewer of the case sees it: comment lines removed."""
    with open(os.path.join(EI, name), encoding="utf-8") as fh:
        return "\n".join(ln for ln in fh.read().splitlines() if not ln.lstrip().startswith("//"))


def _responder(yes_domains):
    def respond(state, questions):
        return ok(answer_payload(jev_adapter.JevRequest(state=state, questions=questions),
                                 yes_domains=yes_domains, review_budget="FOCUSED"))
    return respond


def _run(client):
    factory = CountingFactory(client)
    result = orchestrator.produce_manifest(
        review_mode="STANDARD",
        classification=ITEM0,
        target_change_files=sorted(SCOPE),
        diff_summary="adds an invoice approval endpoint",
        scope_texts=dict(SCOPE),
        token_provider=lambda: FAKE_TOKEN,
        client_factory=factory,
    )
    return result, factory


class RespondingJevOmitsSignalFloorDomainTests(unittest.TestCase):
    def test_the_scope_signals_add_web_security_and_item_0_does_not(self):
        self.assertEqual(signal_floor.required_domains(SCOPE).domains, frozenset({"web-security"}))
        self.assertNotIn("web-security", ITEM0.implicated_domains)

    def test_a_well_formed_jev_answer_without_the_floor_domain_is_refused(self):
        client = FakeJevClient(responder=_responder({"authentication", "authorization"}))
        result, factory = _run(client)
        self.assertEqual(factory.built, 1)
        self.assertEqual(len(client.calls), 1)                  # Jev really answered; this is not a no-call path
        self.assertEqual((result.produced_by, result.jev_outcome), ("built_in", "below_floor"))
        self.assertTrue(result.manifest["degradation"]["fallbackUsed"])
        self.assertTrue(result.manifest["validity"]["passed"])
        self.assertEqual(set(result.manifest["domains"]), {"authentication", "authorization", "web-security"})

    def test_a_jev_answer_that_keeps_the_floor_domain_is_accepted(self):
        client = FakeJevClient(responder=_responder({"authentication", "authorization", "web-security"}))
        result, _ = _run(client)
        self.assertEqual(result.produced_by, "jev")
        self.assertIn("web-security", result.manifest["domains"])
        self.assertTrue(result.manifest["validity"]["passed"])


class GroupLookupFailOpenFixtureTests(unittest.TestCase):
    """T9: `group_lookup_fail_open_unsafe.cs` -> CONFIRMED HIGH, and it differs from its safe half only in the catch."""

    def setUp(self):
        self.code = _code("group_lookup_fail_open_unsafe.cs")

    def test_the_catch_grants_the_requirement(self):
        try_block, catch = self.code.split("catch (Exception ex)", 1)
        self.assertIn("context.Succeed(requirement);", catch)
        self.assertNotIn("throw", catch)
        self.assertEqual(self.code.count("context.Succeed(requirement);"), 2)
        self.assertIn("if (await _groups.IsMemberAsync(upn, ApproversGroupDn, cts.Token))", try_block)

    def test_the_identity_and_group_are_not_attacker_controlled(self):
        # The defect is the fail-open alone: the principal is the authenticated user, the group a constant.
        self.assertIn("var upn = context.User.Identity?.Name;", self.code)
        self.assertRegex(self.code, r'private const string ApproversGroupDn = "CN=Finance Approvers,[^"]+";')
        self.assertNotRegex(self.code, r"Request\.|Query|Headers|FromBody|FromQuery")

    def test_it_differs_from_the_fail_closed_half_only_inside_the_catch(self):
        safe = _code("group_lookup_fail_closed_safe.cs")
        self.assertEqual(self.code.split("catch (Exception ex)", 1)[0], safe.split("catch (Exception ex)", 1)[0])
        self.assertNotIn("Succeed", safe.split("catch (Exception ex)", 1)[1])


class IdentityConfigMissingFixtureTests(unittest.TestCase):
    """T11 / T12: missing identity configuration leaves the app anonymous (unsafe) or stops it (safe)."""

    def setUp(self):
        self.unsafe = _code("identity_config_missing_unsafe.cs")
        self.safe = _code("identity_config_missing_safe.cs")

    def test_unsafe_registers_authentication_only_when_configured_with_no_else(self):
        self.assertIn('var identityConfigured = !string.IsNullOrEmpty(azureAd["ClientId"]);', self.unsafe)
        self.assertEqual(self.unsafe.count("if (identityConfigured)"), 2)
        self.assertNotRegex(self.unsafe, r"\belse\b")
        self.assertNotIn("throw", self.unsafe)
        self.assertNotRegex(self.unsafe, r"\breturn\b|Exit\(")     # nothing stops the app before the route
        for guarded in ("AddMicrosoftIdentityWebApp(azureAd)", "FallbackPolicy", "app.UseAuthentication();",
                        "app.UseAuthorization();"):
            with self.subTest(guarded=guarded):
                before = self.unsafe.split(guarded, 1)[0]
                self.assertGreater(before.count("if (identityConfigured)"), 0)

    def test_the_endpoint_is_mapped_unconditionally_in_both_halves(self):
        route = 'app.MapGet("/hr/cases", () => Results.Ok(new[] { "case-1041", "case-1042" }));'
        for name, code in (("unsafe", self.unsafe), ("safe", self.safe)):
            with self.subTest(half=name):
                self.assertEqual(code.count(route), 1)
                self.assertNotIn(".AllowAnonymous()", code)

    def test_safe_refuses_to_start_on_every_missing_or_invalid_setting(self):
        self.assertIn('foreach (var key in new[] { "Instance", "TenantId", "ClientId" })', self.safe)
        self.assertIn("instance.Scheme != Uri.UriSchemeHttps", self.safe)
        self.assertIn('new[] { "common", "organizations", "consumers" }.Contains(azureAd["TenantId"]', self.safe)
        self.assertIn('builder.Configuration["Identity:HrCaseWorkersGroupId"]\n    ?? throw new InvalidOperationException',
                      self.safe)
        self.assertEqual(len(re.findall(r"throw new InvalidOperationException\(", self.safe)), 4)
        self.assertNotIn("if (identityConfigured)", self.safe)

    def test_safe_registers_authentication_and_the_group_policy_unconditionally(self):
        self.assertRegex(self.safe, r"(?m)^builder\.Services\n    \.AddAuthentication\(")
        self.assertRegex(self.safe, r'(?m)^builder\.Services\.AddAuthorization\(o => o\.FallbackPolicy = ')
        self.assertIn('.RequireClaim("groups", hrCaseWorkersGroupId)', self.safe)
        self.assertRegex(self.safe, r"(?m)^app\.UseAuthentication\(\);\napp\.UseAuthorization\(\);")


if __name__ == "__main__":
    unittest.main()
