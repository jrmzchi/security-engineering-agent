---
name: security-review
description: Perform evidence-based defensive security review of application source code, APIs, authentication, authorization, filesystem operations, dependencies, secrets and deployment configuration. Use when reviewing code, pull requests, repositories or security-sensitive changes.
---

# Security Review

Perform a comprehensive, evidence-based security review of application code.

## When to use

Reviewing code, pull requests, repositories, or security-sensitive
changes — explicitly requested (QUICK/STANDARD/DEEP, see
`plays/code-review.md`) or as the TARGETED step of
`plays/secure-development-workflow.md`.

## Workflow

```text
Scope
  |
Architecture discovery
  |
Attack surface identification
  |
Automated scanners
  |
Manual semantic analysis
  |
Potential findings
  |
Validation
  |
Final findings
```

1. **Scope.** Determine review mode (QUICK / STANDARD / DEEP / TARGETED
   — see `plays/code-review.md`; TARGETED is driven by
   `skills/security-change-detection`'s classification rather than
   picked directly, see `plays/secure-development-workflow.md`), and
   whether this is a diff-aware review (`git diff`) or a
   full-repository review. Also determine the review budget level
   (`plays/review-budget.md`) here — for a TARGETED review, record the
   level that workflow step already produced; for an explicitly
   requested QUICK/STANDARD/DEEP review (which never passes through
   that workflow step at all), invoke that play's "The single entry
   point" with the requested mode (no sensitivity input) — the same
   single computation the workflow step uses; this skill does not
   restate its tables or caps. Either way, the level controls how much
   material step 5 below actually loads within the domains this step
   selects, never which domains are selected (see that play's "Context
   budget" section for the depth rules this skill does not restate).

   **`[V4 Batch 0]`** Assemble this step's output into a Context
   Manifest and consume it at every step below, the same way "run
   applicable scanners per `scripts/*/scan.*`" (step 4) already means
   "the reviewing agent invokes that script" rather than something this
   kit triggers on its own — the supported way is the `cli manifest`
   command below (`tools/context_manifest/`'s functions are its
   implementation, called directly only where this step says so, e.g.
   DEEP's `baseline_facts`), and running it is this step's normal way of
   working, not an optional enhancement. **Fallbacks**, and only these:
   (a) no working Python 3 interpreter is available (see
   `scripts/*/doctor.*`'s `python-v4` check) — fall back to computing
   scope/sensitivity/domains/budget inline as V3 always did (budget: by
   hand from `plays/review-budget.md`'s "The single entry point" rule, not
   a separate computation), and record
   in the review's own notes that the manifest path was unavailable and
   why; (b) the supported command (below) cannot produce a validated
   manifest — review without a manifest and record that no validated
   manifest exists as a coverage gap. Nothing else is a fallback. Never silently skip this without a recorded reason; never let
   the MANIFEST's absence (Python unavailable) block completing the
   review (the no-Jev-token path's own "fully functional on its own"
   guarantee, one level further down: no-manifest must also degrade to
   something that still works, not stall). A manifest that IS built but
   then fails validation is a different situation (see below) — not
   this fallback path. Build one via `producer.build_manifest()` (see
   `tools/context_manifest/schema.py` for the full field contract),
   passing this step's own review mode/sensitivity/domains as
   the `classification` argument (or `baseline_facts` for DEEP, whose
   domain set `tools/context_manifest/domains.py`'s section 3a algorithm
   computes directly — the one genuinely new, code-implemented piece,
   see that module's own docstring; every other mode's
   classification/domain-implication reasoning is unchanged, still
   `skills/security-change-detection`'s own reasoning pass for
   TARGETED/QUICK, an architecture-discovery pass for STANDARD). **For
   DEEP specifically** `[FIXED, per a round-5 independent review
   Major]`: the design record (`context-manifest-schema.md`, in the
   source repository and not exported with the kit) section 3a already required
   this and it was never actually wired — before building
   `baseline_facts`, build or refresh `.security/baseline.json` if it is
   missing or stale (`plays/project-security-baseline.md`'s "When to
   build or refresh one" guidance; a DEEP review is exactly the case that guidance
   already says justifies it), rather than deferring that to step 2's
   own "if it exists and is fresh" check below, which is written for
   the ordinary case where a manifest is consumed downstream of
   architecture discovery, not produced from it. `[CORRECTED, per
   round-6 and round-7 independent review: two successive revisions of
   this sentence each claimed a mechanical guarantee that turned out to
   be narrower than stated — round 6 found "regardless of what the
   calling step does" was false for the great majority of this
   algorithm's facts, and round 7 found the narrower "mechanically
   gates the [remaining] narrow case" claim was ALSO false, since
   `producer.build_manifest()` accepts already-built `Fact` objects,
   not raw baseline entries — nothing stops a caller from hand-building
   a Fact (silently dropping a `status` in the process) without ever
   calling the helper below. This revision stops drawing a
   code-enforced/prose-only line entirely, since no version of that
   line has survived a review round yet]` `domains.fact_from_baseline_entry()`
   is a safe conversion HELPER, not an enforcement mechanism: it
   downgrades a raw `.security/baseline.json` entry's `status: "STALE"`
   to `UNKNOWN_FACT` no matter what value it still carries, so USE it
   whenever a fact is grounded in a raw baseline record — but nothing
   in this batch's code verifies that it was actually called, that its
   output wasn't later reconstructed by hand, or that a fact derived
   through further reasoning (the great majority of what
   `compute_deep_domains` reads — `templates/project-security-baseline.md`
   is explicit there is no 1:1 field mapping between its own keys and
   this algorithm's fact vocabulary) correctly inherited the freshness
   of whatever baseline evidence it was reasoned from. Freshness
   discipline for every fact this algorithm reads — not just the ones
   with a directly-named baseline key — is fundamentally a requirement
   on the reviewing agent's own care, the same way item 0's sensitivity
   classification already is: if any baseline evidence a fact depends
   on is `STALE`, absent, or otherwise not confidently current, that
   fact must stay `UNKNOWN` (the `Fact()` default), never be asserted
   positive from it. A rushed or careless review can still get this
   wrong; the helper reduces one specific way of getting it wrong, it
   does not close the door on all of them. Then check it with
   `validator.validate_manifest()` before any later step consumes it. A manifest that fails is discarded WHOLE, never patched
   in place (see `tools/context_manifest/validator.py`'s own docstring
   for why) — for the built-in producer specifically this should never
   actually happen (its own output is the floor, by construction); a
   failure here means a bug in the producer or in how this step called
   it, not a normal degraded case to silently retry. **`[V4 Batch 2]`
   Build the manifest through `tools/context_manifest/orchestrator.py`'s
   `produce_manifest()` rather than calling `producer.build_manifest()`
   directly**. **`[V4 release hardening]` Use the supported command**,
   from the kit's root:
   `python -m tools.context_manifest.cli manifest --mode <QUICK|STANDARD|TARGETED> --sensitivity <level> [--domains a,b] [--factor-adjustment N --evidence "..."] --root <repository root> <file>...`.
   It calls `produce_manifest()` with those files' texts as `scope_texts`
   and prints `MANIFEST_OK` and a `manifest: <json>` line **only** once the
   manifest is built, has passed the validator and the command is about
   to exit 0. **A manifest is usable only from a command that exited 0
   with `MANIFEST_OK`.** If a manifest command -- or any script of your own
   that calls `produce_manifest()` -- exits non-zero, discard everything it
   printed, even a manifest that looks complete, and run the supported
   command. If that cannot produce one either, review without a manifest
   and record that no validated manifest exists as a coverage gap. (DEEP
   mode still passes `baseline_facts` through the Python API; the same
   exit rule applies.) **`[V4 release]`** Pass the texts of the files in scope as
   `scope_texts`: `tools/context_manifest/signal_floor.py` then adds any
   domain the scope's explicit signals require. Today that is
   `web-security` for an ambient browser credential together with a
   state-changing endpoint (CSRF). It adds to item 0's `domains` and
   never removes any, and a Jev candidate cannot drop it.
   **`[V4 release hardening]`** On the NONE signal-pair exception path,
   the NONE gate itself runs this step: it calls `produce_manifest()` with
   the texts of the files it read as `scope_texts` and prints the
   validated manifest (`manifest: <json>`). Use that manifest; do not
   rebuild or hand-write one. Its one domain is the play to read, a
   minimum as everywhere (step 5: a concrete candidate of another domain
   seen in the code is still judged and reported); it reports as
   `plays/security-change-detection.md`'s NONE action says: a finding goes
   through step 7 and the gate; no finding is one line naming that domain,
   with no claim about any other.
   `produce_manifest()` runs the same built-in producer when no
   `TYPESAFE_API_KEY` is set (`degradation.jevOutcome: no_token`,
   `jevAttempted: false` — a fully supported, normal mode, not a
   degraded one), and otherwise makes one Jev call (a single attempt,
   no retry; its 10 s timeout applies to each socket operation, not to
   the call as a whole — see `jev_client.py`), validates
   Jev's candidate with the SAME `validator.validate_manifest()` against
   the SAME floor, and either accepts that manifest whole or discards it
   whole and runs the built-in producer, recording which of the six
   `jevOutcome` values applied and why in `degradation.fallbackReason`.
   Read `degradation` and surface any non-`success` outcome and its
   reason in the review's own notes. Two of those outcomes are easy to
   confuse: `incomplete_output` means Jev's OUTPUT could not be turned
   into a complete, well-formed candidate (unparseable, a missing
   answer, a wrong type, a Choice contradicting its own probabilities);
   `below_floor` means the candidate was complete but a sensitivity,
   domain, budget or activity result fell below the deterministic
   POLICY floor or the caller-adjusted budget. Jev is only ever asked about
   sensitivity (never below item 0's floor), additional domains (never
   fewer than the floor), review budget (within its legal range and
   never below the caller-adjusted budget — `compute_review_budget()`
   with this step's own `factor_adjustment`. **`[V4 final]`** That
   budget is a gate: Jev may raise the budget freely, but any lower
   answer, however confident and whatever Factor it names, discards the
   whole candidate as `below_floor` — a complete answer below the
   effective floor, not an output defect — and the built-in manifest
   with the caller-adjusted budget is used; lowering the budget is this
   step's own Factors reasoning, never Jev's), and priority order —
   never about findings, exploitability, chains, remediation or the
   gate (see `README.md`'s "V4 components", the Jev bullet); anything else
   in a Jev response is ignored and reported, never used. Before any
   request, the client refuses every HTTP redirect (a 3xx is a failed
   call, so the token is only ever sent to the fixed API address).
   **What to put in the fields sent to Jev** — this is YOUR discipline,
   not something the code enforces. The code only runs a secret-shape
   heuristic and refuses to send on a hit (the built-in manifest is
   then used); there is no length or content limit. The heuristic
   recognizes common shapes — AWS, GitHub and Slack tokens, JWTs, an
   Azure `AccountKey=`, PEM and PGP private keys, `password=`-style
   assignments — and misses any other, so it never makes a field safe
   to fill with more than the minimum below:
   - `target_change_files`: repository-relative paths of the changed
     files, nothing else.
   - `diff_summary` / `change_summary`: one or two plain-language
     sentences on what the change does (e.g. "adds a report export
     endpoint"). Never diff hunks, source lines, string literals, config
     values, hostnames, or data samples.
   - `tech_stack`: language/framework names only.
   - `baseline_summary` / `attack_surface_summary`: short fact
     statements without values (e.g. "cookie session auth", "public
     POST /reports/export") — never config contents, connection
     strings, request bodies or user data.
   - `budget_factor_notes`: short Factor observations in words.
   - `reusable_records`: always empty. Evidence Reuse is not provided
     in this release (step 2), and `produce_manifest()` refuses any
     record.
   - `scanner_availability`: tool name → true/false.
   If a field would need more than that to be useful, leave it empty
   rather than paste raw material. The built-in path is
   still the product, not a fallback tier (section 4.1).
2. **Architecture discovery.** Identify languages/frameworks in play, entry
   points, trust boundaries, and which technology references apply
   (see "Progressive disclosure" below). If `.security/baseline.json`
   (`plays/project-security-baseline.md`) already exists for this
   repository and is fresh, consult it instead of rediscovering
   everything from scratch. **`[V4 Batch 0]`** When step 1 built a
   manifest, load domain(s) from its own `domains` field rather than
   recomputing them separately here. **`[V4 final]` Evidence Reuse is not provided in this release.**
   Do not load `.security/feedback.json` to reuse anything from it, and
   never skip, shorten or replace a validation, or drop or downgrade a
   finding, because a record in it says REJECTED: every candidate goes
   through full validation in step 7, exactly as if the file did not
   exist. That file is repository content with no verifiable origin
   (anyone who can commit can write a REJECTED record that matches a
   real vulnerability), and `tools/feedback_store/eligibility.py`'s
   `decide_reuse()` refuses every record, whatever it contains. A review
   never writes to the file: no rejection record (none could be used),
   and never a rewrite or "repair" of a store it found degraded or
   corrupt, which would destroy records it could not read. Recording a
   human-discovered miss (`plays/finding-validation.md`) is a separate,
   explicit action, not a step of a review. A REJECTED
   record is not evidence for or against a candidate; when the review
   confirms a finding that such a record calls REJECTED, the review's
   notes say so. Offering reuse again needs a separate trust model in
   which a record's origin can be verified, which is not part of this
   release.
3. **Attack surface identification.** Enumerate inputs an attacker
   controls: HTTP requests, query params, file uploads, headers, cookies,
   deserialized payloads, environment/config, third-party webhooks. If
   `.security/attack-surface.json` (`plays/attack-surface-mapping.md`)
   already exists and is fresh, consult it for known entry
   points/controls/sinks — same freshness caveat as step 2's baseline.
   At an `ELEVATED` review budget (step 1), also pull in
   directly-connected map neighbors of the changed node(s) here — this
   is the step that actually reads map data, see
   `plays/review-budget.md`'s "Context budget" for the ELEVATED
   definition and how to handle a neighbor that falls outside the
   domain(s) step 1 already selected.
4. **Automated scanners.** Run applicable scanners (Semgrep, Gitleaks,
   OSV-Scanner, Trivy, ecosystem-native tools) per `scripts/*/scan.*`.
   Treat every scanner hit as a **candidate**, never a confirmed finding.
   **`[V4 Batch 0]`** When step 1 built a manifest, its own
   `scannersSelected`/`scannersSkipped`/`coverageGaps` (already checked
   against `domains` by `tools/context_manifest/validator.py`'s
   scanner-domain consistency check) can be reused here instead of
   independently re-deriving the same selection.
5. **Manual semantic analysis.** Trace data flow for anything
   security-sensitive using the attack path model below. Open the
   relevant play(s) from the table, at the depth step 1's review budget
   level specifies — see `plays/review-budget.md`'s "Context budget"
   section for exactly what each level loads, not restated here.
   **`[V4 release]` Reading each selected domain's play is not
   optional.** Before step 6, open and read `plays/<domain>.md` for
   **every** domain step 1 selected: the manifest's `domains` when step 1
   built one. Every domain name has a play of the same name. The budget
   level decides how much *reference* material to add; it never decides
   whether a listed domain's play is read. A finding class that a play
   names can only be ruled in or out after reading that play — for
   example `plays/file-security.md`'s "Uploads" stored-XSS checks for
   uploads written under a served directory. **`domains` is the
   minimum, not a boundary.** It lists the plays that must be read. It
   does not limit what the review may find. When the code in scope shows
   a concrete candidate of another domain (for example a state-changing
   endpoint reached with an ambient cookie, which is CSRF,
   `web-security`), read that domain's play too and judge the candidate
   by it. Do not dismiss it as outside the reviewed domains. This adds
   the one play the candidate needs, not every play. When a
   candidate's source and sink are in different files, use
   `plays/cross-file-data-flow.md`'s explicit multi-hop procedure rather
   than stopping at the file boundary. **`[V4 Batch 0]`** When step 1
   built a manifest, depth can be read directly from its own
   `reviewBudget` field (computed — or, for a Jev-produced manifest,
   bounded as step 1's Jev note states — by
   `tools/context_manifest/budget.py`'s `compute_review_budget()`, the
   executable form of `plays/review-budget.md`'s "The single entry
   point" — the one computation both step 1's explicit-mode path and
   `plays/secure-development-workflow.md`'s "Determine review budget"
   step use). When
   the manifest carries a `priorityOrder`, investigate in that order;
   `priorityOrder` is advisory only and its absence is not an error —
   fall back to the order `domains` itself lists. `priorityOrder` must
   never cause a domain listed in `domains` to be skipped entirely (the
   design record `work/v4-planning/context-manifest-schema.md`, in the
   source repository and not exported with the kit, notes this in its
   section 1) — this skill has no per-review time/token cap today, so
   this constraint is currently a no-op in practice, not yet an active
   truncation risk.
6. **Potential findings.** Draft findings using `templates/finding.md`.
7. **Validation.** Every HIGH/CRITICAL candidate MUST go through
   `skills/security-validate` before being reported as confirmed.
   **`[V4 release hardening]`** Its procedure is
   `plays/finding-validation-procedure.md`: read that whole file before
   validating any candidate. Reading only part of
   `plays/finding-validation.md` does not apply the procedure.
   **`[V4 final]`** Evidence Reuse is not provided in this release
   (step 2): this step always runs in full for every candidate, and a
   record in `.security/feedback.json` never replaces it. Once
   two or more findings in the same area are not REJECTED (CONFIRMED or
   `NEEDS_VERIFICATION`), check
   `plays/attack-chain-analysis.md`'s concrete test for whether any of
   them combine into a more serious chain — do this before the next
   sentence, since a discovered chain is itself one of
   `plays/adversarial-validation.md`'s triggers. A confirmed CRITICAL
   finding, a confirmed HIGH finding with more than one control in its
   path, a chain's own inter-step controls, or any of the other cases
   that play's trigger list names additionally needs its bypass
   checklist, not just ordinary validation.
8. **Final findings.** Assemble the report per
   `templates/security-report.md`.

## Non-negotiable rules

- **Never treat scanner output as a confirmed vulnerability.** Semgrep,
  Gitleaks, OSV-Scanner and Trivy findings are leads to investigate, not
  conclusions.
- **Never report a vulnerability solely because a dangerous function or
  API exists.** `eval`, `Process.Start`, `innerHTML`, raw SQL, and file
  upload handlers are not vulnerabilities by themselves — see
  "Dangerous pattern ≠ vulnerability" in `plays/code-review.md`.
- **Every important (HIGH/CRITICAL) finding must include an attack path.**
  If you cannot trace one, downgrade confidence or mark
  `NEEDS_VERIFICATION` (see `plays/finding-validation.md`, including its
  exposure-type exception in "Attack path requirement (HIGH/CRITICAL)").

## Attack path model

Trace every candidate finding through this chain before treating it as
real:

```text
Attacker
  |
Input source          (where does attacker-controlled data enter?)
  |
Data transformation    (what happens to it before it is used?)
  |
Validation             (is it checked, encoded, escaped, parameterized?)
  |
Security controls      (authn/authz/framework protections in the way?)
  |
Sensitive sink          (SQL, filesystem, shell, DOM, deserializer, ...)
  |
Security impact
```

If any link in this chain cannot be demonstrated with evidence
(file/line, or a concrete traced value), the finding is not HIGH
confidence, and a HIGH/CRITICAL-severity finding is not CONFIRMED on it —
see the confidence model and "Attack path requirement (HIGH/CRITICAL)" in
`plays/finding-validation.md`. For a sink whose callers are outside the
review scope, how the missing link is resolved depends on the
vulnerability class (injection vs. authorization): see that play's "Rule
— a sink whose callers are outside the review scope". When the deciding
code (a callee, a data-access layer, middleware, hosting or a policy
layer) is outside the scope, see its "Rule — code outside the review
scope that decides the outcome".

## Where to look next (progressive disclosure)

Do not load every reference for every review. Pick the play(s) that match
what actually exists in the codebase, then the reference(s) that match the
stack:

| Concern | Play | Then reference (as applicable to the stack in use) |
|---|---|---|
| General review flow, modes, injection, diffs | `plays/code-review.md` | stack-specific reference (`dotnet`/`aspnet`/`python`/`javascript`/`node`) |
| Browser-side (XSS, CSRF, CORS, CSP, postMessage) | `plays/web-security.md` | `references/browser-security.md` |
| APIs, SSRF, deserialization, XXE, mass assignment | `plays/api-security.md` | stack-specific reference (`aspnet`/`python`/`node`), whichever serves the API |
| Authentication | `plays/authentication.md` | stack-specific reference |
| Enterprise identity integration (AD/SSO: OIDC/JWT from Entra ID or ADFS, direct LDAP/LDAPS, Windows Integrated Authentication) — still the `authentication` domain, loaded only when the play's "When this play applies" signals are present | `plays/enterprise-identity-security.md`, together with `plays/authentication.md` and `plays/authorization.md` | stack-specific reference; `references/iis-security.md` when hosted on IIS |
| Authorization / IDOR / BOLA | `plays/authorization.md` | stack-specific reference |
| Cryptography, sensitive data | `plays/data-security.md` | stack-specific reference |
| File upload/download/paths | `plays/file-security.md` | stack-specific reference (e.g. `aspnet-security.md` for `IFormFile`/`StaticFiles`), plus `references/windows-security.md` or `references/macos-security.md` for the deployment OS |
| Dependencies / supply chain | `plays/dependency-security.md` | — |
| Secrets | `plays/secrets-security.md` | — |
| Deployment / configuration / IIS | `plays/configuration-security.md` | `references/iis-security.md` when deployed to IIS |

See `skills/security-review/references/quick-reference.md` for a flat
lookup table from symptom to play.

A .NET project should not pull in IIS or Windows-specific guidance unless
it is actually deployed there. A pure Python CLI should not load ASP.NET
or browser guidance at all.

## Confidence and severity

Use the confidence model (HIGH / MEDIUM / LOW) and severity model
(CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL) defined in
`plays/finding-validation.md`. Do not assign CRITICAL merely because a
CWE is traditionally dangerous — assess exploitability, privileges
required, user interaction, data sensitivity, blast radius, and exposure.

## Output

Use `templates/finding.md` per finding and `templates/security-report.md`
for the assembled report. Keep evidence minimal — file path, line number,
the relevant snippet, and the traced data flow. Do not dump large code
sections.
