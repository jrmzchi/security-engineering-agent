# Security Engineering Agent

A portable, cross-platform security engineering kit for AI coding agents.
It supports security-by-design (before/during implementation) and
security review (after/during implementation), backed by deterministic
scanners (Semgrep, Gitleaks, OSV-Scanner, Trivy) and an independent
validation step that aggressively reduces false positives.

It is designed to be usable from OpenAI Codex or Claude Code, on Windows
or macOS, and does not depend on any Claude-specific feature (subagents,
skills, plugins, hooks) for its core security behavior — those are
optional accelerators layered on top. The formal validation entry for
this release is the Claude Code CLI. Codex is an unvalidated entry point,
and macOS is a platform this release did not validate (see "Release
status").

## Release status

- **This version is a candidate, pending validation.** It is not
  released. Its validation runs on the final integration tree under a
  protocol committed before any model run, and the records go in
  `work/v4-release/` (in the source repository and not exported with the
  kit).
- **The published V4** is `v4-release` at `6536968` (kit `3527fa0b…`).
  The results recorded for that kit apply to that kit only and are not
  evidence for this candidate. That kit's bounded real-use check RU-3
  failed, and the result stands.
- **Validation scope.** The formal validation entry for this release is
  the Claude Code CLI. Codex is an unvalidated entry point, and so is any
  other agent; macOS is a platform this release did not validate. Their
  setup and usage notes below describe the design, not a validated
  result.
- **Not claimed:** any token, cost or speed benefit; any benefit from
  Jev; validation against a live AD/SSO environment or the live TypeSafe
  API; stability or generalization from the regression set.

## What this project does

```text
Requirements -> Security Architecture -> Threat Modeling -> Implementation
   -> Security Review -> Automated Scanning -> Finding Validation
   -> Remediation -> Verification -> Security Report
```

It answers two different questions depending on when you use it:

- **Before/during implementation** — "What security requirements does this
  feature need?" (`skills/security-design`, `skills/threat-model`)
- **After/during implementation** — "What is actually wrong with this
  code, and can I prove it?" (`skills/security-review`,
  `skills/security-validate`, `skills/dependency-audit`, `skills/secrets-scan`)

Three layers, built up incrementally: **V1** is the review framework
above. **V2** makes security part of the normal development lifecycle
rather than something triggered only by an explicit review request —
`skills/security-change-detection` classifies how sensitive an ordinary
change is, `plays/secure-development-workflow.md` routes it
proportionally through design/review/gate/remediation, and
`skills/security-gate` makes the PASS/BLOCK decision deterministic.
**V3** adds project security intelligence on top: a persistent,
evidence-backed architecture baseline and attack-surface map for a
target repository (`skills/project-security-baseline`,
`skills/attack-surface-map`), reasoning that spans file and change
boundaries (`plays/cross-file-data-flow.md`,
`skills/security-impact-analysis`), proportional effort sizing
(`plays/review-budget.md`), multi-finding attack chains
(`skills/attack-chain-analysis`), and an active bypass-hunting pass for
the highest-risk findings and fixes (`skills/adversarial-validation`).
None of V3 is required for V1/V2 to keep working — see each skill's
own "When to use" section for when it actually applies.

**V4** makes the review's own routing executable and adds three
capabilities, all layered on V1–V3 rather than replacing them (details
in "V4 components" below):

- a **Context Manifest**: the scope, sensitivity, security domains and
  review budget of a review, produced by a deterministic, standard-library
  Python package (`tools/context_manifest/`) and checked by a validator
  that rejects an invalid manifest as a whole;
- **optional** Jev (TypeSafe) assistance for that manifest, which is held
  to the same deterministic floor and falls back to the built-in producer
  on any problem;
- **no Evidence Reuse in this release**: a REJECTED record in
  `.security/feedback.json` never replaces a validation (see "V4
  components"); the store code in `tools/feedback_store/` is kept for a
  future design;
- **enterprise identity** review guidance (AD/LDAP, SSO/OIDC/JWT from Entra
  ID or ADFS, Windows Integrated Authentication) in
  `plays/enterprise-identity-security.md`.

## V4 components

**Built-in operation is the default and needs no credential.** Every
review runs fully on the built-in path; nothing below requires Jev, a
network connection, or a `TYPESAFE_API_KEY`.

- **Context Manifest (stable default).** `skills/security-review` step 1
  builds the manifest through `tools/context_manifest/orchestrator.py`
  (`produce_manifest()`), which runs the built-in producer and
  `validator.validate_manifest()`. A manifest that fails validation is
  discarded whole, never patched. The review budget has one entry point
  (`plays/review-budget.md`'s "The single entry point", executed by
  `budget.compute_review_budget()`).
- **Without Python.** When no working Python 3.7+ interpreter is
  available, the review still runs: the agent computes scope, sensitivity,
  domains and budget inline, as V3 did, and records that the manifest path
  was unavailable (`skills/security-review` step 1). The NONE gate and the
  `cli manifest` command need Python too (their no-Python behaviour is in
  `plays/security-change-detection.md` and `skills/security-review` step 1),
  and so does the kit's own consistency check, which stops with `ERROR` (exit code 2)
  rather than skipping its `SCOPE_COVERAGE` category.
- **Jev (optional, experimental).** With `TYPESAFE_API_KEY` set in the
  environment, the orchestrator makes one HTTPS request to the TypeSafe
  System One API, with no retry, no redirect followed (a 3xx is a failed
  call, so the key only goes to that address) and a per-socket-operation
  timeout. Jev may add domains, raise sensitivity, order domains and
  raise the review budget within its legal range; it never removes a
  floor domain, never lowers sensitivity, never lowers the budget below
  the caller's own Factors conclusion (that budget is a gate: a lower
  answer, however confident, discards the candidate as `below_floor`),
  and never decides findings, exploitability, chains, remediation or
  the gate. Its candidate is
  validated against the same deterministic floor. A missing or rejected
  key, a timeout, a transport or HTTP error, malformed or incomplete
  output, or a candidate below the floor each falls back to the built-in
  manifest, and the outcome is recorded in `degradation.jevOutcome`. The
  outbound request carries a fixed field set and is not sent if any field
  looks like a secret. That check is a heuristic: it recognizes common
  shapes (AWS, GitHub and Slack tokens, JWTs, an Azure `AccountKey=`, PEM
  and PGP private keys, `password=`-style assignments) and misses others.
  Keeping the fields to short, value-free descriptions is the reviewing
  agent's job (`skills/security-review` step 1 lists what may go in each).
- **Evidence Reuse: not provided in this release.** A REJECTED record in
  the target repository's `.security/feedback.json` never skips, shortens
  or replaces a validation and never drops or downgrades a finding: every
  candidate is validated in full. The store is repository content with no
  verifiable origin, so anyone who can commit could write a REJECTED
  record matching a real vulnerability; `tools/feedback_store/`'s
  `eligibility.decide_reuse()` therefore refuses every record, and no
  flag, argument or environment variable turns reuse on. The store code
  and its checks are kept, with their tests, for a future release that
  first needs a trust model in which a record's origin can be verified.
  Details: `plays/finding-validation.md`'s "Feedback Learning" sections;
  format: `templates/feedback-store.md`.
- **Enterprise identity.** Loaded only when the play's "When this play
  applies" signals are present (for example `AddOpenIdConnect`,
  `LdapConnection`, `AddNegotiate`); it stays within the `authentication`
  domain. It has not been validated against a live AD, Entra ID, ADFS or
  Kerberos environment.

**What V4 does not claim.** V4 makes no token-saving, cost or speed claim,
and no claim that Jev improves review quality or efficiency; it has no
demonstrated benefit, which is why it is labelled optional/experimental,
and Evidence Reuse is not provided at all. Jev has also not been exercised
against the live TypeSafe API in the release validation: the valid-key and
refused-key scenarios were not run, and only the paths without a live call
(no key, the fallbacks) were tested. The design documents in
`work/v4-planning/` (in the source repository and not exported with the
kit) describe hypotheses of that kind; they are design records, not
release claims.

## Validating this kit

```text
python -m unittest discover -s tools/context_manifest/tests -t .
python -m unittest discover -s tools/feedback_store/tests -t .
```

Run both from the repository root; `-t .` is required. The tests use an
injected fake Jev client and never contact the network or need a key.

```powershell
.\scripts\windows\consistency-check.ps1      # Windows PowerShell 5.1 or PowerShell 7
```

```bash
./scripts/macos/consistency-check.sh
```

The consistency check reports `PASS`, `REVIEW_REQUIRED` (candidate places
to look, see `plays/repository-consistency.md`) or `ERROR`. The review
behaviour itself is validated by running a review over the fixtures:
`tests/validation/README.md` (the V3 corpus, expected results in
`tests/validation/expected-results.md`) and
`tests/validation/v4-enterprise-identity-test-cases.md` (the enterprise
identity set, expected results in
`tests/validation/v4-enterprise-identity-expected-results.md`).

## Architecture

```text
Agents        decide what work needs to be performed
  |
Skills        define a reusable security capability (entry point, concise)
  |
Plays         contain the detailed, authoritative step-by-step procedure
  |
References    contain technology/language-specific security knowledge
  |
Tools         perform deterministic scanning or analysis
```

Single source of truth: `plays/` is authoritative for procedures,
`references/` is authoritative for technology-specific guidance. `AGENTS.md`
and `CLAUDE.md` are thin entry points — they tell an agent where to look,
they do not duplicate the playbook.

## Repository layout

```text
skills/          SKILL.md entry points — V1/V2 (security-review,
                 security-design, threat-model, dependency-audit,
                 secrets-scan, security-validate,
                 security-change-detection, security-gate) and V3
                 (project-security-baseline, attack-surface-map,
                 security-impact-analysis, attack-chain-analysis,
                 adversarial-validation)
agents/          portable role definitions (team lead, architect, reviewer,
                 validator, dependency auditor, secrets reviewer)
plays/           authoritative step-by-step security procedures
references/      authoritative technology/platform security knowledge
templates/       output formats (finding, security report, threat model,
                 security design, project security baseline, attack
                 surface map, attack chain, feedback store)
tools/           notes for Semgrep, Gitleaks, OSV-Scanner, Trivy; the V4
                 Python packages context_manifest/ and feedback_store/
scripts/         windows/ (.ps1) and macos/ (.sh) install / scan / doctor
integrations/    optional Codex- and Claude-specific accelerators
output/          scan results and generated reports (gitignored)
tests/           vulnerable/safe fixtures + validation checks
```

## Supported agents

- OpenAI Codex — reads `AGENTS.md` (an unvalidated entry point: this
  release's validation does not cover it)
- Claude Code — reads `CLAUDE.md`, may optionally use the Claude-native
  subagents under `integrations/claude/agents/`; its CLI is this
  release's formal validation entry
- Any other agent capable of reading Markdown files and running local
  commands (unvalidated: this release's validation does not cover it; the
  core procedures make no agent-specific assumptions)

## Supported operating systems

- Windows (`scripts/windows/*.ps1`)
- macOS (`scripts/macos/*.sh`) — not validated by this release

## Supported languages / frameworks (strong support today)

```text
ASP.NET Core, C#, .NET, IIS
Python
JavaScript, TypeScript, Node.js
HTML, CSS, browser JavaScript
REST / JSON APIs
SQL databases
```

The architecture (skill -> play -> reference) allows adding Java, Go, PHP,
Rust, Docker, Kubernetes, AWS/Azure/GCP, mobile, AI/MCP-specific security
guidance later without restructuring the project — add a new
`references/<tech>-security.md` and wire it up from the relevant play.

## Installation

```powershell
# Windows — check what's installed without installing anything
.\scripts\windows\doctor.ps1

# Windows — install missing tools (uses winget, falls back to choco/scoop)
.\scripts\windows\install.ps1
```

```bash
# macOS — check what's installed without installing anything
./scripts/macos/doctor.sh

# macOS — install missing tools (uses brew)
./scripts/macos/install.sh
```

Both `install` scripts explain what they are about to do before
installing anything, and support a report-only mode that installs
nothing: `-CheckOnly` on Windows, `--check-only` on macOS (the flag
spelling follows each platform's own convention rather than being
identical across both).

## Codex setup

Codex reads `AGENTS.md` at the repository root. No further setup is
required — point Codex at this repository and it will discover the skills
and plays on its own. Codex is an unvalidated entry point: this release's
validation does not cover it (see "Release status").

## Claude Code setup

Claude Code reads `CLAUDE.md` at the repository root. Optional
Claude-native subagents are documented in `integrations/claude/README.md`
and can be installed as project subagents if you want parallel review.
Sequential execution (one agent, reading the plain skills/plays) always
works and does not require the subagents.

## Running a security review

Ask the agent, in your own words:

```text
Review this repository using STANDARD security review.
```

```text
Perform a DEEP security assessment and generate a security report.
```

```text
Review the current Git diff for security regressions.
```

```text
Threat-model the proposed file upload API before implementing it.
```

## Review modes

- **QUICK** — small diffs / PR reviews. Focus on changed attack surface only.
- **STANDARD** — normal repository review. Relevant scanners + semantic review.
- **DEEP** — release review, security audit, internet-facing or high-value
  systems. Architecture analysis, threat model, full scanners, manual
  semantic review, validation, configuration and dependency review, and a
  full security report.

See `plays/code-review.md` for the full mode definitions.

## Running scanners directly

```powershell
.\scripts\windows\scan.ps1
```

```bash
./scripts/macos/scan.sh
```

Both scripts detect the project's languages, run the applicable scanners
(Semgrep, Gitleaks, OSV-Scanner, Trivy, plus ecosystem-native tools such as
`dotnet list package --vulnerable`, `npm audit`, `pip-audit`), and write:

```text
output/scans/<timestamp>/raw/           raw tool output, one file per tool
output/scans/<timestamp>/normalized/    summary.json - per-tool finding
                                         counts, ecosystem detection, and
                                         coverage gaps (not yet
                                         deduplicated findings - that
                                         cross-tool analysis is
                                         skills/security-review's job,
                                         reading the raw output above)
output/reports/                         generated security reports
```

An unavailable scanner, or one that ran but produced no usable output
(for example because a CLI flag it expects has changed since this kit
was written), does not stop the review — it is reported as a coverage
gap in `summary.json` (see `plays/finding-validation.md`) so you know
what was and was not actually checked, rather than being treated as a
clean scan.

## Security model

- Scanner output and candidate findings from an initial reviewer pass are
  never treated as confirmed vulnerabilities.
- Every HIGH/CRITICAL candidate finding is independently re-examined by
  the validator role (`skills/security-validate`), which reconstructs the
  attack path, confirms attacker control and reachability, and checks for
  existing sanitization, validation, authorization, and framework
  protections before confirming.
- Findings without a demonstrable attack path are downgraded to LOW
  confidence or marked `NEEDS_VERIFICATION` rather than reported as
  confirmed, except the exposure-type findings the play defines (a
  confirmed active credential leak, a reachable known-CVE dependency, a
  confirmed production misconfiguration); see
  `plays/finding-validation.md`'s "Attack path requirement
  (HIGH/CRITICAL)".
- Rejected candidates are kept for audit transparency (see
  `plays/finding-validation.md`) rather than silently discarded.
- This project is for **defensive** application security. It does not
  perform destructive testing, does not brute-force real accounts, and
  does not exploit uncontrolled remote targets. Active testing against a
  live target requires explicit, in-scope authorization from the user.

## Limitations

- Detection quality depends on the external scanners being installed; run
  `doctor` to see what is actually available in your environment.
- Strong language/framework support is currently limited to the stack
  listed above — other stacks will get a best-effort semantic review but
  without a dedicated `references/` file some framework-specific nuance
  will be missing until one is added.
- This kit reviews source code and configuration it can read locally. It
  does not perform network penetration testing against remote targets.
- AI-driven semantic review can still miss vulnerabilities or produce
  findings that need human judgment — treat `NEEDS_VERIFICATION` and LOW
  confidence findings as leads, not conclusions.
- File and directory permission conclusions (who else can read or write a
  stored file) follow `plays/file-security.md`: CONFIRMED or REJECTED only
  when the evidence in scope determines the result, and
  NEEDS_VERIFICATION when a needed fact (the umask, whether a directory
  already exists and its permissions, an ACL) is not shown. A conclusion
  drawn from mode bits holds for POSIX only.
- Jev assistance is experimental, and Evidence Reuse is not provided (see
  "V4 components"). The secret check on Jev's outbound request is a
  heuristic that misses unrecognized secret shapes. The retained store
  code (`tools/feedback_store/`) is used by no review in this release; a
  future Evidence Reuse would first need its own, verified trust model for
  a record's origin, and would inherit these limitations of that code:
  - **Unsupported `qualifiedSymbol` forms are refused.** They are Go
    receiver methods (`(*T).Method`, `pkg.(*T).Method`, `pkg.(T).Method`,
    import-path forms), C++ anonymous-namespace spellings anywhere in the
    symbol, and a name without at least two qualified pieces holding an
    ASCII letter, digit or underscore (a bare name, a lone leading `::`).
    Such records cannot be created. A store written by an earlier version
    that holds such a symbol degrades as a whole on load. The exact rule is
    in `templates/feedback-store.md`.
  - **A path containing a Unicode format character is refused** by the
    store code's path checks.
  - **A store file with a duplicate JSON key** degrades as a whole.
  - **A writer holding the store's lock longer than 30 seconds can be
    treated as crashed** and its lock broken. The writer's own write is then
    refused (it re-checks ownership, and the lock's age, right before
    writing), and its release leaves the new holder's lock untouched. The
    remaining window is a writer pausing for more than 10 seconds right
    before a write, or inside its own release. Staleness is judged by file
    time, so large clock skew between writers sharing one store (for
    example on a network file system) is not handled.
- The enterprise identity guidance has not been exercised against a live
  directory or identity provider.
