# Play: Finding Validation

Authoritative procedure for `skills/security-validate`, and the shared
confidence/severity models used across every other play.

**`[V4 release hardening]`** The sections from "Purpose" through "Attack
path requirement (HIGH/CRITICAL)" are also in
`plays/finding-validation-procedure.md`, verbatim: the short entry that
every validation reads in full before it starts. Change them in both
places; a test keeps the two identical.

## Purpose

The validator does not assume the reviewer (or a scanner) is correct. For
every HIGH/CRITICAL candidate, independently reconstruct the case for and
against it being real.

## Procedure, per candidate finding

```text
Reconstruct the attack path
    -> attacker capability -> entry point -> controlled data
       -> vulnerable operation -> boundary crossed -> impact
Confirm attacker control
    -> is the data at the sink actually traceable back to something an
       attacker supplies, or does it only look similar to attacker input?
Confirm code reachability
    -> is this code path actually reachable given routing, feature
       flags, authentication requirements already in front of it?
Confirm sink behavior
    -> does the sink actually do what the candidate assumes? (e.g. does
       this ORM method actually build raw SQL, or does it parameterize?)
Inspect sanitization
    -> is there an encoder/escaper/sanitizer between source and sink
       that the initial pass missed?
Inspect validation
    -> is there an allowlist/type check/schema validation that would
       reject the attack payload before it reaches the sink?
Inspect authorization
    -> even if the technical vulnerability is real, does an
       authorization check limit who can trigger it, changing the
       actual impact?
Inspect framework protections
    -> see plays/code-review.md's "Framework-provided protections"
Inspect environmental constraints
    -> is the vulnerable code path only reachable in a build/environment
       that never runs against real data (e.g. test-only, feature-flagged
       off in production)?
Determine realistic impact
    -> given all of the above, what can an attacker actually achieve?
```

## Result

Every candidate resolves to exactly one of:

```text
CANDIDATE             not yet validated — the state every finding starts
                      in when security-reviewer (or a scanner) produces
                      it, before this procedure runs
CONFIRMED             the attack path holds up under independent scrutiny
REJECTED              the attack path does not hold; state which link broke
NEEDS_VERIFICATION    plausible but a required fact could not be
                      established from available evidence (e.g. cannot
                      determine at review time whether a middleware runs
                      before this handler)
```

`CANDIDATE` is this procedure's input, not one of its outputs — every
candidate this procedure runs on must exit as one of the other three.
(Note the naming: `NEEDS_VERIFICATION` — with an underscore, matching
the ALL_CAPS convention used across every other machine-readable status
in this project. `plays/security-gate.md`'s `AWAITING_VALIDATION` and
`plays/security-remediation.md`'s `FIX_UNVERIFIED` are deliberately
different names, not typos — see those plays for why a candidate
awaiting its first validation pass, and a fix whose re-validation was
inconclusive, are kept distinct from this status rather than reusing
it. `plays/attack-surface-mapping.md` DOES reuse this exact name for an
unresolvable graph node/edge — that one is a safe reuse rather than
another instance of this collision, because a map node/edge and a
finding are never the same object, even though a finding's validation
can consult the map while it's in progress (a `NEEDS_VERIFICATION` map
node and a `NEEDS_VERIFICATION` finding can coexist at the same time
without ambiguity, precisely because nothing ever has to ask "which
one of these two do you mean?" about a single thing); see that play's
"Evidence-backed mapping" section for why it didn't need its own new
name the way the two above did. `plays/attack-chain-analysis.md`
similarly reuses it for a chain whose linkage can't currently be
confirmed — same reasoning: a chain and a finding are never the same
object either, so this is a third safe reuse, not a third instance of
the collision.)

Always state the reason. Worked example:

```text
Candidate: SQL injection in UserRepository.cs
Reviewer evidence: user input reaches a database query.
Validator discovers: Entity Framework parameterizes the value through
    a LINQ expression; the code does not use FromSqlRaw/ExecuteSqlRaw.
Result: REJECTED
Reason: attacker-controlled input does not modify query structure.
```

## Confidence model

```text
HIGH      attack path clearly demonstrated end-to-end with concrete
          evidence at every link (file/line for source, transformation,
          sink; no missing step)

MEDIUM    likely exploitable, but some environment/runtime detail is
          missing that would need to be confirmed to call it HIGH (e.g.
          reachability depends on a deployment configuration not visible
          from source)

LOW       a suspicious pattern exists (e.g. a dangerous sink with
          attacker-influenced input somewhere upstream) but exploitability
          cannot currently be demonstrated with the evidence at hand
```

**A LOW-confidence finding is never presented as a confirmed
vulnerability.** Use `NEEDS_VERIFICATION` instead, and say what
evidence would resolve it.

## Severity model

```text
CRITICAL
HIGH
MEDIUM
LOW
INFORMATIONAL
```

Severity considers, together, not any single factor in isolation:

```text
Exploitability          how hard is this to actually trigger?
Required privileges      does the attacker need to already have an
                        account, a specific role, or network position?
User interaction         does a victim need to click/open/run something?
Data sensitivity         what kind of data or capability is exposed?
Blast radius             one user's data, all users' data, the whole
                        system?
System privileges        does successful exploitation grant further
                        system access (RCE, admin)?
Internet exposure        is the vulnerable surface reachable from the
                        public internet, or only from an internal
                        network / requires prior internal access?
Business impact          financial, legal/compliance, reputational
```

**Do not assign CRITICAL simply because the vulnerability belongs to a
traditionally dangerous CWE category.** A textbook SQL injection with no
real exploitation path (e.g. gated behind an internal admin-only tool
requiring existing high privilege, on an air-gapped internal network) may
reasonably be MEDIUM. A seemingly minor information-disclosure bug that
leaks a session token to any unauthenticated caller can be CRITICAL.

## Attack path requirement (HIGH/CRITICAL)

Every HIGH or CRITICAL finding must be able to state the full chain:

```text
Attacker capability
  |
Entry point
  |
Controlled data
  |
Vulnerable operation
  |
Security boundary crossed
  |
Impact
```

If any link cannot be shown with evidence, downgrade confidence or mark
`NEEDS_VERIFICATION` — do not report it as confirmed HIGH/CRITICAL on the
strength of the parts that *can* be shown.

`skills/security-review/SKILL.md` states this same chain with a
seven-node breakdown (`Attacker -> Input source -> Data transformation ->
Validation -> Security controls -> Sensitive sink -> Security impact`) for
use while tracing a candidate during initial review. The two are the same
model at different granularity, not competing versions — the SKILL.md
version splits "Vulnerable operation" into the transformation/validation/
controls/sink steps that matter most for a data-flow vulnerability. Use
whichever granularity fits the finding; do not treat a mismatch in node
count between the two documents as a discrepancy.

**Exception — exposure-type findings.** Some finding categories are not
data-flow vulnerabilities and do not have a "Controlled data" or
"Vulnerable operation" node to fill in: a confirmed leaked credential, a
known-CVE dependency reachable at runtime, or a production deployment
with debug/verbose-error mode enabled. For these, the exposure itself —
plus its reachability and blast radius — is the evidence; do not
downgrade a confirmed active credential leak, a reachable known-CVE
dependency, or a confirmed production misconfiguration to LOW confidence
or NEEDS_VERIFICATION merely because it has no "Vulnerable operation"
step to cite.
Apply the full attack-path chain to data-flow vulnerabilities (injection,
XSS, SSRF, IDOR, deserialization, and similar); apply severity based on
exposure and blast radius (see the severity model above) to secrets,
dependency, and configuration findings.

**Rule — a sink whose callers are outside the review scope.** `[V4
release]` A vulnerable-looking operation often sits in a method that
nothing in the reviewed files calls, or that callers outside the review
could also reach: a repository, data-access or library method whose own
parameters reach the sink. The "Entry point" and "Controlled data"
links then depend on callers the review cannot see. What those unseen
callers may be assumed to do is decided by the **vulnerability class and
the evidence at the sink** — never by the method being public alone.
Resolve it this way, every time, so the same code never gets different
statuses:

```text
Injection-class sink -- the defect is a property of the sink code itself.
This list is exhaustive: SQL, NoSQL, LDAP, XPath or OS-command injection;
server-side template or expression-language injection; path traversal
into a filesystem call; unsafe deserialization. The presumption below
applies ONLY when ALL three are shown directly from the code:
  - the method can be called from code the review does not see
    (public/exported, or internal to a unit the review does not fully
    cover);
  - a named parameter flows into the sink with nothing in between that
    sanitizes, validates, encodes, contains or parameterizes it;
  - the unsafe behavior is evidenced AT the sink (e.g. the value is
    concatenated into raw SQL text), not inferred from a name or type.
    -> treat that parameter as attacker-controlled: result CONFIRMED;
       state in the finding's evidence that attacker control rests on
       this rule (callers outside the review scope)
    -> an in-scope caller that happens to pass a safe value does not
       make it REJECTED: the method itself stays unsafe for the callers
       the review cannot see
    -> severity from the severity model as usual; unseen or absent
       callers may lower it (say so)
    -> if any of the three cannot be shown, the presumption does not
       apply: trace normally (NEEDS_VERIFICATION if a required fact is
       missing)

Authorization-class sink (object-level / BOLA / IDOR, function-level,
tenant isolation) -- the control is normally, and correctly, placed in
a caller or a policy layer, so a public data-access method without its
own ownership or role filter is NOT evidence of a missing control
    -> never CONFIRMED because the method is public or because a caller
       is unseen; no presumption applies
    -> trace every in-scope path that reaches the object and the check
       that class requires on it -- object-level: an ownership or
       tenant check on THIS object (a role check or authentication
       alone does not satisfy it); function-level: a role or policy
       check.
    -> a path that reaches the object with no such check is CONFIRMED
       on that path's own evidence
    -> if every in-scope path enforces the check, REJECTED for those
       traced paths only (the conclusion covers exactly those paths,
       never a different call path to the same sink); unseen callers
       are not covered by that conclusion
    -> if the caller or the control that would decide it cannot be
       established from the reviewed code (e.g. there is no in-scope
       caller at all), NEEDS_VERIFICATION, naming the missing caller or
       control

Every other class (anything not in the exhaustive injection list, e.g.
XSS, SSRF, open redirect, CSRF)
    -> no presumption applies: trace normally; NEEDS_VERIFICATION if a
       required caller fact cannot be established

Any class
    -> unseen callers, or other safe callers, never erase the evidence of
       a separately unsafe in-scope path: each in-scope path is judged on
       its own evidence, and one unsafe path is enough to CONFIRM
    -> when every possible caller is in scope (private/file-local, or a
       unit the review fully covers) there are no unseen callers: trace
       them; callers that provably constrain the value make it REJECTED
```

`NEEDS_VERIFICATION` is the answer when a required fact about the sink,
or about a caller or control inside the reviewed code, cannot be
established. Unseen callers alone never make an injection-class sink
NEEDS_VERIFICATION (the presumption above covers them) and never make an
authorization-class sink CONFIRMED (only an evidenced unprotected path
does). This rule is a defined reading of the "Entry point" link above,
like the exposure-type exception; it does not relax the chain for
anything else.

**Rule — code outside the review scope that decides the outcome.** `[V4
final]` The rule above covers unseen *callers*. This one covers the other
direction: code the reviewed path depends on that the review scope does
not contain — a callee or data-access implementation the reviewed code
visibly calls, or middleware, hosting, routing or a policy layer the
reviewed code visibly references or registers. A layer the reviewed code
does not reference is not part of this rule: it neither blocks nor
supports a finding. Such code is neither assumed to provide a control
nor assumed to lack one. A control,
middleware or execution path the review scope does not contain is not
assumed to exist, and an impact that depends on it is not CONFIRMED; nor
is a missing control assumed where the code that would hold it is not in
the scope:

```text
the outcome depends on code the scope does not contain
    -> NEEDS_VERIFICATION, naming that code and what it would have to show
       (e.g. "IOrderRepository.GetById is not in the scope; whether it
       filters by the caller decides whether another user's order is
       returned")
    -> the same for an impact that needs an unseen enabling step (e.g. an
       upload under a web-root-like directory whose hosting is not in the
       scope: plays/file-security.md's "Uploads")
the deciding code or configuration is in the scope
    -> judge it on that evidence: a control shown absent on the path is
       CONFIRMED; a control shown present on every path is REJECTED
```

"Reaches the object" in the authorization branch above means the
reviewed code shows THIS object being returned or acted on; a lookup
whose filtering would live in code outside the scope does not show that.
The injection-class presumption above is unchanged: it is decided by the
evidence AT the sink, which is in the scope. The exposure-type findings
keep their exception above (a reachable known-CVE dependency is not
downgraded because the library's code is outside the scope); this rule
does not relax the chain for anything else.

## Baseline origin

For a diff-aware or development-time review specifically (see
`plays/code-review.md`'s "Diff-aware review" and
`plays/secure-development-workflow.md`), tag each finding with where it
came from relative to the current change:

```text
INTRODUCED     the vulnerable code is part of the current diff and did
               not exist before it
MODIFIED       code that existed before was changed by the current
               diff, and the change is what makes it vulnerable (or
               changes how it's vulnerable)
PRE_EXISTING   the vulnerable code is unchanged by the current diff —
               found while reviewing surrounding context, not because
               the diff touched it
UNKNOWN        git history isn't available or conclusive enough to tell
```

Do not attribute a `PRE_EXISTING` issue to the current change — that
misdirects both credit and urgency triage. But do not suppress a severe
`PRE_EXISTING` finding either just because it wasn't introduced now;
report it, clearly labeled `PRE_EXISTING`, alongside whatever the
current diff actually introduced. This tag is orthogonal to
CONFIRMED/REJECTED/NEEDS_VERIFICATION and to severity — a finding has
both.

## Vulnerability chaining

Individually moderate findings can combine into something more serious.
**Every element of a chain is itself a recorded finding.** A fact that
is not a vulnerability on its own (e.g. "identifiers are sequential")
enters a chain only when it is recorded as its own finding, typically
INFORMATIONAL. The chain record, its confidence and when it may be
presented as confirmed are defined in `plays/attack-chain-analysis.md`.
Examples:

```text
Missing object-level authorization (IDOR, a finding)
  + predictable identifiers (recorded as its own INFORMATIONAL finding)
    = HIGH data exposure at scale (each alone might be MEDIUM/LOW)

Unrestricted upload (a finding)
  + an execution-enabled upload directory (recorded as its own finding)
    = remote code execution
```

Look for chains explicitly, but **do not artificially combine unrelated
findings** just to inflate severity — a real chain requires that
exploiting the first finding actually enables reaching the second.

## Rejected findings

Keep rejected candidates available for audit transparency rather than
discarding them silently:

```text
Rejected candidate: SQL injection in UserRepository.cs
Reason: input reaches an EF query through a parameterized LINQ
    expression. No query-structure control demonstrated.
```

Do not clutter the main report with every rejected scanner warning —
store the detailed rejected list separately (see
`templates/security-report.md`'s "Rejected Candidate Findings" section)
and keep the main findings summary focused on what survived validation.

## Feedback Learning — reusing a REJECTED result `[V4 final: not provided]`

**Evidence Reuse is not provided in this release.** Every candidate goes
through this play's procedure in full, exactly as if no Feedback store
existed. A REJECTED record in `.security/feedback.json` never skips,
shortens or replaces a validation, and never drops or downgrades a
finding. Do not write rejection records to the store either.

Why: the store is ordinary repository content, with no verifiable
origin. Anyone who can commit to the repository can write a REJECTED
record — `validatedBy: "human"`, high confidence, the exact occurrence
identity of a real vulnerability — and a reuse check could then skip the
validation that would have confirmed it. Nothing in the record can prove
who wrote it. `tools/feedback_store/eligibility.py`'s `decide_reuse()`
therefore refuses every record, without reading it; no flag, argument or
environment variable changes that.

The occurrence-identity and eligibility checks that a reuse would need
(`tools/feedback_store/identity.py`, and `_evaluate_reuse_conditions()`
in `eligibility.py`; their design record is
`work/v4-planning/context-manifest-schema.md` sections 4/5/5.1/5.2, in
the source repository and not exported with the kit) are
kept, with their tests, for a future release. Offering reuse again needs
a separate trust model in which a record's origin can be verified, and
an ordinary reviewed change to this play; until then, no procedure of
this kit calls them.

A REJECTED record that matches a candidate is not evidence for or
against it. When this play confirms a finding that such a record calls
REJECTED, the review's notes say so, so that whoever maintains the store
can correct it.

## Feedback Learning — human-discovered false negatives `[V4 Batch 1]`

When a human finds a vulnerability this system's own review missed (a
false negative), the required response is root-cause attribution
across four layers, not just "add one more fixture":

```text
routing         the classifier/manifest never selected the right
                domain/play for this change at all
attack_surface  the map was missing the entry point, control, or sink
                involved
cross_file_flow the flow existed in the map/domain but the multi-hop
                trace (plays/cross-file-data-flow.md) didn't connect it
reasoning       everything was in scope and traced correctly, but the
                manual semantic analysis step itself missed the
                vulnerability
```

Attribute the layer using `tools/feedback_store/attribution.py`'s
`attribute_layer()` / `record_miss()` -- it walks the four layers in
dependency order (routing first, since nothing downstream matters if
the wrong domain was never even loaded) but REFUSES to attribute
anything when a gate has no supporting evidence, rather than defaulting
to any one layer (including "reasoning," which is not a catch-all
bucket for ambiguous cases). Every layer's own evidence must positively
confirm which one actually failed — never a fixed priority order
picking whichever layer happens to be checked first.

The resulting `feedback_miss` record is stored in the SAME
`.security/feedback.json` file as rejection records, but in a SEPARATE
collection (`missRecords`) — **a missed vulnerability is never stored
as though it were a rejected candidate.** In this batch, a miss record
is auditable intelligence only: it does not automatically change
routing, the attack-surface map, a domain floor, or scanner selection.
Acting on a recurring pattern (e.g. repeated routing misses for one
framework's convention) still requires an ordinary, reviewed code or
Play change — the same discipline as any other correction in this kit.

## Remediation requirements

Remediation guidance attached to a finding (see `templates/finding.md`'s
`### Remediation` field) must be actionable, not generic:

```text
Bad:    Sanitize input.
Good:   Replace string-concatenated SQL with parameterized queries.
Better: provide a minimal safe code example appropriate for the
        framework actually in use (see references/ for the stack).
```

Prefer the smallest safe fix. Do not use a finding's remediation as an
opportunity to rewrite unrelated architecture — that is scope creep, not
remediation.

## Verification requirements

Every remediation must include verification steps the person applying
the fix can actually run (see `templates/finding.md`'s `### Verification`
field). A representative shape:

```text
1. Add a regression test covering the vulnerable path.
2. Submit the malicious/edge-case input the finding describes.
3. Confirm the vulnerable behavior no longer occurs (e.g. query
   structure is unchanged, the path stays inside the base directory,
   the redirect target is rejected).
4. Confirm legitimate requests/inputs still work as before.
```

A finding without verification steps is incomplete — "fixed" is a claim
that needs a way to be checked, not just asserted.

## Safe testing and validation boundaries

Validation and proof-of-concept work for a finding must stay defensive:

```text
Do not:
  delete or modify production data
  modify production systems
  exfiltrate or print real, unredacted secrets (see plays/secrets-security.md)
  brute-force real accounts
  perform uncontrolled network exploitation against systems you do not
      have explicit authorization to test
```

Proof-of-concept testing should use local environments, test
environments, fixtures, mock services, or otherwise safe payloads. Active
testing against a live, in-scope target requires the user to explicitly
provide the authorized environment and request that testing — do not
assume authorization from the fact that a finding exists.

## Failure handling (scanner/tool unavailability)

If a scanner is unavailable, the review continues — it does not stop.
Report the gap explicitly:

```text
Scanner unavailable: Gitleaks
Coverage impact: automated secret detection unavailable for this run.
Fallback: manual secret review performed per plays/secrets-security.md.
```

**Never claim "no secrets found" (or the equivalent for any category)
when the scanner did not run and an equivalent manual review was not
actually performed.** State the gap instead.
