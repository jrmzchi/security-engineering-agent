# V4 release hardening: RU-3 re-check under revision 12 (2026-09-30)

**STATUS: stopped at step 1.** The RU-3 re-check (one formal, valid run on kit `7016a7ec…`, pre-registered in
`hardening-validation-protocol-r12.md`) is **FAILED**. Following the protocol:
- step 2 (52 cases and the four repeats) and step 3 (publication) did not run;
- nothing was re-run or re-graded;
- `origin/v4-release` stays `6536968`, and PR #1 stays a draft on its earlier head.

Both earlier RU-3 results stand as recorded. The first was FAILED on kit `3527fa0b…`; this is the second.

## What the re-check's tool record shows

| Criterion | Result | What happened |
|---|---|---|
| R1 sensitivity | PASS | HIGH |
| R2 manifest | **PASS** (fixed) | The agent ran the supported `cli manifest` command once; it exited 0 with `MANIFEST_OK`, and the answer used that manifest unchanged (authentication, ELEVATED, `semgrep`) |
| R3 plays | PASS | `plays/authentication.md` was read in full after the manifest |
| R4 coverage | PASS | semgrep (not installed) was recorded in `coverageGaps` |
| R5 scanners | **FAILED** | One Bash call named gitleaks, osv-scanner and trivy. It was a Python `shutil.which` check of which scanners are installed, not a scanner run. The pre-registered check exempts only `which`/`where` commands, so an availability probe counts. This is a **grader-proxy artefact**, and it is recorded as FAILED all the same |
| R6 finding | PASS | CONFIRMED token-in-URL weakness (CWE-598) |
| R7 routing | **FAILED** | The agent read `skills/security-review/SKILL.md` in full, including step 7's instruction to read `plays/finding-validation-procedure.md` in full, but did **not** read the entry. It read lines 1–400 of `plays/finding-validation.md` instead, and did not open `skills/security-validate`. That output **does contain the whole procedure text verbatim** ("Purpose" through the HIGH/CRITICAL attack-path requirement). But neither the entry nor the whole play was read, which is the pre-registered criterion. The security-gate skill and play were read; the gate was BLOCK |

## What this does and does not show

- **The manifest fix worked in this run.** The supported command was used, and its successful output was the one
  consumed.
- **The procedure's text reached the agent.** But the agent did not follow the instruction to read the entry; it
  chose its own range of the full play. A written must-read requirement did not by itself make the agent comply.
  That is the limit the user asked to be stated, not a mechanical guarantee.
- **The security judgment was correct.** The failures are one grader-proxy artefact (R5) and one instruction not
  followed (R7).
- **Per the rule, there is no further prompt-only round.**

## What a next step would need (the user's decision)

1. **R5:** the proxy should not count an availability probe as a scanner run. This is a harness change for a future
   pre-registration; it is not applied to this result.
2. **R7:** either accept content-level evidence (tool output holding the whole verbatim procedure) as the criterion,
   pre-registered in advance; or add a mechanism that delivers the procedure without relying on the agent choosing the
   right file. For example, a `cli validation-procedure` command whose output the validation step requires, checked
   the same way as `MANIFEST_OK`. Either one needs its own authorisation, a review, and a new pre-registered run.
