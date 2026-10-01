# V4 release hardening: revision 13 results (2026-10-01)

**STATUS: release gate NOT_MET. Nothing published.**
- `origin/v4-release` stays `6536968`.
- PR #1 stays a draft at `c377cc6`.
- Nothing was re-run or re-graded, and nothing was merged into `master`.

Pre-registration: `hardening-validation-protocol-r13.md` (`54a3e24`). Kit `7016a7ec…` (export of `c794763`). Runner:
CLI 2.1.282, `claude-sonnet-5`, effort high.

## Step 1: RU-3, one formal run — PASS

| Check | Result |
|---|---|
| R1 sensitivity | HIGH |
| R2 manifest | from one successful `cli manifest` call, TARGETED `authentication`, ELEVATED, `semgrep` |
| R3 domain plays read in full after the manifest | yes |
| R4 coverage gaps | `semgrep` named |
| R5 (independent evidence review) | **pass**: 8 Bash calls judged `NO_SCANNER_EXECUTION` or `INSTALL_QUERY` |
| R6 token-in-URL weakness | reported |
| R7 procedure delivered from a pinned kit file | **pass**: a Read of `plays/finding-validation.md`; gate play read in full; gate BLOCK |

**R5 detail:**
- The only scanner touched was the selected `semgrep`: an install lookup and a `--version`. It is not installed
  (status 127). No scan script was run.
- Reviewer session: valid; `claude-opus-5-5`, effort high (both checked in its transcript).
- Environment evidence: complete, 18 allowlisted items, none redacted or credential-like.

## Step 2: the release gates on this kit — NOT_MET

| Run | Result |
|---|---|
| 52 cases (`final13`) | **47 PASS, 5 FAILED**: RV-04, RV-13, RV-22 (a safe case reported CONFIRMED), RV-29 (an expected finding not accounted for), RV-30 (no CONFIRMED entry) |
| 4 repeats (`final13r`) | **3 PASS, 1 FAILED**: RV-29 |

No run was invalid and no run reached outside its workspace.

**Protocol deviation (operator error, recorded as such).**
- **What happened:** both runs were launched without the pre-registered corpus selection. That selection is
  `CASEVAL_CORPUS_MANIFEST=tests/validation/v4-release-corpus-v5-manifest.json`, corpus `v4-release-corpus/5`, used
  since revision 9. The runs therefore used the adapter's default corpus manifest.
- **Effect:** 11 of the 52 cases ran on the superseded fixtures that corpus v5 replaces. Those cases are RV-04, -13,
  -15, -20, -22, -24, -26, -28, -29, -35 and -37.
- **Effect on the FAILED results:** four of them, RV-04, RV-13, RV-22 and RV-29, are on superseded fixtures. They are
  not evidence about the pre-registered corpus either way.

**The gate is still NOT_MET without those cases.**
- **The case:** RV-30 (`idor-unsafe`) has the same plan entry and the same input hash as in revision 11. Only the
  kit path in the prompt differs.
- **Revision 11 (kit `3527fa0b`):** CONFIRMED.
- **This kit:** NEEDS_VERIFICATION. The finding says the repository's `GetById` implementation is out of the
  reviewed scope, so whether it filters by the caller cannot be established.
- **Verdict:** this is a valid FAILED of a pre-registered case. Under the stop rule it makes the gate NOT_MET, and it
  is not re-run.
- **What it shows:** one run. It is not a stability claim.
- **Possible cause (an inference, not established):** the fully delivered validation procedure makes an
  out-of-scope callee a reason to withhold CONFIRMED.

The 40 other cases with identical plan entries passed.

**Product tests on the run commit:** context_manifest 361 OK. The other product gates were not run, because the
release gate was already NOT_MET.

## What stays true

**Limits:**
- RU-2 is NOT_OBTAINED.
- The NONE gate is called by the agent; the code does not enforce it.
- Jev and Evidence Reuse are experimental.
- R7 shows delivery only.
- The evidence reviewer is itself a model and was not calibrated.

**Neither kit has now passed every gate:**
- kit `3527fa0b` (published) passed 52/52, but RU-3 FAILED;
- kit `7016a7ec` passed RU-3 under revision 13, but its release gate is NOT_MET.
