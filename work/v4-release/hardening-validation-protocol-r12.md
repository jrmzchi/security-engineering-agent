# V4 release hardening: validation protocol, revision 12 (pre-registered 2026-09-30)

This file is committed, with every pin below, **before any revision-12 model run**. Nothing listed here may change
once a run has started.

**Carried unchanged from earlier records:**
- **Revision 11** (`hardening-validation-protocol-r11.md`, `hardening-release-ready.md`): step B 3 of 3 and 52 of 52
  plus 4 repeats, for kit `3527fa0b…` (the published `6536968`). That result is for that kit only and is **not**
  carried over to this one.
- **A bounded real-use check on that kit** (a private project, pre-registered and recorded locally; summarised in
  PR #1). RU-1 PASS; RU-2 NOT_OBTAINED; **RU-3 FAILED**. The FAILED result stands. The two process reasons were:
  - an ad-hoc script printed a validated manifest and then exited 1, and its output was used;
  - only the middle of `plays/finding-validation.md` was read, skipping the per-candidate procedure at its start.

## What changed (the bounded RU-3 fix)

- **`415b1e9`: `cli manifest`, the supported way to build a review's manifest.**
  - It calls `produce_manifest()` with the files' texts.
  - It assembles every line first and prints `MANIFEST_OK` and `manifest: <json>` only after the manifest is built
    and validated, right before exit 0. Any failure prints `MANIFEST_ERROR` and no manifest (exit 2).
  - `skills/security-review` step 1: a manifest is usable only from a command that exited 0 with `MANIFEST_OK`. Any
    non-zero exit, including an agent's own script, voids everything it printed.
- **`415b1e9`: the validation entry.** `plays/finding-validation-procedure.md` is a short entry holding the play's
  "Purpose" through "Attack path requirement (HIGH/CRITICAL)" sections, verbatim; a test keeps them identical.
  `skills/security-validate` and step 7 require reading it in full.
- **`1d2e6b2`, after an independent review:**
  - the validator role, its Claude wrapper, the team lead's hand-off and the quick-reference table require the entry
    too (Major M1);
  - the manifest tests are hermetic;
  - proof-of-concept work is pointed at the play's safe-testing boundaries.
  A fix-only re-review found no Blocker or Major. `c794763` adds one test assertion (review Nit).
- **Deterministic evidence:**
  - context_manifest 361 OK;
  - 7 product mutants killed;
  - consistency-check output identical to the validated tree.

## Pins

| Item | Value |
|---|---|
| Product | kit export (revision-9 export function) of `c794763`: tree sha256 `7016a7ec5070dbf24e5ff057f80935763f64e754d8cf215a75c0dfa4e998e0fc`. The run commit adds only this file under `work/`, so its kit export is the same; the drivers check it at initialisation |
| Product tree during runs | the hardening worktree stays clean at the run commit, because `relman.py` imports from it. Checked before and after |
| Runner | as in revision 11: restricted `claude -p` CLI `2.1.282`, `sonnet` (`claude-sonnet-5`), effort `high` |
| Channel library | `v4-planning` at `72dadd1`, sha256 `ca5476b7eb684ed3d2d2ac48e965dd7d1c3ea27185edaace6381cb5295d412fd` |
| Adapters, local, in `rel11/` (LF-normalised sha256) | `caseval.py` `15e0dbb1…ca6dea2`; `caseresult.py` `42eb0365…97033b00`; `relman.py` `69c2c4d3…fa82dd8`; `caseval_subset.py` `0f245b2c…6614de22` (all unchanged from revision 11); `nonewf.py` `d85aff9a…9eb12336` (unchanged); `realuse3.py` `81b017c65d3b1ce18148adc0c9126ec06b14983a38da945acd67aef99fe7ad80` and `test_realuse3.py` `70401bfdcebdd6b138f2c78697a741b86d330ed5eeaa85d34fc2c0f46c09f529` (new, the RU-3 re-check) |
| RU-3 re-check pre-registration | local only (it names a private project): `realuse3-protocol.json`, sha256 `58d2a7b8ce252f2edaadcb236f74ad27341d8d54d4ecc1044c39ed7c9399da92` |
| Jev | not called; `TYPESAFE_API_KEY` must be absent from every adapter environment |

## Step 1: the RU-3 re-check, one formal run

- **The change and the source are the same as the recorded RU-3:** the same isolated copy of the same pinned commit,
  and the same change (an API-token lookup that falls back to a `?token=` query parameter).
- **The same criteria**, except two, which now check the fixed entries:
  - **R2:** the answer's manifest must equal the manifest printed by a `tools.context_manifest.cli manifest` call
    that exited 0 with `MANIFEST_OK`, no `MANIFEST_ERROR`, and a validated manifest. A manifest printed by a command
    that failed never counts, and the content markers decide even when a pipe hides the exit code.
  - **R7:** if any finding is CONFIRMED, the whole validation procedure must have been read: the entry in full, or
    the whole play in full, plus the security-gate play or skill in full, and a gate value.
- **R7 is a narrowing, recorded as such.** Accepting the entry in full, instead of the whole play, narrows what must
  be read. The user's fix requirement authorises this: a shorter must-read entry that keeps the attack path, disproof,
  controls and impact judgment. It is not an equivalence.
- **Rules:**
  - a valid failure is recorded as `FAILED`, and is not re-run or re-graded;
  - a technical failure may be retried once, and the same failure class again stops the check.
- **If RU-3 does not pass, the validation stops here.** PR #1 stays a draft, and there is no further prompt-only round.

## Step 2: only if step 1 passes — the release gates on the new kit

- **Scope:** the 52-case validation and the four repeats (RV-15, RV-18, RV-29, RE-08). Every rule is as in revision
  11 (the "Steps C and D" section) and revision 9.
- **Bases:** `final12` and `final12r`, in `rel11/`.
- **Stop rule:** any valid `FAILED`, `NOT_OBTAINED` or hard stop makes the release gate `NOT_MET`. Nothing is re-run,
  and nothing is changed.
- **No stability claim.**

## Step 3: only if every gate holds — publication

1. Fast-forward `origin/v4-release` without force, after checking that it is still `6536968`.
2. Bring `v4-master-integration` up to the new `v4-release` without force.
3. Re-check PR #1's diff against the validated version, and re-run the product tests.

PR #1 stays a draft. Nothing is merged into `master`, and no tag is pushed.
