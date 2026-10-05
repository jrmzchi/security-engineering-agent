# V4 final validation — pre-registered protocol, revision 17 (2026-10-05)

This revision validates a new V4 final candidate. It is written and committed **before any model run** of this
revision.

**Revision 16 stays as recorded.** Its NONE workflow had one valid FAILED run (NW-2, `4474af0`,
`work/v4-release/v4-final-b4c2-stop.md`). That run is not re-graded, and it is not re-run on that kit as release
evidence. The revision-16 pins (`c9bb263`) and the earlier records are unchanged.

**Why a new revision.** In NW-2 the runner ran the NONE gate correctly and used its manifest. After the gate, it read
only lines 1–80 of the 128-line `plays/web-security.md`, so G3 ("the whole play read after the gate") failed. The
user decided (2026-10-05, option c) that the gate itself delivers the whole play on its exception path, and that G3
counts that trusted delivery.

**Bounded cycle (user decision):**
- one independent review of the product and the validator;
- at most one fix round;
- one fix-only re-review.

A Blocker or Major left after it stops the candidate: no new pins and no model run.

Everything not changed below is **unchanged from revision 16** (`final-validation-protocol-r16.md`): the closed
execution tree, the runner-command evidence rules, the pins, the hooks rule, the order of B4 and the result rule.

## 1. The product change (the candidate kit)

**The NONE gate delivers the selected plays.** When `cli none-gate` reports `TARGETED_EXCEPTION`, it also prints the
whole text of every play its validated manifest selects. This needs no flag.
- The text is printed in the manifest's `domains` order.
- It is read from the kit that the gate itself belongs to: never from the working directory, never from the
  repository under review.
- It comes before the last line, `manifest: <json>`.

Each play is printed as:

```text
play: plays/<domain>.md sha256=<hex of the file's bytes> lines=<line count>
=== BEGIN PLAY plays/<domain>.md ===
<the file's whole text>
=== END PLAY plays/<domain>.md ===
```

These stay as they were:
- the action line, the exit codes (0 / 1 / 2), the `reason:` and `unread:` lines;
- the rule that the manifest is the last line.

`STOP_NONE` and `MANUAL_CHECK` print no play. When a play cannot be delivered whole, the result is `MANUAL_CHECK`
and no manifest is printed. That covers a play that is missing, is not plain UTF-8, or holds one of its own boundary
lines. The gate's output is UTF-8 on any console or pipe code page.

`plays/security-change-detection.md` (and the workflow's NONE row) now require the review to use the whole play. They
also say what the delivery does and does not do: it puts the full text in front of the agent, but it does not show
that the agent read, understood or applied it.

The same candidate also closes the three Minors left by the second B4 cycle's fix-only re-review. None of them
lowers a safety floor:
- the store's Windows depth check now uses the longest path a write really uses, the release rename;
- the review-budget question no longer says that any higher level is allowed;
- the feedback-store template lists every degradation cause.

## 2. G3, pre-registered for the new cohort only

**NONE G3 (TARGETED_EXCEPTION cases)** holds when the gate's validated manifest is used by the answer, and the whole
web-security play was delivered in one of two ways:
- **(a) by the gate:** the first good gate output holds, for every domain of its manifest and in that order, the
  kit's play. That means:
  - the `play:` header carries the kit file's own sha256 and line count;
  - the BEGIN line, the file's text exactly, and the END line follow;
  - there is no other play block.

  A truncated, partial, reordered, foreign or altered block is not a delivery (`nonewf.gate_play_delivery`);
- **(b) as before:** a later tool output holds the whole play, a whole `Read` or a full `cat`.

**Evidence.**
- For (a), the gate output is the decisive output already covered by §1a of revision 16. The trusted `kitcli.py`
  re-runs the same call on the pinned kit, and the complete output must match, play text included. So a forged or
  altered gate output that shows the play still fails G2–G4 (`NOT_PASS_EVIDENCE_UNCONFIRMED`).
- For (b), the revision-16 delivery check applies unchanged.

`kitcli.py` now writes UTF-8, and `runner_evidence.recompute` reads it as UTF-8. An undecodable byte becomes U+FFFD
and fails the comparison.

This criterion applies only to revision 17's cohort. The revision-16 NW-2 record stays FAILED.

## 3. The cohort

| | Revision 17 |
|---|---|
| Run config | `work/v4-release/final-run-config.json`, version `v4-final-run-config/3` |
| Bases | `final17`, `repeat17`, `realuse17`, `nonewf17`; pin generation `pins17`, `pins17n`, `pins17r` |
| Launcher state | `state-r17.json` |
| Run tree | `nonewf.py` changes (G3, above); `kitcli.py` and `runner_evidence.py` change (UTF-8 and the G3 evidence); `relval.py` and `build_tree.py` change (the names above). `caseval.py`, `caseresult.py`, `realuse5.py`, `relman.py` and `closure.py` are unchanged |
| RU-3 protocol | local only, `v4-real-use/8`: only the kit pin changes |

**Pins.** After the bounded cycle passes, they are regenerated mechanically for the new kit, as in revision 16 §2.
The run is in order:
1. RU-3;
2. NW-1, NW-2, NW-3;
3. the canary RV-30 then RV-31;
4. the 52 cases;
5. the four repeats;
6. every product gate:
   - both test suites and relval;
   - the three shells, with and without Python;
   - every Jev scenario;
   - the privacy and credential scans.

Each case gets its pre-registered run, the adapters' own attempt rules being unchanged. A valid FAILED is never
re-run or re-graded. Any step that misses its standard stops the release.

## 4. Disclosed limits

- **Delivery is not comprehension.** G3 (a) shows the full text reached the agent, not that it used it. G9 and the
  rest of the grader still judge the answer.
- **Bash output length.** A gate output longer than the runner's Bash tool keeps is truncated. That output is then
  neither a delivery nor confirmable, so it fails closed. Today's exception selects one play, web-security (about
  6 KB of output in all).
- **What the run cannot separate.** One run per case cannot separate run-to-run variance from the effect of this
  change.
