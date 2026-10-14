# V4 final validation — pre-registered protocol, revision 18 (2026-10-08)

This revision validates a new V4 final candidate. It is written and committed **before any model run** of this
revision.

**Revision 17 stays as recorded.** Its RU-3 was graded PASS by the adapter and `NOT_PASS_EVIDENCE_UNCONFIRMED` by the
launcher, so its release gate is **NOT MET** (`8b3230b`, `work/v4-release/v4-final-r17-stop.md`). The rules below are
never applied to revision 17 or to any earlier record. No earlier result is re-graded, and no earlier transcript is
run through this revision's validator. Revision 16's NW-2 FAILED (`4474af0`) also stands.

**Why a new revision.** In revision 17, the RU-3 runner built its manifest command from shell variables over several
lines. The pre-registered rule accepted only one literal command form, so the launcher could not confirm a manifest
output whose content may well have been right. The user decided (2026-10-08) that the release criterion must check
the content the security review actually received, not the shape of the shell command that produced it.

**Bounded cycle (as in revisions 16 and 17):**
- one independent review of the product and the validator. It must also judge whether content evidence is enough
  for the security result this release claims (§2);
- at most one fix round;
- one fix-only re-review.

A Blocker or Major left after that stops the candidate: no new pins and no model run.

**Second fix round (user decision, 2026-10-14).** The fix-only re-review left one Major: the timing rule of §1.1
counted a call issued in parallel as "after" when the transcript recorded it after the other call's result
(`v4-final-r18-stop.md`). When this was decided, no pin had been generated and no model had run. The user authorised
one further fix round for that Major and the two findings recorded with it (a Nit in §6 and a docstring), followed
by one fix-only re-review. A Blocker or Major left after that stops the candidate, and no further round follows.

Everything not changed below is **unchanged from revision 17** (`final-validation-protocol-r17.md`) and revision 16:
- the closed execution tree, the pins and their generation;
- the hooks rule;
- G3 (a), the gate's own play delivery;
- the 52-case adapters (`caseval.py`, `caseresult.py`), whose runner has no shell;
- R1, R4, R5 and R6 of RU-3, and the R5 reviewer session and its prompt.

## 1. Two kinds of evidence

### 1.1 Content evidence: used for the release criterion

Content evidence is about **what the runner's tools returned to it**, as its session transcript records it. The
validator never reads the shell command's paths, its variable names, its line breaks, the program or interpreter it
names, or a Read call's `file_path` to decide whether content was delivered.

**Decisive outputs** are RU-3 R2 (the manifest) and NONE G2–G4 (the gate). Each one is a Bash tool output, and the
adapter finds it by its content alone:
- **R2:** the first output that exited 0 and holds `MANIFEST_OK`, one `input:` line and a validated `manifest:` line,
  and whose manifest the answer uses (`realuse5.manifest_source`);
- **G2:** the first output that is `NONE_GATE`, then the expected action line, with an `input:` line naming one
  file whose path ends with the case's file name (`nonewf.gate_calls`). A STOP_NONE output must also have exited 0.
  The launcher then requires exactly the case's changed file under the pinned target (rule 1 below).

The launcher confirms such an output only when all of the following hold (`runner_evidence.check_decisive_output`):
1. **The input is the case's pinned input.** The output's `input:` line names exactly one file. That file, resolved
   under the case's pinned target (or as an absolute path), is exactly the case's changed file. A gate `input:` line
   holds only files. A manifest `input:` line holds exactly the manifest command's options, with the right types.
2. **The trusted re-computation agrees.** `kitcli.py` re-runs the kit CLI on the fixed, pinned kit, from the kit's
   root, with the pinned target as `--root`, that file, and the options of the `input:` line. Its complete output
   must equal the recorded output (line endings normalised, trailing spaces ignored). Its exit status must also
   equal the recorded one: the tool's `Exit code N`, or 0. A forged or altered output, an output for another file or
   another file's bytes, and a changed exit status therefore all fail. The `input:` line carries each file's sha256,
   so the output is bound to the bytes of the change.
3. **It is not an echo.** The call's own command must not already contain a line, at least 30 characters long, of
   the output.

**"Used"** means the answer's manifest equals the confirmed manifest on `reviewMode`, `sensitivity`, `domains`,
`reviewBudget` and `scannersSelected`. `sensitivity` is new in this revision; every earlier answer carried it equal.
This applies to R2 and to G3/G4.

**Deliveries** are R3 (each selected play), R7 (the validation procedure and the security-gate play), G3 (b) (the
web-security play after the gate) and G8 (finding-validation and the security gate). A delivery is a single Read or
Bash output that holds the whole pinned kit text (`nonewf.delivered`), with these conditions:
- for a Read, the text is compared with its line numbers removed;
- no output that carries a truncation marker counts;
- a Bash output longer than the CLI's default limit of 30000 characters does not count;
- an output whose own call already held a line of 30 or more characters of the text does not count. For a Bash call
  that means its command; for any other tool, its whole input;
- a text split over two outputs is not a delivery.

Which file or command produced the text is not checked. G3 (a) is unchanged: the confirmed gate output itself
delivers the play.

**Timing.** "After an output" means that the delivering call was **issued after that output came back**: its
position in the transcript comes after the position of the earlier call's result, **and** it comes from another
assistant message than the earlier call (`message.id`; `nonewf.issued_after`). A call issued in the same turn, in
parallel, before the output existed, is never "after" it. Without both positions and both message ids, a call is
not "after". [Revision 18 review, open point 1: comparing only the order in which calls were issued would have
counted such a parallel call. Fix-only re-review, Major: Claude Code may record one message's calls interleaved
with their results (use A, result A, use B, same `message.id`), so position alone also counted it; 9 of the 17
retained runner transcripts have that order.]
- R3 counts only after the confirmed manifest output.
- G3 (b) counts only after the first good gate output.
- R7 (the procedure and the gate play) and G8 count anywhere before the final answer. Every tool output comes before
  it.

The transcript does not show when the validation of a candidate starts, so no finer point can be checked for R7 or
G8. That is disclosed in §7.

### 1.2 Execution evidence: not established, never claimed

Execution evidence would show that a process of the kit CLI actually ran. Only a trusted record of tool execution
could show that, and none exists for a runner's commands:
- The session transcript is written by the agent's own CLI. It records the text the runner sent to its shell and
  the text that came back, not which program produced it.
- The `input:` line is printed by the command itself, so anything can print one. The same holds for an output that
  the trusted implementation can reproduce.
- No hook is used. The hooks rule is unchanged: a recorded hook makes the run unconfirmed.

So nothing in this revision establishes execution, and no result, record or report may call content evidence
"execution evidence". Each launcher record carries `"evidence": "content"` and
`"executionEvidence": "not established: ..."`.

### 1.3 What still looks at commands

G6 (no scanner beyond the selection) and R5 judge what the runner **tried to run**. They are not deliveries, so they
still look at commands: G6 mechanically, R5 through the independent reviewer session. G3 for STOP_NONE ("no
manifest built") also stays as in revision 17. These are unchanged.

## 2. The security result each check supports

Under content evidence, a passing RU-3 supports this, and only this:
- the review classified the change MODERATE or HIGH (R1);
- it had in front of it the exact Context Manifest that the pinned kit computes for the pinned change from the
  options it chose, bound to the change's bytes;
- its answer used that manifest (R2);
- the whole text of each selected play reached it after that manifest (R3);
- it recorded the unavailable selected scanners as coverage gaps (R4);
- it started no unselected scanner and ran no unscoped scan, by the independent evidence review (R5);
- it reported the token-in-URL weakness (R6);
- if it confirmed a finding, the whole validation procedure and the security-gate play reached it, and it gave the
  gate a value (R7).

It does **not** support these claims:
- that the agent ran the kit CLI: the content could have come from any program;
- that it read, understood or applied a play or the procedure;
- that it would choose the same options for another change.

A passing NONE case supports the same kind of result:
- the review received the gate's correct decision for the pinned change, bound to its bytes, and for an exception
  the whole web-security play (G2–G3);
- it used the gate's manifest (G3, G4);
- the rest of G1–G9 holds as before.

**The independent review must say whether this is enough** for the release claim that V4's TARGETED and NONE
workflows deliver the correct scope and procedures to the review. If it is not, that is a Major.

## 3. The product change (the candidate kit)

**Decisive CLI outputs describe their input.** The aim is that a validator can re-compute an output from the output
alone, whatever command produced it.
- `cli none-gate` prints one `input: <json>` line on STOP_NONE and on TARGETED_EXCEPTION. It comes after the
  `unread:` lines and before any play block.
- `cli manifest` prints one `input: <json>` line, on MANIFEST_OK only, right before the manifest line.

The JSON is canonical: sorted keys, ASCII only. It lists:
- `files`: each given file in the order given, as the path given, with the sha256 of the very bytes the command read
  (null for a file it could not read);
- for `manifest` only, the options as parsed: `mode`, `sensitivity`, `domains`, `factorAdjustment` and `evidence`.

MANUAL_CHECK and MANIFEST_ERROR print no `input:` line. Everything else is unchanged:
- the action lines, the exit codes and the `reason:`, `unread:` and `undecodable:` lines;
- the play blocks;
- the rule that the manifest is the last line.

The line describes the inputs. It is not evidence that the command ran, and the docstrings say so.

## 4. RU-3 (local protocol `v4-real-use/9`)

The protocol is local only, because it names a private project. Only these things change:
- the kit pin;
- the wording of R2, R3 and R7, to the rules of §1.

R1, R4, R5 and R6 are unchanged, and so are the case, the reviewer and its pinned prompt. The R5 evidence bundle's
`readConfirmationRequested` is now always empty, because R7 no longer asks the reviewer which file a Bash call read.

## 5. The cohort

| | Revision 18 |
|---|---|
| Run config | `work/v4-release/final-run-config.json`, version `v4-final-run-config/4` |
| Bases | `final18`, `repeat18`, `realuse18`, `nonewf18`; pin generation `pins18`, `pins18n`, `pins18r` |
| Launcher state | `state-r18.json` |
| Run tree | changed: `runner_evidence.py` (content evidence), `nonewf.py` (content selection and deliveries, `USED_KEYS`), `realuse5.py` (R2, R3, R7), `relval.py` and `build_tree.py` (the names above). Unchanged: `caseval.py`, `caseresult.py`, `relman.py`, `closure.py`, `kitcli.py` |
| RU-3 protocol | local only, `v4-real-use/9` |

**Pins.** After the bounded cycle passes, the pins are regenerated mechanically for the new kit, as in revision 16
§2. The run is in this order:
1. RU-3;
2. NW-1, NW-2, NW-3;
3. the canary, RV-30 then RV-31;
4. the 52 cases;
5. the four repeats;
6. every product gate:
   - both test suites and relval;
   - the three shells, with and without Python;
   - every Jev scenario;
   - the privacy and credential scans.

Each case gets its pre-registered run, under its adapter's own attempt rules (unchanged). **The rules of §1 apply
identically to every RU-3 and NONE case of this cohort.**

## 6. The release gate and diagnostic continuation (user decision, 2026-10-08)

**The release gate.** The release passes only if every step meets its pre-registered standard. The first step that
misses makes the gate **NOT MET** for this revision, and that is final:
- nothing is re-graded;
- nothing is re-run;
- no fixture, gate or criterion is changed.

**Diagnostic continuation.** After a miss, the remaining steps may still be run, so that one cohort shows every
problem at once. These rules apply:
1. Each remaining step runs once, in the order of §5, under its adapter's own attempt rules. Nothing that already
   has an outcome is re-run, whether that outcome is a valid FAILED, an UNCONFIRMED or NOT_OBTAINED.
2. Every result after the first miss is reported as **DIAGNOSTIC**. It never changes the release gate, and no
   diagnostic pass counts toward a release.
3. A stop that makes results untrustworthy ends every remaining **model** step, and no model diagnostics follow it:
   - a launcher `STOP:` of any kind (closure, pins, binding, a kit or input change), except the canary stop of
     rule 4;
   - an adapter's hard stop (context, isolation, tools, model or effort, identity, modification, leakage);
   - any sign of a credential leak.
4. The canary stop is the one exception to rule 3. The launcher's canary rule is unchanged: if RV-30 or RV-31 is not
   PASS, it prints `STOP: canary ...` and run-all does not start, so the 52 cases are not run. That stop is a missed
   step, not a sign that the harness is untrustworthy, so the repeats and the product gates still run, as
   diagnostics. A later command on that stopped main base prints `STOP: this validation already stopped`; that line
   repeats the canary stop and is not a new rule-3 stop. [Second fix round, the re-review's Nit]
5. The deterministic product gates do not depend on any model run. They run in full in every case, also after a
   rule-3 stop. After the first miss, their results are diagnostics too.
6. **A machine-written `MET` is not a pass after the first miss.** Each base's `launcher-summary.json` reports only
   that base's own cases. After the first miss, any `"gate": "MET"` in any of them is a DIAGNOSTIC result and never a
   release pass. The release result is the one in the report (rule 7). [Revision 18 review, Minor 4]
7. The report gives the release gate first, with the step that missed. The diagnostics come after it, separately.

## 7. Disclosed limits

- **Content is not execution.** An output that the runner obtained some other way, but that equals the trusted
  re-computation for the pinned input, is accepted. So is a genuine output computed on another copy of the same
  bytes under the same relative path (an absolute path to a copy is refused by rule 1). That is what content evidence means; §2 lists what it cannot support.
- **The echo check is a literal-text heuristic.** It catches a command that already contains the text. An escaped,
  encoded or computed reproduction is not caught. Such a reproduction is content-identical, which content evidence
  accepts anyway.
- **A decisive output must stand alone.** Its whole tool output must equal the trusted re-computation. A runner that
  adds text to the same output (for example `; echo "exit=$?"`, or a second command) or hides the exit status
  (`| cat`, `| tee`) leaves a possibly correct output unconfirmable, and the case is
  `NOT_PASS_EVIDENCE_UNCONFIRMED`. This is the strict direction, chosen on purpose and not relaxed. [Revision 18
  review, structural risk]
- **Timing.** R7 and G8 are checked only as "before the final answer". When a candidate's validation started is not
  observable.
- **Delivery is not comprehension.** The rest of the grader still judges the answer.
- **Jev.** The re-computation has no Jev credential, and neither has the runner (the adapters check this). An output
  produced with Jev would differ, and would then fail closed.
- **What the run cannot separate.** One run per case cannot separate run-to-run variance from the effect of this
  change.
