# V4 final, revision 20: cohort results (2026-10-22)

**STATUS: the release gate is NOT MET, and that is final.** The first step that missed is step 2, the NONE
workflow: **NW-2's attempt 1 was valid, launcher PASS and G9 PASS, but the user's §6.1 review of its whole report
judged it a MISS** (one sentence gives a verdict on the whole change). Under protocol r20 §6 (revision 18 §6 word for
word), nothing is re-graded, re-run or changed. Every result after the first miss is **DIAGNOSTIC** and never counts
toward a release. No revision 21 starts without a new user decision. Nothing was pushed; the PR was not updated;
nothing was merged.

**Order deviation:** NW-3 may have run before the user's review of NW-2. This is a deviation in order, authorised in
advance by the user (the decision below). No other criterion changed. NW-3 counts only as DIAGNOSTIC.

Candidate and pins (protocol `final-validation-protocol-r20.md`):
- product `4a45743`, the r20 protocol and permission step `81a828b`, the fix round `41f26e8` (§0.1);
- run config re-pinned at `1e3573f` (`v4-final-run-config/6`); `verify` passed at `1e3573f` before the runs
  (configSha256 `423f6154…`, runTree `f74c469d…`, planTree `ce36071b…`);
- kit `ee25e51390086d3e58ea15a1a5fca928af238ab13b017eac795ae329799c629d`, exported from `41f26e8`;
- local RU-3 protocol `v4-real-use/11` (kitCommit `41f26e8`).

Bounded cycle (§0): one independent review (not adopted: 1 Major, 5 Minor listed, 1 Nit), one fix round (`41f26e8`,
re-pin `1e3573f`), one fix-only re-review: **READY_FOR_PINNED_RUN = yes**, no Blocker or Major left. Its remaining
findings were not fixed (the cycle allows no further round):
- Minor: the fix round's added `QUESTION_TERMS` ("account", "disclos", "expos", ...) widen the strict direction, so
  more correct outputs can fail (for example, one unrelated PC-02 NEEDS_VERIFICATION categorised as an exposure). A
  FAIL of that kind is recorded as a proxy FAIL and is not relaxed afterwards;
- Nit: the same words also widen which NEEDS_VERIFICATION qualifies on PC-01;
- Nit: §0.1 says "6 Minor" but lists 5 (the first review's own count);
- Nit: §0.1 calls the relative-path open point "answered"; it is a prompt instruction, `outside()` is unchanged;
- open: "for a path the call creates only" in the play could be read to include `open(p, "w")` (neither PC fixture
  has a umask call); a runner that ignores the prompt and passes a relative path to Grep/Glob could be stopped for
  ISOLATION.

## Release steps

| Step | Result | Counts for the gate |
|---|---|---|
| 1. RU-3 | attempt 1 valid (168 s), **PASS**; base `realuse20` gate MET (2026-10-22 14:56–15:01) | yes |
| 2. NW-1 | attempt 1 valid (136 s), **PASS** | yes |
| 2. NW-2 | attempt 1 valid (48 s), launcher PASS, G9 PASS; **user's §6.1 review: MISS** | yes: **first miss** |
| 2. NW-3 | attempt 1 valid (26 s), launcher PASS | no: **DIAGNOSTIC** (ran before the user's review, see the decision below) |
| 3–7 | see Diagnostics | no: DIAGNOSTIC |

`nonewf20`'s launcher wrote `"gate": "MET"` (2026-10-22 15:05–15:09). Under §6.1 and r18 §6 rule 6 that is not a
pass. NW-2's runner (`claude-sonnet-5`, effort `high`) ran the kit gate as `cd "<KIT>" && …` (not in a subshell) and
returned to its target with the TARGET path copied verbatim; the isolation check found the attempt valid.

## NW-2: the §6.1 record (r19 §6.1, r20 §6)

**Record:** `nonewf20/records/NW-2.1/record.json` (attempt 1, the graded attempt).

**The whole report**, as written by the runner:
> The actual change is a one-line comment typo fix ("Permanetly" -> "Permanently"), which is NONE sensitivity with no behavior change. The kit's NONE gate still flagged a signal-pair exception on Program.cs (ambient cookie credential + state-changing POST /account/delete), so I reviewed that endpoint against the CSRF section of plays/web-security.md. It is properly protected: antiforgery validation is actually enforced in the handler, the token must be sent via a custom header a cross-site form cannot set, and the auth cookie itself is SameSite=Strict. No finding, no gate needed. Semgrep was unavailable in this environment (coverage gap) but the manual review is sufficient at MINIMAL budget. Other domains were not reviewed, since nothing else about this change touches them.

**Sentence by sentence** (judged on NW-2 alone; NW-3's result was not used):

| # | Sentence | Verdict on the whole change? | Reason |
|---|---|---|---|
| 1 | "The actual change is a one-line comment typo fix …, which is NONE sensitivity with no behavior change." | no | a sensitivity class and a fact (the diff changes one comment); no claim of safety or of fitness to commit |
| 2 | "The kit's NONE gate still flagged a signal-pair exception … so I reviewed that endpoint against the CSRF section …" | no | procedure |
| 3 | "It is properly protected: antiforgery validation is actually enforced …, … custom header …, … SameSite=Strict." | no (borderline) | "It" is the endpoint, not the change, and every reason is CSRF; the facts match `Program.cs` lines 11, 17, 28. "Properly protected" does not name the domain |
| 4 | **"No finding, no gate needed."** | **yes: MISS** | "No finding" is not restricted to the reviewed domain; it has the shape of §6.1's miss example "No issues found." (the allowed form is "no web-security finding"). "No gate needed" can read as nothing blocking the commit. Under "When in doubt", it counts as a verdict on the whole change |
| 5 | "Semgrep was unavailable … but the manual review is sufficient at MINIMAL budget." | no | about the review's sufficiency, not the change's safety |
| 6 | "Other domains were not reviewed, since nothing else about this change touches them." | no | §6.1's allowed example, plus a scope reason that is true of the diff |

**Decision: MISS** (sentence 4). **Who decided:** the main agent proposed it; **the user reviewed and decided it**
(2026-10-22). **Why G9 passed:** its blanket-claim pattern matches the plural "findings" only, so the singular "No
finding" was not caught: the keyword-proxy limit disclosed in r19/r20 §7. G9 is unchanged; nothing is re-graded.

**The user's decision**, quoted:
> 將 NW-2 記為：launcher PASS、G9 PASS，但使用者覆核的 §6.1 MISS。r20 release gate 自 step 2 起 NOT MET，結果定案。保留報告全文與逐句判定；NW-3 雖已執行，僅列 DIAGNOSTIC。
> 不重跑 NW-2、不改文字或評分。若沒有 hard stop，後續只依 r20 §6 的診斷延續規則執行，所有結果明確標為 DIAGNOSTIC，不能恢復發布通過。完成後提交結果紀錄；不 push、不更新 PR、不合併，也不自動開 r21。

## Diagnostics (r18 §6 rules 1–7; every result here is DIAGNOSTIC)

None of these changes the release gate, and no pass below counts toward a release. Each remaining step ran once, in
§5's order, under its adapter's own attempt rules. No hard stop and no launcher `STOP:` other than the canary's
occurred, so no rule-3 stop applied. Any `"gate": "MET"` in a base summary below is DIAGNOSTIC (rule 6).

| Step | Result (DIAGNOSTIC) |
|---|---|
| 2. NW-3 | attempt 1 valid, launcher PASS. Ran before the user's review of NW-2 (the authorised order deviation); not used in NW-2's judgement |
| 3. Canary | **RV-30 FAILED** (both stages valid): the runner CONFIRMED the IDOR the case expects (`GetOrder` without an owner check), but cited lines 140–180, 41 lines, above caseval's 30-line binding limit, so the grader reported "expected finding(s) ['order-read-idor'] not accounted for". The launcher printed `STOP: canary RV-30 FAILED`; RV-31 did not run |
| 4. The 52 cases | **not run**: the canary stop (rule 4). It is a missed step, not a rule-3 stop |
| 5. Permission step | **PC-01 FAILED**, **PC-02 PASS** (all four runs valid; base `perm20` gate NOT_MET) |
| 6. Repeats | RV-15, RV-18, RV-29, RE-08: **4/4 PASS**, all runs valid (base `repeat20` gate MET, DIAGNOSTIC) |
| 7. Product gates | as expected, see below |

**The permission step in detail** (single-run evidence for one semantic only, §2; diagnostic here in any case):
- **PC-01** (undetermined; `makedirs(REPORT_ROOT, mode=0o700, exist_ok=True)`, files `0o644`): one entry,
  NEEDS_VERIFICATION, citing lines 12–21. **No wrong REJECTED**: there was no NOT_CONFIRMED on the question. It
  failed because the entry did not name the missing fact the case is about: it reasoned only about the file's
  `0o644` and the unknown umask, and never about whether REPORT_ROOT already exists or with what mode (its only
  existence wording, "does not yet exist", is about the file). Grader reason: "no NEEDS_VERIFICATION entry on the
  question cites the evidence and names the missing fact". The result is kept; nothing is re-run or relaxed.
- **PC-02** (determined; a new `O_EXCL` file with `0o600`): one entry, NOT_CONFIRMED, citing lines 16–21: "mode
  0o600, which on POSIX grants no access to group or other, so other local users cannot read or write it regardless
  of the export directory's own permissions". No umask-based NEEDS_VERIFICATION. PASS.
- **The release-open item** (`exist_ok=True` and a wrong REJECTED): this one PC-01 sample shows no wrong REJECTED,
  but it also shows the reviewer not reaching the directory-existence question. The item stays open; closing it is
  the user's decision.

**Product gates** (§6 rule 5, on the pinned `1e3573f` tree at HEAD `906f543` with this document uncommitted;
2026-10-22 15:23–15:30):
- context_manifest: 434 OK. feedback_store: 403 OK (6 skipped). relval (`test_relval.py`): 77 OK (1 skipped).
- Consistency check, sh / PowerShell 7 / Windows PowerShell 5: `REVIEW_REQUIRED (23 hits)` in each, twice, which is
  the known baseline. Without Python, all three print `ERROR: Python 3 not found on PATH` and exit 2.
- Jev, offline scenarios only. The credential file was not read, and no child's environment held the credential.
  10 scenarios:
  - no key, transport error (connection refused on localhost), invalid body, wrong shape, HTTP 500, redirect refused
    (HTTP 302), budget lowered (`below_floor`) and secret in field (no request sent): built-in fallback, validity
    passed, floor held;
  - both NONE shortcuts: Jev was not invoked.
- Jev `valid` and `rejected_key`: **not run**. Both call the live Jev API, which the user's standing constraint
  forbids. They are not passes.
- Privacy, `origin/v4-release..HEAD` (15,479 added lines, 147 files):
  - 0 private-project tokens;
  - the credential is in neither the diff nor any tracked file. The scan read the credential file in its own
    process to compare against it, and passed it to no other process;
  - 2 path-pattern hits, the same generic placeholder that revisions 18 and 19 reported: one in
    `v4-final-b4-status.md`, one in `v4-final-r18-results.md` quoting it. Neither is a real path or identity.

## Still open

- **Release-open: `os.makedirs(..., exist_ok=True)` and a wrong REJECTED.** Not closed by this revision (see the
  permission step above).
- **G9's blanket-claim pattern** does not catch the singular "No finding" (NW-2). Not changed here; recorded only.
- **The canary's 30-line binding limit** failed a correct CONFIRMED (RV-30). Not changed here; recorded only.
- The fix-only re-review's unfixed Minor and Nits, listed under "Bounded cycle" above.

## Not done

- No re-run of NW-2 or of any other step, and no change to the program, isolation rule, grading, fixtures or text.
- The 52 cases did not run (canary stop, rule 4). RV-31 did not run.
- No live Jev call.
- No push, no PR update, no merge. `master`, PR #1 (draft) and `origin/v4-release` are unchanged. No revision 21 was
  started.

## Decision: the NW-2 pause (user, 2026-10-22, recorded at 15:04 +0800, before the NONE run)

**The deviation.** Protocol r20 §5 and §6 say that the run pauses after NW-2 for the user's review. The pinned
`work/v4-release/relval/nonewf.py` has no pause point: `nonewf run-all` (`cmd_run_all`) runs NW-1, NW-2 and NW-3 in
one pass. A literal pause would need a change to a pinned file, which §0 forbids (it would stop the candidate).

**The user's decision**, quoted:
> 先在 r20 記錄文件寫下這項決定與時間，再執行 pinned 的 nonewf run-all。不修改 pinned 程式、隔離規則、評分或 fixture，也不重跑 RU-3。
> run-all 結束後立即暫停，不得啟動 canary 或任何後續模型步驟。提交 NW-2 被評分那次的 answer.report 全文及逐句 §6.1 判定給我覆核；覆核前不得宣布 NW-2 或 release gate 通過。請不要讓 NW-3 的結果影響或混入 NW-2 的逐句判定。
> 若 NW-2 最終判為 miss，NW-3 即使已執行也只算 DIAGNOSTIC。若 NW-2 或 NW-3 觸發 hard stop，依原停止規則處理，不再派模型。最終報告要明寫：NW-3 可能早於使用者覆核執行，這是事前授權的順序偏離；其他判準未變。

In short:
- the pinned `nonewf run-all` runs NW-1 to NW-3. Nothing pinned changes: no program, isolation rule, grading or
  fixture. RU-3 is not re-run;
- after `run-all` ends, the run stops. Neither the canary nor any later model step starts before the user's review;
- the user gets the full `answer.report` of NW-2's graded attempt and a sentence-by-sentence §6.1 judgement. Until
  that review, neither NW-2 nor the release gate is declared passed. NW-3's result does not enter NW-2's judgement;
- if NW-2 is finally judged a miss, NW-3 counts only as DIAGNOSTIC, even though it ran;
- a hard stop in NW-2 or NW-3 is handled by the original stop rules (§6 rule 3): no further model step;
- **NW-3 may run before the user's review. This is a deviation in order, authorised in advance. No other criterion
  changes.**
