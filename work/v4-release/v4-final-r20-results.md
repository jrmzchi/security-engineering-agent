# V4 final, revision 20: cohort results (in progress)

**STATUS: in progress. No release step after RU-3 is declared passed, and the release gate is not declared.**
Nothing was pushed.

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
| 2. NW-1, NW-2, NW-3 | pending (see the decision below) | |
| 3–7 | not started | |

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
