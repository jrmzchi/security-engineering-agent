# V4 正式版發布方案紀錄

日期：2026-10-23
性質：使用者已核定的發布方案（SOP 1.2 §2 前言要求的方案紀錄）。它**不是 protocol**：具體案例、判準、順序、pins 由之後提交的 protocol 決定。它不改任何既有結果，也沒有啟動任何 cohort。

**起點：** `origin/v4-release` = `6536968`（kit `3527fa0b…`）是目前唯一已發布的 V4。PR #1（head `c377cc6`，kit `32f576b8…`）維持 draft。r22 依 D5 以 `NOT_READY`／`NOT MET` 結案。

**保留原判，不重評：** r11 kit 上的真實使用 RU-3 `FAILED`、NW-2、PC-01，以及 r12–r22 的每一筆 `NOT MET`／`NOT_READY`。

**不作為新證據：** PR #1 與任何舊 kit 的驗證結果，都不是新最終整合 tree 的證據。

## 1. 正式支援範圍（D1、Q1）

| 正式支援，並以本方案的 cohort 驗證 | 排除的發布宣稱 |
|---|---|
| V3 繼承的安全審查流程（skills、plays、references） | Codex 入口：保留安裝與使用說明，但列為**未驗證入口** |
| Context Manifest：內建 producer、validator，以及 `cli manifest` 的 exit 0 + `MANIFEST_OK` 契約 | macOS：列為**未經本次發布驗證的平台** |
| NONE gate，連同已記錄的偵測限制 | Jev：選用、實驗性；live API 未在發布驗證中執行 |
| 檔案與目錄權限判定的三分法（`plays/file-security.md`）：有證據才判 CONFIRMED／REJECTED，關鍵事實不明才判 NEEDS_VERIFICATION | Evidence Reuse：本版不提供 |
| 企業身分（AD/SSO）**審查指引** | 真實 AD/SSO 環境已驗證的宣稱 |
| 正式驗證入口：Claude Code CLI | token、成本、速度、效益、穩定性或泛化能力的宣稱 |

可使用的設計，不得敘述成已通過正式驗證。

## 2. 四個問題的處理方式

| 問題 | 處理 |
|---|---|
| RU-3 流程失敗（r11 kit） | 產品修正已在候選中（`415b1e9`、`1d2e6b2`）。cohort 用新登記的真實使用案例驗證；r22 的環境問題由驗證工具加固處理 |
| NW-2 報告越界 | 不再修改措辭。以事前登記的全文人工覆核判定；覆核完成前只能是 `REVIEW_PENDING` |
| exist_ok 權限情境 | 保留三分法並驗證（Q2 (a)）。cohort 1 若證明權限結論不可靠，維持 FAIL |
| 新 kit 缺完整 52 案 | 在最終整合 tree、新 kit hash 上執行原 corpus 52 案。這是該 tree 的新證據；但案例沿用原 corpus，不是獨立的新樣本，不據此宣稱穩定性或泛化能力（Q3） |

## 3. 評分分類與人工覆核責任（D2）

- protocol 把每一項判準分成三類：**安全行為判準**、**證據有效性條件**、**文字代理指標**。這是新 cohort 的判準變更，交由獨立審查與使用者判斷，本方案不預先宣稱它不構成放寬。
- G9 只有在事前登記的全文人工覆核承接同一風險時，才可改為只記錄；在那之前 NW-2 只能是 `REVIEW_PENDING`。
- 錯誤 `REJECTED` 的判定，覆核答案原文與理由，不只看狀態欄位。
- 證據綁定的「含首尾最多 30 行」不變。若要改，先提出同樣可核對的替代條件與負向測試，經獨立審查後才能採用。
- **人工覆核的責任：** 主 agent 附上原文與逐句建議，使用者的決定為最終判定。覆核紀錄須包含判定者與日期。

## 4. cohort 上限與終止（D3）

- 最多兩個 cohort，**不得開第三個**。
- cohort 1 只要 `NOT MET`，不論原因是產品、環境或工具，都保留原判，不自動重跑。
- cohort 2 只能在使用者另行明確核准縮小支援範圍與新 protocol 後開啟，且不能重評 cohort 1。預先列出的縮小選項只是候選，核准前不生效：
  - 取消 NONE 例外的窄報告，例外路徑一律進入一般審查；
  - 排除自動權限結論，改為要求人工判定，但不得用一律 NEEDS_VERIFICATION 隱藏已確認的問題（Q2 (b)）。
- cohort 2 仍未達標，本方案結束，V4 維持 `6536968`。
- 未解 Blocker／Major、preflight 失敗或 kit hash 不符，都停止在模型執行之前。

## 5. 工作順序

| 步驟 | 內容 | 停止條件 |
|---|---|---|
| 0 | 本紀錄與 SOP 1.2，在產品或驗證工具修改之前提交 | — |
| A | 產品與宣稱一致性：README 與公開入口的 Codex／macOS 宣稱、P2 殘留核對、宣稱測試 | 有界審查循環後仍有 Blocker／Major |
| B | 驗證工具加固：受控子行程環境、以 runner 身分實測 kit 不可寫、各層防護的獨立負向測試、評分分類；只改 run config 的格式與檢查，不產生 pin 值 | 同上 |
| 3 | 從 `origin/master` 整合成最終 tree。README 的 Release status 只寫「候選、待驗證」。依序寫 protocol、由工具產生 `/9` pins、verify | verify、preflight 或 kit hash 不符 |
| 4 | cohort 1 | first miss 即 `NOT MET`，不自動重跑 |
| 5 | 達標後依 SOP §4、§5、§6；公開推送前，隱私與憑證檢查涵蓋將推送的整段 commit 歷史 | 使用者決定是否合併 |

A 與 B 各自採用事前登記的有界循環：一次獨立審查、最多一輪修正、一次 fix-only 複審。

## 6. 剩餘限制（事先承認）

- 程式無法強制 agent 呼叫 NONE gate；這只能寫成限制。
- 自由文字的安全結論，依賴與 fixture、play 同源的覆核者，不是獨立評分。
- 模型結果是每案單次執行（repeats 除外）。
