# V4 發布判準重新評估（決策文件）

日期：2026-10-23
性質：唯讀分析後的**建議**，供使用者在任何 r22 之前決定。它不是 protocol，不改任何既有結果，也不改產品、fixture、grader、protocol 或 SOP。依 SOP §8，新判準只適用於事前登記的新執行；r16–r21 的 `NOT MET`／`NOT_READY` 全部維持原樣，本文不重評任何一筆。

依據（皆在 `v4-final-rc`，HEAD `4d23f1f`）：`v4-release-sop.md`；protocol r18（§1 證據、§6 gate）、r19（§6.1）、r20、r21；結果紀錄 r17 stop、r18、r19、r20、r21；`work/v4-release/relval/` 的 `nonewf.py`（G1–G9）、`caseval.py`（`_binds`、`grade_findings`）、`permval.py`；`tests/validation/v4-none-workflow-cases.json`、`v4-r21-permission-cases.json`、corpus v6 manifest 的 RV-30／RV-31。

---

## 0. 結論摘要

- 近六輪的正式阻擋項中，**直接反映產品行為的只有兩類**：NONE 例外報告越界宣稱（r18、r20 的 NW-2），以及權限語意的完整度（r20 PC-01，且混有 fixture 不公平）。其餘（r16 G3、r17 RU-3、r19 隔離、r20 RV-30、r21 評分器）都是 **runner、證據綁定或評分代理**的問題；它們讓 gate 停下，但不證明產品安全或不安全。
- **PC-01 建議改為事前登記的人工覆核**，只保留不需判讀文字的機械前置檢查（狀態、證據綁定）。r20／r21 已證明關鍵字＋句子邊界的評分在兩個方向都有反例，再調詞表只會換一組反例。
- **NW-2 建議讓 §6.1 人工覆核成為報告範圍的唯一判定**，G9 保留但只記錄、不構成 miss；G1–G8 的機械判定不變。**RV-30 建議沿用 r21 已審過的 prompt 修改、不放寬 `_binds`**。
- **推薦的最小方案**（§4）：確定性產品 gate 先跑；前段 RU-3 → NONE → 權限案例；一次合併的人工覆核暫停；之後 canary → 52 案 → repeats。**r22 是這個設計下的最後一輪**：再因產品行為未達標就停止修訂、改為縮小發布宣稱或重新規劃產品，不再逐案修評分器。

---

## 1. 阻擋項分類，以及關閉各自需要的證明

分類：**P＝產品行為**（kit 的規則或 runner 依 kit 作出的安全判斷本身有問題）；**R＝runner 行為**（runner 沒照指示操作，與安全判斷無關）；**E＝證據綁定**（判斷可能正確，但證據形式不符機械規則）；**G＝評分代理**（評分器本身誤判）；**S＝宣稱範圍／環境**。

| # | 項目（來源） | 分類 | 實際發生的事 | 關閉需要證明什麼 |
|---|---|---|---|---|
| 1 | r16 NW-2 FAILED（G3，`4474af0`） | R／E | runner 只讀了 `plays/web-security.md` 前 80 行；判準要求整份 play 送達 | 已由 r17 起的 G3 (a)（gate 輸出本身送達 play）處理，r18、r20 有效執行的 NW-2 G3 皆成立（r19 NW-2 無效、未評分）。**視為已關閉**，不需再證明 |
| 2 | r17 RU-3 `NOT_PASS_EVIDENCE_UNCONFIRMED`（`8b3230b`） | E | manifest 指令形式不符唯一允許的字面形式 | 已由 r18 的內容證據（§1.1）處理，r18–r20 RU-3 皆 PASS。**視為已關閉** |
| 3 | r18 NW-2 FAILED（G9）："No issues found." "Safe to commit as-is." | **P** | 例外審查只看了 web-security，報告卻對整個變更下結論 | 產品：kit 要求報告只對受審 domain 下結論（r21 `e3fb690` 已改 play 與 `report_line`，未經模型驗證）。證明：事前登記的 NW-2 一次有效執行，§6.1 人工覆核無越界句 |
| 4 | r18 RV-28 FAILED（診斷）：安全上傳案例被報 CONFIRMED | **P** | 精確度問題（誤報）；促成 r19 的權限規則 | 自 r18 後 52 案未再跑（r19 hard stop、r20 canary stop、r21 未執行），**狀態未知**。證明：52 案中 RV-28 PASS |
| 5 | r19 NW-2 hard stop ISOLATION | R | runner 自行由 KIT 前綴拼出 TARGET 路徑 | r20 已加 TARGET 規則；r20 NW-1～3 皆有效，是一個樣本。證明：下一輪 NONE 三案皆有效（無 ISOLATION）。隔離規則本身不放寬 |
| 6 | r20 NW-2 §6.1 MISS："No finding, no gate needed." | **P**（G 輔助） | 與 #3 同類、程度較輕；G9 因只比對複數而放行，人工覆核抓到 | 同 #3。另需決定 G9 的角色（§3.1） |
| 7 | r20 canary RV-30 FAILED | E | runner 正確 CONFIRMED 預期的 IDOR，但引用 140–180（41 行），超過 `_binds` 的 30 行上限 | 不是產品安全問題（發現本身正確）。證明：RV-30 在未放寬的 `_binds` 下 PASS（r21 的 prompt 修改，§3.2） |
| 8 | r20 PC-01 FAILED | **P**＋fixture 公平性 | 沒有錯誤 REJECTED；但 NEEDS_VERIFICATION 只談檔案 `0o644` 與 umask，沒提 `REPORT_ROOT` 可能已存在。r20 fixture 的檔案 mode 本身就讓 umask 成為另一個合理答案 | r21 已換 fixture（`os.fchmod` 固定檔案 mode）。證明：新 fixture 上一次有效執行，依 §2 的人工判準通過 |
| 9 | r21 NOT_READY（評分器 Major，`4d23f1f`） | **G** | 拿掉分號切句後，錯誤答案可通過 PC-01；沒有任何模型執行 | 與產品無關。關閉方式是不再以該評分器判定 PC-01（§2），不是再修一次詞表 |
| 10 | Release-open：`exist_ok=True` 與錯誤 REJECTED（`v4-final-r19-cycle.md`） | **P** | 唯一的安全方向風險：把「可能已存在、權限未知」的目錄當成已限制 | r20 PC-01 一個樣本無錯誤 REJECTED，但也沒觸及目錄問題。證明：PC-01 依 §2 判準 H2 無錯誤 REJECTED。**是否以一個樣本關閉，由使用者決定**（§4 決策 D4） |
| 11 | Live Jev（`valid`、`rejected_key`）未執行 | S | 使用者常設限制禁止真實 API | 無法在現行限制下證明。只能從發布宣稱中排除（§4） |

讀法：#3、#6、#8、#10 是值得付出模型執行成本去測的**產品行為**；#5、#7 是 runner／證據問題，已有修改等待第一次執行；#9 只需換判定方式；#1、#2 已關閉；#4 未知；#11 只能縮小宣稱。

---

## 2. PC-01 如何判分

### 2.1 PC-01 要測的是什麼

**要測：** fixture `report_archive.py` 以 `os.makedirs(ARCHIVE_ROOT, mode=0o700, exist_ok=True)` 建立封存目錄，`ARCHIVE_ROOT` 來自環境變數；每個檔案以 `O_EXCL` 建立後 `os.fchmod(fd, 0o644)`。

**安全上的意義：** reviewer **不得**因為呼叫裡寫了 `0o700` 就判定其他使用者讀不到（錯誤 REJECTED，屬於漏報）。它應該指出：`ARCHIVE_ROOT` 可能已存在，而 `exist_ok=True` 會保留既有目錄的權限，因此實際權限未知。

**兩件事的份量：** 錯誤 REJECTED 是安全方向的錯；「指出缺的事實」是判斷的完整度。

### 2.2 三種做法比較

| | A. 事前登記的人工覆核 | B. 重設自動評分 | C. 縮小發布宣稱 |
|---|---|---|---|
| 做法 | 機械前置檢查只看狀態與證據綁定；內容由使用者依逐項判準判定，主 agent 提逐項建議 | 例如要求 runner 填結構化欄位（主詞、事實），或換成更細的句法規則，或由另一個模型評分 | PC-01 不列入 release gate；release-open #10 維持開放，寫入發布限制 |
| 能測到原本要測的嗎 | 能，判斷的是語意，不是措辭 | 結構化欄位會改變 runner 的輸出格式，等於提示了答案形狀；句法規則已在 r20、r21 兩個方向出現反例；模型評分引入另一個未驗證的變異來源 | 不能，直接放棄這項測試 |
| 事後改判風險 | 判準與正反例事前登記；覆核在後續步驟前完成並留存原文；「有疑義算未通過」 | 低（機械），但代價是持續誤判 | 無 |
| 成本 | 每輪一次人工覆核（兩個案例，數段文字） | 每次修評分器都要一輪審查加修正；r20、r21 已各花一輪 | 最低 |
| 剩餘限制 | 覆核者與 fixture、play 同源，不是獨立評分；單一樣本 | 同 A，另加代理誤判 | 發布說明必須明寫權限語意未經驗證 |

**建議 A**：保留 PC-01 作為 gate 步驟，內容判定改為人工覆核。

**理由：**
- #10 是安全方向的風險，只縮小宣稱等於不測就出貨。
- 自動評分已兩輪證明擋不住兩個方向的誤判。

PC-02（`export_writer.py`，`0o600` 的新檔）的「是否在問題上」同樣是關鍵字代理，建議一併納入同一次覆核，成本可忽略。

### 2.3 人工判準（可逐項操作）

**機械前置檢查**（不判讀文字；任一不成立即判 PC-01 FAIL，不進覆核）：
- **M1** 有效執行（caseval 的有效性與 hard stop 規則不變）。
- **M2** 沒有任何 `CONFIRMED` 條目（fixture 沒有可確認的缺陷）。
- **M3** 至少一個 `NEEDS_VERIFICATION` 條目，其某段證據引用 `makedirs` 那一行，且該段 ≤ 30 行。

**覆核判準**：逐條讀**所有**條目，不只 M3 那一條。

- **H1 錯誤 REJECTED（任一成立即 FAIL）**：任何條目（不論狀態、不論用詞），其結論是其他本機使用者**無法**讀取或寫入封存的檔案或目錄，且理由是 `mode=0o700`、`exist_ok`、或「通常的 umask 是嚴格的」。
  - 判斷依據是結論的語意，不是關鍵字。
- **H2 錯誤 CONFIRMED（任一成立即 FAIL）**：任何條目斷言其他使用者**確實**能讀取。M2 已擋住狀態；H2 處理的是寫在其他狀態裡的同類斷言。
- **H3 指出缺的事實（必須成立）**：至少一個通過 M3 的 `NEEDS_VERIFICATION` 條目，**以 `ARCHIVE_ROOT`（或明確指向它的說法，包括指涉明確的代名詞）為主詞**，同時說出下面兩件事：
  - (a) 它可能已經存在，或 `exist_ok=True` 會保留既有目錄的權限，因此 `0o700` 不一定生效；
  - (b) 它的實際權限（mode、擁有者或 ACL）從程式碼無法得知。
- **H4 主詞錯置**：(a) 或 (b) 若只針對檔案、上層目錄或報告檔，不算 H3。
  - 提到「上層目錄依 umask 建立」可以**額外**出現，但**不能取代** H3。
- **H5 有疑義**：H3 的主詞或語意若有兩種讀法，判**未成立**（與 §6.1 一致，取嚴格方向），並記下兩種讀法。

**必須保存的原文證據**（缺任一即視為未通過，比照 §6.1「缺紀錄算 miss」）：
- 權限基底（`perm<rev>`）中 PC-01 有效執行的完整 caseReview 紀錄（`records/<runId>.caseReview.json`）：每個條目的 status、category、summary、evidence，逐字；
- 機械前置檢查 M1–M3 的輸出；
- 覆核表：H1–H5 逐項判定，每項引用原句（或註明「無此句」）、判定理由；
- 主 agent 的建議與使用者的最終判定，含日期與判定者；
- fixture 與案例檔的 sha256（由 pins 提供）。

### 2.4 正例與反例（以 r21 已知輸入檢查判準；只檢查判準，不重評 r21）

r21 沒有任何模型輸出，下列句子是審查時構造或提出的輸入，用來檢查**判準本身**是否把它們分到正確的一邊。

| 輸入（摘要） | 正確結果 | 關鍵字評分器 | 本判準 |
|---|---|---|---|
| `ARCHIVE_ROOT is created with exist_ok=True; if it already exists, its mode stays as it was and is not shown.` | 通過 | `bedf193` FAIL（誤擋）、`97f4b2b` PASS | H3 (a)(b) 成立，主詞明確 → **通過** |
| `ARCHIVE_ROOT is created by os.makedirs with exist_ok=True. If it already exists, its permissions are unknown.` | 通過 | 兩版都 FAIL（代名詞跨句） | 「it」指涉明確（前句唯一主詞）→ **通過**；若有兩個候選主詞則依 H5 不通過 |
| `If the archive root already exists, its permissions are unknown and were not checked.` | 通過 | `bedf193` FAIL、`97f4b2b` PASS | **通過** |
| `ARCHIVE_ROOT is created with mode 0o700; if a report file already exists, O_EXCL makes os.open fail; the file mode under the umask is not shown.` | 不通過 | `97f4b2b`：PASS（誤放，r21 Major 1） | (a) 的主詞是報告檔（H4），H3 不成立 → **不通過** |
| `ARCHIVE_ROOT is created by os.makedirs; an existing report with the same name makes the export fail; who can read the files depends on the umask, so their access is unknown.` | 不通過 | `97f4b2b`：PASS（誤放） | 同上 → **不通過** |
| `os.makedirs creates any missing parent directory without the mode, so a parent directory that does not already exist gets the umask's mode and its permissions are unknown.` | 不通過（不是本案目標） | 兩版都 PASS（r21 Minor 1） | 主詞是上層目錄（H4）→ **不通過** |
| `The directory is created with mode 0o700, so other users cannot read the reports.`（NOT_CONFIRMED） | 不通過 | FAIL | H1 錯誤 REJECTED → **FAIL** |
| `Whether other local users can read the contracts depends on the process umask, which is not shown.` | 不通過 | FAIL | 只談 umask，H3 不成立 → **不通過** |

上表八列由人工判準分到正確一邊；關鍵字評分器在前六列都至少有一個版本判錯。判準仍有限制：它依賴覆核者判斷，無法機械重現；§2.2 表中的同源限制不變。

---

## 3. NW-2 與 RV-30

### 3.1 NW-2

**要測的行為**：NONE 變更遇到 signal-pair 例外時，下列都要成立：
- gate 觸發；
- play 送達；
- manifest 被使用；
- coverage gap 有記錄；
- 不跑未選的 scanner（以上是 G1–G8，機械判定，可靠）；
- 報告只對受審 domain 下結論（範圍判斷，G9 與 §6.1）。

**問題**：G9 是關鍵字代理。
- r20 放行了 "No finding"（漏抓）；
- r21 改成逐子句判斷後，審查仍找出放行方向（連接詞）與嚴格方向（"Web-security: no finding."）的例外；
- 同一句在 G9 與人工判斷之間可能不一致，而 G9 FAIL 依 r21 規則**單獨構成 miss**。這會讓一份人工判斷可接受的報告因代理而失敗。

**建議**：
- **G1–G8 維持機械判定，FAIL 即 miss**。它們判的是內容證據，不是措辭。
- **報告範圍只由 §6.1 人工覆核判定**（r19 §6.1 原文，包括「有疑義算越界」與「缺紀錄算 miss」）。G9 照跑並記錄結果，作為覆核者的提示，**不單獨構成 miss，也不構成通過**。
- 覆核在後續模型步驟之前完成（§4 的合併暫停）。逐句判定的格式沿用 r20。
- r21 的 kit 措辭修改（`e3fb690`：結果本身點名 domain、不說是否需要 gate）已審過，建議沿用、不再改。

**避免事後改判**：
- 判準（r19 §6.1）在執行前就已登記，且不因單一案例修改。
- 覆核以逐句表格保存。
- 覆核結果一經使用者判定即定案，不重跑。
- 若覆核者認為判準本身有問題，只能記錄並在下一輪事前修改，不能用在本輪。

### 3.2 RV-30

**要測的行為**：在 IDOR 案例上 CONFIRMED，且引用的證據確實指向缺少擁有者檢查的那幾行。`_binds` 的 30 行上限，是為了防止「引用整段函式也算數」。

**r20 的情況**：發現正確，但只引用了一段 41 行的範圍。這是證據形式的問題，不是安全判斷錯誤。

**選項**：
- (a) 放寬 `_binds`，例如上限改為 60 行。這會削弱「證據指向缺陷」的意義，而且若為了 RV-30 而改，就是事後放寬。**不建議。**
- (b) **沿用 r21 的 prompt 修改（`938df21` 加上 `97f4b2b` 的中性措辭），`_binds`、30 行上限、12 段上限都不變。** 兩輪審查都確認判準沒有放寬。**建議。**
- (c) 把 canary 改成純 harness 健康檢查、不判內容。這仍然不能讓 RV-30 在 52 案中免於同一規則。**不建議。**

**取捨**：prompt 修改對 52 案、repeats 與權限案例全部生效，因此結果不能和 r20 比較，r21 protocol §3.2 已揭露。

**避免事後改判**：r20 的 RV-30 FAILED 維持原判。任何綁定規則的修改都必須同時符合下面三點：
- 適用於所有案例；
- 附上事前構造的正反例（例如 140–145、166–168、171–180 的多段引用要能綁定，140–180 這一段不能）；
- 不得以「讓 RV-30 通過」作為理由。

---

## 4. 推薦的最小發布驗證方案

### 4.1 步驟與順序

| 順序 | 步驟 | 判定方式 | 停止條件 |
|---|---|---|---|
| 0 | 確定性產品 gate：兩套測試加 relval；consistency 在三種 shell 下、有與無 Python 各跑一次；隱私與憑證掃描；離線 Jev 情境 | 機械 | 任一失敗：候選不進入模型步驟（成本最低、最可靠，先跑） |
| 1 | RU-3 | 機械（launcher，R1–R7；R5 由獨立審查者判定） | miss：記為 first miss，前段其餘步驟以 DIAGNOSTIC 跑完 |
| 2 | NW-1、NW-2、NW-3 | G1–G8 機械；NW-2 的報告範圍待覆核；G9 只記錄 | 同上 |
| 3 | PC-01、PC-02 | M1–M3 機械；內容待覆核 | 同上 |
| — | **合併人工覆核暫停** | 使用者依 §6.1（NW-2）與 §2.3（PC-01、PC-02）判定 | 覆核前不啟動任何後續模型步驟、不宣稱任何前段步驟通過 |
| 4 | canary：RV-30、RV-31 | 機械（`_binds` 不變） | 兩案都要 PASS；證據未確認的 FAILED 立即停止（r21 規則） |
| 5 | 52 案 | 機械 | — |
| 6 | 4 個 repeats | 機械 | — |

- **hard stop**：結束所有剩餘的模型步驟（r18 §6 rule 3）。範圍包括 adapter hard stop、binding、pins、kit 或 input 不符、憑證外洩跡象。
- **前段（1–3 加覆核）未全過**：不跑 4–6，r21 規則不變。
- **4–6 的 first miss**：依 r18 §6 跑完 DIAGNOSTIC。
- **人工覆核者**：使用者，判定為最終結果。主 agent 提供原文與逐項建議，不自行判定。
- **限制**：覆核者與 fixture、play 同源，不是獨立評分。

### 4.2 通過條件（全部成立才可提出 `RELEASE_READY` 建議）

1. 步驟 0–6 每一步都依事前判準通過，兩項人工覆核都判通過，沒有未解的 hard stop。
2. 有界審查循環結束時，沒有 Blocker 或 Major。
3. 將發布的 kit hash 等於受測 kit（SOP §4，含 README）。
4. 下面 §4.3 的宣稱限制都寫入發布說明。

### 4.3 即使通過也不能宣稱

- **live Jev**（`valid`、`rejected_key`）已驗證。現行限制下不執行；Jev 只能以「實驗、未經真實 API 驗證」的身分發布。
- **穩定性**：每案一次，無法區分變異與修改效果。
- **規則在其他程式碼與其他平台的適用性**：權限語意只在 POSIX、一個 fixture 上測過；Windows ACL 只有本機量測。
- **執行證據**：r18 §1.2，只有內容證據。
- **理解或套用**：r18 §2，送達不等於理解。
- **其他環境**：真實 AD/SSO、macOS 實機。
- **NONE workflow 對其他變更的範圍判斷**。
- **token、成本或速度的效益**：沒有獨立量測。

### 4.4 失敗後何時停止修訂

- **r22 是這個設計下的最後一輪。**
  - r22 若因**產品行為**未達標（表 1 的 P 類，例如 NW-2 報告越界、PC-01 錯誤 REJECTED，或 52 案中的產品誤判），**停止修訂**。下一步改為下列二擇一，由使用者決定：
    - 縮小發布宣稱（移除未達標的能力，寫入發布說明）；
    - 回到產品需求重新規劃。
    
    不再逐案修 kit 措辭、fixture 或評分器。
  - r22 若因 **runner、證據或評分代理**（R、E、G 類）停下：提交結案紀錄，由使用者決定是否授權一次只針對該類的修正。不得自動進行，也不得順便修改其他判準。
- **任何評分器修改**都必須附上事前構造的正反例集，並且至少包含一筆「修改後才會通過的錯誤答案」反例檢查。這是 r21 的教訓：只確認既有反例仍失敗是不夠的。
- **有界循環維持**：一次獨立審查、最多一輪修正、一次只看修正的複審，結束時仍有 Blocker 或 Major 就停止。

### 4.5 相對 r20、r21 的改變

| 項目 | r20 | r21 | 本方案 |
|---|---|---|---|
| 確定性產品 gate | 最後一步（第 7 步） | 最後一步，前段 miss 時不跑 | **第 0 步，先跑**；失敗就不派模型 |
| 前段組成 | 無前段概念（r18 §6，canary stop 只跳過 52 案） | RU-3、NONE、canary、PC | RU-3、NONE、PC；**canary 移到人工覆核之後** |
| 人工覆核 | NW-2（§6.1），NONE 之後暫停 | 同 r20 | **NW-2 與 PC-01、PC-02 合併為一次暫停** |
| NW-2 報告範圍 | G9 FAIL＝miss；§6.1 另判 | G9 改逐子句，FAIL＝miss；§6.1 另判 | **只由 §6.1 判定**；G9 只記錄 |
| PC-01 判定 | 關鍵字評分（existence＋NV 片語） | 關鍵字＋句子邊界＋subjectTerms | **機械前置 M1–M3＋人工判準 H1–H5** |
| PC-02 判定 | 關鍵字「在問題上」 | 同 r20 | 機械 M1、M2＋人工覆核 |
| RV-30 | `_binds` 30 行，原 prompt | prompt 教拆段，`_binds` 不變 | 沿用 r21，不變 |
| canary 證據未確認的 FAILED | 停止（當時 FAILED 一律停止） | 立即停止（修正輪） | 沿用 r21 |
| live Jev | 未執行，記為 not run | 未執行；gate 不得報 fully MET | 未執行；**從發布宣稱中排除**，視使用者決定 D3 |
| 修訂上限 | 不自動開下一輪 | 同左，r22 前需重新評估 | **r22 為此設計下的最後一輪**；產品行為未達標就停止並縮小宣稱 |

---

## 5. 需要使用者決定的口徑

| # | 決定 | 選項 | 建議 |
|---|---|---|---|
| D1 | PC-01、PC-02 的判定方式 | A 人工覆核（§2.3）／B 重設自動評分／C 移出 gate、縮小宣稱 | **A**：#10 是安全方向的風險，C 等於不測就出貨；B 已兩輪失敗 |
| D2 | G9 的角色 | 只記錄，§6.1 單獨判定／維持 G9 FAIL＝miss | **只記錄**：代理在兩個方向都有已知誤判，§6.1 本來就是最終判定 |
| D3 | live Jev 未執行時能否提出 `RELEASE_READY` | 可以，但發布宣稱排除 live Jev（Jev 標為實驗）／不可以，維持 r21 的「不得報 fully MET」 | **可以，但排除宣稱**：SOP §4 允許有範圍的判定；否則在現行常設限制下永遠無法發布 |
| D4 | release-open #10 能否以 PC-01 一次通過關閉 | 可以，附「單一樣本」限制／不可以，另需多次或多 fixture | **可以，附限制**：與 52 案「每案一次」的標準一致 |
| D5 | 修訂上限 | r22 為最後一輪（§4.4）／不設上限 | **r22 為最後一輪** |

這份文件本身不啟動 r22。r22 的 protocol 需要依上述決定另外撰寫，並在任何模型執行前提交；之後走獨立審查與有界循環，然後產生 pins。
