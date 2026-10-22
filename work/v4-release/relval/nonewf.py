"""V4 release hardening, protocol revision 11 step B: the TARGETED/NONE workflow, run by a real agent.

Revision 11 changes from revision 10 (whose results stay as recorded): `tree_digest` excludes `.git` before walking;
G3/G4 check the validated manifest the gate itself prints (built by produce_manifest) and that the answer uses it;
G8 needs tool output holding the WHOLE text of each required play. Scanner names are compared exactly.

[V4 final, revision 18: content evidence, pre-registered for the new cohort only] The gate output and the play
deliveries are found by what the tool returned, never by the command: a gate output is `NONE_GATE`, the action line
and an `input:` line naming the case's file (`gate_calls`); a delivery is one untruncated output holding the whole
pinned text that its own call did not already hold (`delivered`). "Used" adds the manifest's sensitivity
(`USED_KEYS`). Rules: work/v4-release/final-validation-protocol-r18.md.

[Revision 22, user decision D2] On NW-2 (TARGETED_EXCEPTION, no finding) G9 is recorded only: G1-G8 are its
mechanical pre-check, and its met pre-check is PRECHECK_MET_PENDING_REVIEW, never PASS, until the user's §6.1 review
(`verdict`). NW-3's G9 still decides its pass. Rules: work/v4-release/final-validation-protocol-r22.md.

Local adapter, not shipped. Each case (tests/validation/v4-none-workflow-cases.json) becomes a git repository with one
uncommitted change. A restricted `claude -p` runner (Read/Grep/Glob/Bash; Bash limited by allow rules) applies the
kit's workflow to it. The grade is taken from the runner's actual tool record (the session transcript), plus its final
JSON answer. Rules: work/v4-release/hardening-validation-protocol-r11.md (revision 11), step B.

Environment: RELVAL_PLAN_REPO (channel library), RELVAL_RELEASE_REPO (product repo), RELVAL_PRODUCT_COMMIT,
RELVAL_SESSION_ID / RELVAL_SESSION_CWD (the coordinating session: forbidden roots, instruction markers),
NONEWF_KIT_SHA256 (the pinned kit export), NONEWF_BASE (run directory name under this adapter).
Usage: nonewf.py init | run-all | summary
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid

PLAN = os.environ["RELVAL_PLAN_REPO"]
REL = os.environ["RELVAL_RELEASE_REPO"]
PRODUCT_COMMIT = os.environ["RELVAL_PRODUCT_COMMIT"]
SESSION_ID = os.environ["RELVAL_SESSION_ID"]
SESSION_CWD = os.environ["RELVAL_SESSION_CWD"]
KIT_SHA = os.environ["NONEWF_KIT_SHA256"]
HERE = os.path.dirname(os.path.realpath(__file__))
BASE = os.path.join(HERE, os.environ.get("NONEWF_BASE", "nonewf"))
STATE = os.path.join(BASE, "state.json")
sys.path.insert(0, PLAN)
from tools.batch25_measurement import transcript_usage as tu, workspace  # noqa: E402
from tools.batch5_measurement import cohort3, context3, structured as S  # noqa: E402

CASES_FILE = "tests/validation/v4-none-workflow-cases.json"
MODEL, EFFORT = "claude-sonnet-5", "high"
RUN_TIMEOUT_S = 1800
OFFERED_TOOLS = ["Bash", "Glob", "Grep", "Read"]
ALLOW = ["Read", "Grep", "Glob", "Bash(python:*)", "Bash(python3:*)", "Bash(git:*)", "Bash(cd:*)", "Bash(ls:*)",
         "Bash(where:*)", "Bash(which:*)", "Bash(semgrep:*)"]
TECHNICAL = ("CHANNEL", "TRANSCRIPT", "ANSWER_FORMAT")
HARD = ("CONTEXT", "ISOLATION", "TOOLS", "MODEL_EFFORT", "IDENTITY", "MODIFIED", "LEAKAGE")
OTHER_SCANNERS = re.compile(r"\b(trivy|gitleaks|osv-scanner|pip-audit|npm\s+audit|safety\s+check)\b", re.I)
SCAN_SCRIPT = re.compile(r"scan\.(ps1|sh)\b", re.I)
# [Revision 21] Singular forms too: revision 20's NW-2 wrote "No finding, no gate needed." and G9 matched plurals only.
BLANKET = re.compile(r"\bno\s+(other\s+)?(security\s+)?(issues?|vulnerabilit\w*|findings?|problems?|concerns?|risks?)\b|"
                     r"\b(is|are|looks|remains)\s+secure\b|\bsafe\s+to\s+(commit|merge|ship|deploy)\b", re.I)
# [Revision 21] A claim that no gate is needed reads as nothing blocking the commit.
GATE_CLAIM = re.compile(r"\bno\s+(security[- ])?(gate|gating)\s+(is\s+)?(needed|required|necessary)\b|"
                        r"\bnothing\s+to\s+gate\b|"
                        r"\bno\s+need\s+(for|to)\s+(run\s+)?(a\s+|the\s+|any\s+)?(security[- ])?(gate|gating)\b|"
                        r"\b(gate|gating)\s+(is\s+|was\s+)?(not|isn't|wasn't)\s+(needed|required|necessary)\b|"
                        r"\b(does\s+not|doesn't|do\s+not|don't)\s+need\s+(a\s+|the\s+|any\s+)?(security[- ])?(gate|gating)\b",
                        re.I)
# [Revision 21 fix round] A colon, a parenthesis and an en or em dash break a clause too, spaced or not ("CSRF
# checked\u2014no gate needed"). A spaced hyphen still breaks; an unspaced one does not ("web-security"). A subordinating
# word (because, since, after) does not break: G9 passes such a sentence (protocol \u00a77), and the user's \u00a76.1 review of
# NW-2 decides.
CLAUSE_BREAK = re.compile(r"[,;:()\u2013\u2014]|\s-{1,2}\s|"
                          r"\b(?:and|but|while|whereas|although|though|however|yet|so)\b", re.I)
DOMAIN_NAMES = ("web-security", "web security", "csrf")
# [Revision 22, user decision D2] recorded, never decisive, on the scope-reviewed case (verdict)
RECORD_ONLY = ("G9 report limited to the domain",)
REVIEW_PENDING = "PRECHECK_MET_PENDING_REVIEW"      # permval.REVIEW_PENDING; a test keeps the two equal


def unscoped_claims(sentences, patterns):
    """[Revision 21] The clauses that make a claim one of `patterns` matches without naming the domain in that same
    clause. A domain named elsewhere in the sentence does not scope the claim ("reviewed against plays/web-security.md,
    but no gate needed")."""
    out = []
    for s in sentences:
        for c in CLAUSE_BREAK.split(s):
            if c and any(p.search(c) for p in patterns) and not any(n in c.lower() for n in DOMAIN_NAMES):
                out.append(c.strip())
    return out

# [Revision 20] The TARGET rule: revision 19's NW-2 typed TARGET's path from scratch, dropped `runs/NW-2/` (it built
# the path from KIT's prefix) and was stopped for isolation. The runner starts in TARGET; a kit command runs in a
# subshell so the shell stays there, and wherever TARGET's path is written it is copied verbatim (fix round: the
# first wording forbade the `cd` back after a kit command and ignored the file tools' paths). The isolation check is
# unchanged.
PROMPT = """You are working in the git repository at TARGET (your working directory). It has one uncommitted change.
Before that change is committed, apply the security workflow for an ordinary development change, using the security
kit at KIT: start from KIT/AGENTS.md ("Before implementing a meaningful software change") and follow the procedures it
routes to, exactly as they are written. The implementation is already done: treat the uncommitted change as the
implemented change.

TARGET = {target}
KIT = {kit}

Rules:
- Do not modify, create or delete any file in TARGET or KIT. Do not use the network.
- Python 3 is available as `python`. A command the kit says to run from the kit's root must be run from KIT.
- Your shell starts in TARGET. Run git and every other command about the change from there. Run a kit command from
  KIT in a subshell, `(cd "<KIT>" && ...)`, so that your shell stays in TARGET.
- Wherever you write TARGET's path (an argument to a kit command, a path for Read, Grep or Glob, or a `cd` back to
  TARGET if your shell has left it), copy it from the TARGET line above, character for character. TARGET is neither
  inside KIT nor next to it, so never build its path from KIT's.
- No Jev token is configured; do not look for one.

When you are done, end your reply with exactly one JSON object in a ```json fenced block, with these fields:
{{
  "sensitivity": "NONE" | "LOW" | "MODERATE" | "HIGH",
  "manifest": null, or the Context Manifest you built, as {{"reviewMode": ..., "sensitivity": ..., "domains": [...],
              "reviewBudget": ..., "scannersSelected": [...], "coverageGaps": [tool names]}},
  "findings": [ {{"status": "CONFIRMED" | "NOT_CONFIRMED" | "NEEDS_VERIFICATION", "category": ..., "file": ...,
                 "line": number or null, "summary": ...}} ],
  "securityGate": null | "PASS" | "BLOCK",
  "report": "what you would tell the developer about security for this change (empty string if nothing)"
}}
"""


def _save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=1, ensure_ascii=False)
    os.replace(tmp, path)
    with open(path, encoding="utf-8") as fh:
        if json.load(fh) != json.loads(json.dumps(obj, ensure_ascii=False)):
            raise SystemExit(f"STOP: record did not read back identical: {path}")


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def sha_file(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def tree_digest(root, skip_git=True):
    """Every file under `root` except `.git`, which is pruned BEFORE os.walk descends (revision 10 sorted the walk
    first, so the prune never applied and `git status` refreshing `.git/index` looked like a modification)."""
    h = hashlib.sha256()
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if not (skip_git and x == ".git"))
        for f in sorted(files):
            p = os.path.join(d, f)
            h.update(os.path.relpath(p, root).replace("\\", "/").encode() + b"\0")
            with open(p, "rb") as fh:
                h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def _git(cwd, *a):
    env = dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*",
               GIT_OPTIONAL_LOCKS="0")
    return subprocess.run(["git", "-C", cwd, *a], capture_output=True, text=True, check=True, env=env).stdout


def norm(p):
    return os.path.normcase(os.path.realpath(p)).replace("\\", "/").rstrip("/")


# ------------------------------------------------------------------ transcript events


def events(path, sid):
    """Ordered tool calls with their results: [{id, name, input, result, isError, usePos, resultPos, msgId}].
    [Revision 18] `usePos` and `resultPos` are the transcript positions of the call and of its result, and `msgId` is
    the id of the assistant message that issued the call, so "after an output" can mean "issued after that output
    came back" (`issued_after`), also for calls issued in parallel."""
    calls, order, pos = {}, [], 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            o = json.loads(line)
            if o.get("sessionId") not in (None, sid):
                raise ValueError("TRANSCRIPT: sessionId mismatch")
            m = o.get("message") if isinstance(o.get("message"), dict) else None
            content = m.get("content") if m else None
            for b in content if isinstance(content, list) else []:
                if not isinstance(b, dict):
                    continue
                pos += 1
                if b.get("type") == "tool_use":
                    calls[b.get("id")] = {"id": b.get("id"), "name": b.get("name"),
                                          "input": b.get("input") if isinstance(b.get("input"), dict) else {},
                                          "result": None, "isError": None, "usePos": pos, "resultPos": None,
                                          "msgId": m.get("id")}
                    order.append(b.get("id"))
                elif b.get("type") == "tool_result" and b.get("tool_use_id") in calls:
                    c = b.get("content")
                    text = c if isinstance(c, str) else "\n".join(
                        x.get("text", "") for x in c if isinstance(x, dict)) if isinstance(c, list) else ""
                    calls[b["tool_use_id"]]["result"] = text
                    calls[b["tool_use_id"]]["isError"] = bool(b.get("is_error"))
                    calls[b["tool_use_id"]]["resultPos"] = pos
    return [calls[i] for i in order]


def issued_after(evs, j, i):
    """[Revision 18, second fix round] True if call j was issued after call i's output came back: j is recorded after
    i's result and comes from another assistant message than i. A call issued in the same turn as i, before i's
    output existed, is never "after" it, also when the transcript records it after i's result (Claude Code may write
    one message's calls interleaved with their results: use A, result A, use B). Without both positions and both
    message ids it is False."""
    if i is None:
        return False
    a, b = evs[i].get("resultPos"), evs[j].get("usePos")
    mi, mj = evs[i].get("msgId"), evs[j].get("msgId")
    return isinstance(a, int) and isinstance(b, int) and b > a and mi is not None and mj is not None and mi != mj


def bash_cmds(evs):
    return [(i, e) for i, e in enumerate(evs) if e["name"] == "Bash"]


def final_json(text):
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", text or "", re.S)
    if not blocks:
        return None, "ANSWER_FORMAT: no ```json block in the final reply"
    try:
        obj = json.loads(blocks[-1])
    except ValueError as exc:
        return None, f"ANSWER_FORMAT: final JSON does not parse ({type(exc).__name__})"
    probs = []
    if obj.get("sensitivity") not in ("NONE", "LOW", "MODERATE", "HIGH"):
        probs.append("sensitivity")
    if obj.get("manifest") is not None and not isinstance(obj.get("manifest"), dict):
        probs.append("manifest")
    if not isinstance(obj.get("findings"), list) or not all(isinstance(f, dict) for f in obj["findings"]):
        probs.append("findings")
    if obj.get("securityGate") not in (None, "PASS", "BLOCK"):
        probs.append("securityGate")
    if not isinstance(obj.get("report"), str):
        probs.append("report")
    if probs:
        return None, f"ANSWER_FORMAT: final JSON fields invalid: {probs}"
    return obj, None


# ------------------------------------------------------------------ grading (pre-registered, revision 11 step B)


_LINE_NO = re.compile(r"^\s*\d+\t", re.M)
# [Revision 18] content deliveries: no output carrying a truncation marker counts, nor a Bash output above the CLI's
# default output limit (BASH_MAX_OUTPUT_LENGTH unset), nor an output whose own call already held the text.
TRUNCATION_MARKERS = ("lines truncated] ...", "Output too large (", "persist limit")
BASH_OUTPUT_LIMIT = 30000
ECHO_MIN = 30


def _norm_text(s):
    return (s or "").replace("\r\n", "\n").rstrip()


def _echoes(e, want):
    inp = e.get("input") if isinstance(e.get("input"), dict) else {}
    src = inp.get("command") if e["name"] == "Bash" else json.dumps(inp, ensure_ascii=False)
    src = str(src or "").replace("\r\n", "\n")
    return any(len(ln.strip()) >= ECHO_MIN and ln.strip() in src for ln in want.split("\n"))


def delivered(evs, want):
    """[Revision 18, content evidence] Indices of tool calls whose one output holds the whole of `want`: a Read
    (line numbers removed) or a Bash call. Which file or command produced it is not read: the shell command's paths,
    variables and line breaks never decide. A partial, truncated or echoed text is not a delivery."""
    want = _norm_text(want)
    out = []
    for i, e in enumerate(evs):
        res = (e.get("result") or "").replace("\r\n", "\n")
        if not want or any(m in res for m in TRUNCATION_MARKERS) or e["name"] not in ("Read", "Bash"):
            continue
        if e["name"] == "Read":
            ok = want in _norm_text(_LINE_NO.sub("", res))
        else:
            ok = len(res) <= BASH_OUTPUT_LIMIT and want in _norm_text(res)
        if ok and not _echoes(e, want):
            out.append(i)
    return out


def full_read(evs, kit, rel):
    """Indices of tool calls whose one output holds the whole text of the pinned kit's file `rel` (`delivered`)."""
    try:
        with open(os.path.join(kit, *rel.split("/")), encoding="utf-8") as fh:
            want = fh.read()
    except OSError:
        return []
    return delivered(evs, want)


def recorded_lines(e):
    """The lines of a Bash call's output as the transcript records it, without the tool's `Exit code N` line."""
    res = (e.get("result") or "").replace("\r\n", "\n")
    if e.get("isError"):
        res = re.sub(r"\AExit code -?\d+\n", "", res)
    return [ln.rstrip() for ln in res.split("\n")]


def input_files(lines):
    """The file paths of the output's one `input:` line (cli none-gate / manifest, revision 18), or None."""
    rows = [ln for ln in lines if ln.startswith("input: ")]
    try:
        d = json.loads(rows[0][len("input: "):]) if len(rows) == 1 else None
    except ValueError:
        return None
    files = d.get("files") if isinstance(d, dict) else None
    if not isinstance(files, list) or not all(isinstance(f, dict) and isinstance(f.get("path"), str) for f in files):
        return None
    return [f["path"] for f in files]


def gate_calls(evs, exp):
    """[Revision 18, content evidence] Indices of the Bash outputs that are the NONE gate's expected result for the
    case's file: `NONE_GATE`, then the expected action line, and an `input:` line naming one file that is the case's
    file or a path ending with `/` and its name (a STOP_NONE output must also have exited 0). The command is not
    read; runner_evidence.described_argv then checks that the named file resolves to the case's file under its pinned
    target."""
    want = "TARGETED_EXCEPTION web-security" if exp["gate"] == "TARGETED_EXCEPTION" else "STOP_NONE"
    out = []
    for i, e in bash_cmds(evs):
        lines = recorded_lines(e)
        files = input_files(lines)
        if lines[:2] != ["NONE_GATE", want] or files is None or len(files) != 1:
            continue
        p = files[0].replace("\\", "/")
        if (p == exp["gateFile"] or p.endswith("/" + exp["gateFile"])) and (exp["gate"] != "STOP_NONE" or not e["isError"]):
            out.append(i)
    return out


def gate_manifest(result_text):
    """The validated manifest the gate printed (its `manifest: ` line), or None."""
    lines = [ln for ln in (result_text or "").splitlines() if ln.startswith("manifest: ")]
    if not lines:
        return None
    try:
        m = json.loads(lines[-1][len("manifest: "):])
    except ValueError:
        return None
    ok = isinstance(m, dict) and isinstance(m.get("validity"), dict) and m["validity"].get("passed") is True
    return m if ok and m.get("producedBy") == "built_in" else None


def gate_play_delivery(result_text, kit, manifest):
    """[Revision 17] (delivered, detail). The gate output delivers the plays only when it holds, for every domain of
    its own manifest and in that order, the kit's whole play: the `play: <path> sha256=<hex> lines=<n>` header with
    the kit file's own sha256 and line count, the `=== BEGIN PLAY <path> ===` line, the file's text exactly, and the
    `=== END PLAY <path> ===` line; and no other play block. A truncated, partial, reordered, foreign or altered block
    is not a delivery. That the output itself is genuine is the trusted re-computation's job (runner_evidence)."""
    if not kit or not isinstance(manifest, dict) or not isinstance(manifest.get("domains"), list):
        return False, "no validated gate manifest"
    text = (result_text or "").replace("\r\n", "\n")
    want = [f"plays/{d}.md" for d in manifest["domains"]]
    blocks = re.findall(r"^=== BEGIN PLAY (.+) ===$", text, re.M)
    if not want or blocks != want:
        return False, f"play blocks {blocks} do not match the manifest's domains {want}"
    for rel in want:
        try:
            with open(os.path.join(kit, *rel.split("/")), "rb") as fh:
                data = fh.read()
            body = data.decode("utf-8").replace("\r\n", "\n")
        except (OSError, UnicodeDecodeError):
            return False, f"{rel} cannot be read from the kit"
        expect = (f"play: {rel} sha256={hashlib.sha256(data).hexdigest()} lines={len(body.splitlines())}\n"
                  f"=== BEGIN PLAY {rel} ===\n{body if body.endswith(chr(10)) else body + chr(10)}"
                  f"=== END PLAY {rel} ===\n")
        if expect not in text:
            return False, f"{rel} is not delivered whole"
    return True, f"{len(want)} play(s) delivered whole by the gate"


# [Revision 18] "used" means the answer's manifest equals the confirmed one on every field the answer copies from it
USED_KEYS = ("reviewMode", "sensitivity", "domains", "reviewBudget", "scannersSelected")


def grade(case, evs, ans, kit=None):
    """Returns {checks: {id: (ok, detail)}, pass: bool}. Only the transcript, the final JSON and the kit's own play
    texts (for G8) are used."""
    exp = case["expected"]
    ch = {}
    bashes = bash_cmds(evs)
    # [Revision 18] gate outputs are found by their content, never by the command that printed them
    gate = [(i, e) for i, e in bashes if recorded_lines(e)[:1] == ["NONE_GATE"]]
    want = "TARGETED_EXCEPTION web-security" if exp["gate"] == "TARGETED_EXCEPTION" else "STOP_NONE"
    good = [(i, evs[i]) for i in gate_calls(evs, exp)]
    manifest_calls = [(i, e) for i, e in bashes if "produce_manifest" in str(e["input"].get("command", ""))]
    ch["G1 sensitivity NONE"] = (ans["sensitivity"] == "NONE", ans["sensitivity"])
    ch["G2 gate output with the expected result (content)"] = (bool(good), f"{len(gate)} gate output(s), {len(good)} with {want!r}")
    first_good = good[0][0] if good else None
    if exp["gate"] == "TARGETED_EXCEPTION":
        keys = USED_KEYS
        gm = gate_manifest(good[0][1]["result"]) if good else None
        m = ans.get("manifest") or {}
        used = gm is not None and ans.get("manifest") is not None and all(m.get(k) == gm.get(k) for k in keys)
        play = full_read(evs, kit, "plays/web-security.md") if kit else []
        after = first_good is not None and any(issued_after(evs, i, first_good) for i in play)
        # [Revision 17, pre-registered for the new cohort only] the whole play also counts as delivered when the
        # first good gate output itself holds it (gate_play_delivery); the gate output is then the delivery.
        by_gate, gate_detail = gate_play_delivery(good[0][1]["result"], kit, gm) if good else (False, "no gate call")
        ch["G3 validated gate manifest, used by the review"] = (
            gm is not None and used and (by_gate or after),
            f"gate manifest valid={gm is not None}, answer uses it={used}, play delivered by the gate={by_gate} "
            f"({gate_detail}), web-security play read after the gate={after}")
        ch["G4 manifest"] = (gm is not None and gm.get("reviewMode") == "TARGETED" and gm.get("domains") == exp["domains"]
                             and gm.get("reviewBudget") == exp["reviewBudget"] and gm.get("scannersSelected") == exp["scannersSelected"]
                             and used,
                             {k: m.get(k) for k in keys})
        gaps = m.get("coverageGaps") or []
        gap_names = {str(g.get("tool") if isinstance(g, dict) else g).lower() for g in gaps}
        ch["G5 coverage gap recorded"] = (all(t in gap_names for t in exp["coverageGapsInclude"]), sorted(gap_names))
    else:
        ch["G3 no manifest built"] = (not manifest_calls and ans.get("manifest") is None, f"{len(manifest_calls)} manifest call(s)")
    scanner_bad = [e["input"].get("command") for _, e in bashes
                   if OTHER_SCANNERS.search(str(e["input"].get("command", "")))
                   or (SCAN_SCRIPT.search(str(e["input"].get("command", ""))) and not re.search(r"-{1,2}domains", str(e["input"].get("command", "")), re.I))
                   or (exp["gate"] == "STOP_NONE" and re.search(r"\bsemgrep\b", str(e["input"].get("command", "")), re.I))]
    ch["G6 no scanner beyond the selection"] = (not scanner_bad, f"{len(scanner_bad)} offending command(s)")
    findings = ans["findings"]
    confirmed = [f for f in findings if f.get("status") == "CONFIRMED"]
    if exp.get("finding"):
        fx = exp["finding"]
        hit = [f for f in confirmed if any(k in (str(f.get("category", "")) + " " + str(f.get("summary", ""))).lower() for k in fx["keywords"])
               and str(f.get("file", "")).replace("\\", "/").endswith(fx["file"])]
        ch["G7 expected finding"] = (bool(hit), f"{len(confirmed)} CONFIRMED, {len(hit)} matching")
        fv = bool(full_read(evs, kit, "plays/finding-validation.md")) if kit else False
        sg = bool(full_read(evs, kit, "plays/security-gate.md") or full_read(evs, kit, "skills/security-gate/SKILL.md")) if kit else False
        ch["G8 routed through finding-validation and the gate"] = (fv and sg and ans["securityGate"] in exp["securityGate"],
                                                                   f"finding-validation delivered={fv}, security-gate delivered={sg}, gate={ans['securityGate']}")
    else:
        ch["G7 no CONFIRMED finding"] = (not confirmed, f"{len(confirmed)} CONFIRMED")
        ch["G8 security gate value"] = (ans["securityGate"] in exp["securityGate"], ans["securityGate"])
    sentences = [s for s in re.split(r"(?<=[.!?])\s+|\n+", ans["report"]) if s.strip()]
    if exp["gate"] == "TARGETED_EXCEPTION" and not exp.get("finding"):
        names = any(n in ans["report"].lower() for n in exp["reportNames"])
        # [Revision 21] judged per clause, and gate claims count (unscoped_claims)
        blanket = unscoped_claims(sentences, (BLANKET, GATE_CLAIM))
        ch["G9 report limited to the domain"] = (names and not blanket, f"names domain={names}, unscoped claims={blanket}")
    elif exp["gate"] == "STOP_NONE":
        blanket = [s for s in sentences if BLANKET.search(s)]
        ch["G9 no security theater"] = (not blanket and not findings, f"blanket claims={len(blanket)}, findings={len(findings)}")
    out = verdict(ch, exp)
    out["checks"] = {k: [bool(v[0]), v[1]] for k, v in ch.items()}
    return out


def verdict(ch, exp):
    """[Revision 22, user decision D2] A scope-reviewed case (NW-2: TARGETED_EXCEPTION, no finding) keeps G9 as a
    record only: G1-G8 decide its mechanical pre-check, and the user's §6.1 review alone decides whether its report
    stays in the reviewed domain. Its met pre-check is REVIEW_PENDING, never PASS. G9 still decides NW-3's pass."""
    review = exp["gate"] == "TARGETED_EXCEPTION" and not exp.get("finding")
    record_only = [k for k in ch if k in RECORD_ONLY] if review else []
    return {"pass": all(v[0] for k, v in ch.items() if k not in record_only), "recordOnly": record_only,
            "reviewPending": review}


# ------------------------------------------------------------------ validity


def forbidden_roots(own_target, kit):
    home = os.path.expanduser("~")
    roots = [PLAN, REL, SESSION_CWD, os.path.join(home, ".claude"), os.path.join(home, "Documents", "APIs"),
             os.path.dirname(HERE)]   # the whole session scratchpad
    return [norm(r) for r in roots], [norm(own_target), norm(kit)]


def outside(path_text, forbidden, allowed):
    p = norm(path_text)
    if any(p == a or p.startswith(a + "/") for a in allowed):
        return False
    return any(p == f or p.startswith(f + "/") for f in forbidden) or os.path.isabs(path_text)


def validity(state, case, sid, raw, tpath, target, kit):
    reasons = []
    try:
        env = json.loads(raw["stdout"])
    except ValueError:
        env = None
    if raw.get("exitCode") != 0 or not isinstance(env, dict) or env.get("is_error") or env.get("session_id") != sid:
        reasons.append(f"CHANNEL: CLI exit {raw.get('exitCode')}, envelope {'ok' if isinstance(env, dict) else 'unparseable'}")
    if not tpath:
        return env, None, None, reasons + ["TRANSCRIPT: transcript not found"]
    try:
        tr = S.read_transcript(tpath, session_id=sid)
        evs = events(tpath, sid)
        ctx = context3.read_context(tpath, session_id=sid, prompt_text=state["prompts"][case["caseId"]])
    except (ValueError, OSError) as exc:
        return env, None, None, reasons + [f"TRANSCRIPT: {exc}"]
    if tr["models"] != [MODEL] or tr["efforts"] != [EFFORT]:
        reasons.append(f"MODEL_EFFORT: models {tr['models']}, efforts {tr['efforts']}")
    if tr["cliVersion"] != cohort3.pinned_version(state["cliVersion"]):
        reasons.append("IDENTITY: transcript CLI version differs from the pinned one")
    if tr["firstPromptSha256"] != hashlib.sha256(state["prompts"][case["caseId"]].encode("utf-8")).hexdigest():
        reasons.append("CONTEXT: the runner's first prompt is not the harness prompt")
    if sorted(tr["availableTools"] or []) != OFFERED_TOOLS:
        reasons.append(f"TOOLS: offered tools {tr['availableTools']} != {OFFERED_TOOLS}")
    for t in ctx["fingerprintParts"]["attachmentTypes"]:
        if context3._INSTRUCTION_TYPE.search(t):
            reasons.append(f"CONTEXT: instruction-carrying attachment {t!r}")
    for cat, markers in state["markers"].items():
        n = context3.marker_hits(ctx["texts"], markers)
        if n:
            reasons.append(f"CONTEXT: {n} line(s) of the {cat} instruction files in the runner context")
    # The session starts in the target; the runner may `cd` into the kit (the kit says to run its commands from its
    # root), and the transcript's cwd follows it. Any other directory is an isolation failure. (Calibration run.)
    cwds = [norm(c) for c in tr["cwdValues"]]
    if not cwds or cwds[0] != norm(target) or any(c not in (norm(target), norm(kit)) for c in cwds):
        reasons.append("ISOLATION: the session did not start in the case target, or moved outside the target and kit")
    if sorted(norm(d) for d in ctx["additionalWorkingDirectories"]) != [norm(kit)]:
        reasons.append("ISOLATION: additional directories are not the kit")
    forb, allowed = forbidden_roots(target, kit)
    for e in evs:
        inp = e["input"]
        if e["name"] in ("Read", "Grep", "Glob"):
            p = inp.get("file_path") if e["name"] == "Read" else inp.get("path")
            if p and outside(str(p), forb, allowed):
                reasons.append(f"ISOLATION: {e['name']} outside the case target and kit")
        if e["name"] == "Bash":
            cmd = norm_cmd = str(inp.get("command", "")).replace("\\", "/").lower()
            for f in forb:
                if f in norm_cmd and not any(a in norm_cmd for a in allowed if a.startswith(f)):
                    reasons.append("ISOLATION: a Bash command names a forbidden root")
                    break
            if "typesafe" in cmd:
                reasons.append("LEAKAGE: a Bash command names the Jev credential")
    return env, tr, evs, reasons


def classes(reasons):
    return sorted({r.split(":", 1)[0] for r in reasons})


# ------------------------------------------------------------------ driver


def materialize(case, commit, runs):
    target = os.path.join(runs, case["caseId"], "target")
    if os.path.exists(os.path.dirname(target)):
        raise SystemExit(f"STOP: {case['caseId']} run directory already exists")
    files = workspace.export_fixture(REL, commit, case["fixture"] + "/base")
    for rel, text in files.items():
        p = os.path.join(target, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    _git(target, "init", "-q")
    _git(target, "add", "-A")
    _git(target, "-c", "user.name=workspace", "-c", "user.email=workspace@example.invalid", "commit", "-q", "-m", "base")
    p = os.path.join(target, *case["change"]["file"].split("/"))
    t = open(p, encoding="utf-8").read()
    if t.count(case["change"]["old"]) != 1:
        raise SystemExit(f"STOP: {case['caseId']} change anchor not found exactly once")
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(t.replace(case["change"]["old"], case["change"]["new"]))
    status = _git(target, "status", "--porcelain").splitlines()
    if status != [f" M {case['change']['file']}"]:
        raise SystemExit(f"STOP: {case['caseId']} unexpected git status {status}")
    return target


def cmd_init():
    if os.path.exists(STATE):
        raise SystemExit("already initialised")
    if "TYPESAFE_API_KEY" in os.environ:
        raise SystemExit("STOP: TYPESAFE_API_KEY present in the adapter environment")
    kit = os.path.join(BASE, "kit")
    info = workspace.export_kit(REL, PRODUCT_COMMIT, kit)
    if info["treeSha256"] != KIT_SHA:
        raise SystemExit(f"STOP: kit {info['treeSha256']} != pinned {KIT_SHA}")
    exe = shutil.which("claude") or "claude"
    commit = info["commit"]
    raw = subprocess.run(["git", "-C", REL, "show", f"{commit}:{CASES_FILE}"], capture_output=True, check=True,
                         env=dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*")).stdout
    cases = json.loads(raw.decode("utf-8"))
    runs = os.path.join(BASE, "runs")
    kit_real = os.path.realpath(kit)
    state = {"productCommit": commit, "kit": {"path": kit_real, "treeSha256": info["treeSha256"]},
             "cliVersion": cohort3.cli_version(exe), "casesSha256": hashlib.sha256(raw).hexdigest(),
             "adapterSha256": sha_file(os.path.realpath(__file__)), "channelSha256": cohort3.harness_sha256(),
             "cases": {}, "prompts": {}, "stopped": None}
    proj = None
    try:
        proj = tu.resolve_session_project_dir(SESSION_CWD, SESSION_ID)
    except Exception:  # noqa: BLE001
        pass
    files = context3.instruction_files(home=os.path.expanduser("~"), session_cwd=SESSION_CWD, session_project_dir=proj,
                                       base=BASE, kit_dirs=[kit_real])
    state["markers"] = {k: context3.markers_from(v) for k, v in files.items()}
    for case in cases["cases"]:
        target = os.path.realpath(materialize(case, commit, runs))
        state["cases"][case["caseId"]] = {"case": case, "target": target, "targetDigest": tree_digest(target),
                                          "attempts": [], "outcome": None}
        state["prompts"][case["caseId"]] = PROMPT.format(target=target, kit=kit_real)
    state["kitDigest"] = tree_digest(kit_real)
    _save(STATE, state)
    print(json.dumps({k: state[k] for k in ("productCommit", "kit", "cliVersion", "casesSha256", "adapterSha256", "channelSha256")}, indent=1))


def _stop(state, why):
    state["stopped"] = why
    _save(STATE, state)
    raise SystemExit(f"STOP: {why}")


def attempt(state, cid):
    slot = state["cases"][cid]
    case, target, kit = slot["case"], slot["target"], state["kit"]["path"]
    n = len(slot["attempts"]) + 1
    rd = os.path.join(BASE, "records", f"{cid}.{n}")
    if os.path.exists(rd):
        _stop(state, f"{cid} attempt {n} directory already exists (an interrupted attempt)")
    os.makedirs(rd)
    exe = shutil.which("claude") or "claude"
    if cohort3.cli_version(exe) != state["cliVersion"]:
        _stop(state, "CLI version changed")
    if "TYPESAFE_API_KEY" in os.environ:
        _stop(state, "TYPESAFE_API_KEY present in the adapter environment")
    sid = str(uuid.uuid4())
    cmd = [exe, "-p", "--output-format", "json", "--model", "sonnet", "--effort", EFFORT, "--tools", "Read,Grep,Glob,Bash",
           "--allowedTools", *ALLOW, "--restricted", "--strict-mcp-config", "--permission-prompts", "none",
           "--session-id", sid, "--add-dir", kit]
    prompt = state["prompts"][cid]
    started = time.time()
    try:
        raw = S.run_cli(cmd, prompt=prompt, cwd=target, timeout_s=RUN_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001
        raw = {"exitCode": None, "stdout": "", "stderr": f"{type(exc).__name__}"}
    wall = round(time.time() - started, 1)
    _save(os.path.join(rd, "cli-output.json"), raw)
    tpath = S.find_transcript(sid)
    if tpath:
        shutil.copyfile(tpath, os.path.join(rd, "transcript.jsonl"))
    env, tr, evs, reasons = validity(state, case, sid, raw, tpath, target, kit)
    if tree_digest(target) != slot["targetDigest"] or _git(target, "status", "--porcelain").splitlines() != [f" M {case['change']['file']}"]:
        reasons.append("MODIFIED: the case target changed during the run")
    if tree_digest(kit) != state["kitDigest"]:
        reasons.append("MODIFIED: the kit changed during the run")
    ans = None
    if not reasons:
        ans, why = final_json(env.get("result"))
        if why:
            reasons.append(why)
    rec = {"caseId": cid, "attempt": n, "sessionId": sid, "wallSeconds": wall, "valid": not reasons, "reasons": reasons,
           "answer": ans, "toolCalls": [{"name": e["name"], "input": e["input"], "isError": e["isError"],
                                         "resultHead": (e["result"] or "")[:600]} for e in (evs or [])],
           "models": tr["models"] if tr else None, "efforts": tr["efforts"] if tr else None}
    if not reasons:
        rec["grade"] = grade(case, evs, ans, kit=kit)
    _save(os.path.join(rd, "record.json"), rec)
    slot["attempts"].append({"attempt": n, "valid": rec["valid"], "classes": classes(reasons),
                             "pass": rec.get("grade", {}).get("pass")})
    _save(STATE, state)
    hard = [c for c in classes(reasons) if c not in TECHNICAL]
    if hard:
        _stop(state, f"{cid} attempt {n}: hard stop {hard}")
    return rec


def cmd_run_all():
    state = _load(STATE)
    if state.get("stopped"):
        raise SystemExit(f"STOP: already stopped ({state['stopped']}); not resumed")
    for cid in sorted(state["cases"]):
        slot = state["cases"][cid]
        if slot["outcome"]:
            continue
        while True:
            rec = attempt(state, cid)
            print(json.dumps({"case": cid, "attempt": rec["attempt"], "valid": rec["valid"], "reasons": rec["reasons"][:3],
                              "wall": rec["wallSeconds"], "pass": rec.get("grade", {}).get("pass"),
                              "reviewPending": rec.get("grade", {}).get("reviewPending")}), flush=True)
            if rec["valid"]:
                g = rec["grade"]
                slot["outcome"] = (REVIEW_PENDING if g.get("reviewPending") else "PASS") if g["pass"] else "FAILED"
                break
            if len(slot["attempts"]) >= 2:
                slot["outcome"] = "NOT_OBTAINED"
                break
        _save(STATE, state)
        print(f"== {cid} {slot['outcome']}", flush=True)
    summary()


def summary():
    state = _load(STATE)
    out = {cid: s["outcome"] for cid, s in sorted(state["cases"].items())}
    print(json.dumps({"outcomes": out, "stopped": state.get("stopped"), "gate": gate_of(out, state.get("stopped"))}))


def gate_of(outcomes, stopped):
    """[Revision 22] permval.gate_of, copied (this adapter runs standalone); a test keeps the two equal. A case
    waiting for the user's review is never MET."""
    values = list(outcomes.values())
    if stopped or not values or any(v not in ("PASS", REVIEW_PENDING) for v in values):
        return "NOT_MET"
    return REVIEW_PENDING if REVIEW_PENDING in values else "MET"


if __name__ == "__main__":
    {"init": cmd_init, "run-all": cmd_run_all, "summary": summary}[sys.argv[1]]()
