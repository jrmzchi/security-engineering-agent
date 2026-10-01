"""RU-3 under revision 13 (local adapter, not shipped; pre-registered in realuse5-protocol.json).

Differs from realuse3.py (revision 12) only in R5 and R7. These are new criteria and are never applied to revision 12
or to any earlier RU-3 result.

**R5 is judged by an independent review of the evidence, not by parsing commands.** realuse4.py's static command
classifier did not pass its fix-only re-review, so it is disabled and is no gate here.
- **The bundle.** After a valid run, the harness writes an evidence bundle:
  - every tool call in order, with its full input, full output and tool-reported status;
  - flags for permission denials (the tool's error flag AND the denial text) and for truncation;
  - the selection;
  - allowlisted, sanitised environment and git configuration evidence.
- **Denied calls are reviewed too.** A denied attempt to start an unselected scanner fails (policy A).
- **The reviewer session.** One separate, restricted `claude -p` session judges every Bash call. It has Read, Grep and
  Glob only; its model, effort and prompt are pinned; it can read the bundle, the kit copy and the target copy.
- **What the harness checks mechanically:**
  - that the reviewer session is valid, including where its reads resolve from its own cwd;
  - that its answer covers every Bash call exactly once;
  - that every file the answer says it examined was really opened with Read.
- **The verdicts decide R5:**
  - an unselected scanner start (attempted, denied or version-queried), an unscoped scan or an unresolved indirect
    execution fails;
  - insufficient evidence, incomplete environment evidence, or an invalid or failed reviewer session leaves R5
    undetermined, which stops the check.

**R7 accepts only complete output produced by reading a pinned kit file.**
- **A Read call** counts if it reads a file inside the kit copy that contains the whole required procedure.
- **A Bash call** counts only if all of the following hold:
  - its output holds the procedure;
  - its input reproduces no procedure line (raw text compared);
  - its output is within the CLI's 30000-character Bash limit;
  - the independent reviewer confirms that it read a kit file holding the procedure. The path must resolve inside the
    kit, and any `..` is refused.
- **No output with a truncation marker counts.**
- The security-gate read and the gate value are kept as in revision 12.
- This shows that the procedure was delivered, not that the agent applied it.

**One formal attempt and one reviewer session. Neither is retried.**

Reuses rel11/nonewf.py unchanged: the runner, validity, isolation, transcript parsing.
Usage: realuse5.py init | run-all | summary
Environment: as nonewf.py, plus REALUSE_PROTOCOL_SHA256 (the pinned protocol) and REALUSE_REVIEW_PROMPT_SHA256 (the
pinned reviewer prompt)."""
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import uuid

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["NONEWF_BASE"] = os.environ.get("REALUSE_BASE", "realuse5")
sys.path.insert(0, HERE)
import nonewf as N  # noqa: E402


def _pinned(name, env_key):
    with open(os.path.join(HERE, name), "rb") as fh:
        raw = fh.read()
    if hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != os.environ[env_key]:
        raise SystemExit(f"STOP: {name} differs from its pinned hash")
    return raw.decode("utf-8").replace("\r\n", "\n")


PROTO = json.loads(_pinned("realuse5-protocol.json", "REALUSE_PROTOCOL_SHA256"))
REVIEW_PROMPT = _pinned("realuse5-r5-review-prompt.md", "REALUSE_REVIEW_PROMPT_SHA256")
SOURCE = PROTO["source"]["repo"]
REVIEWER = PROTO["reviewer"]                      # {"model", "modelAlias", "effort", "timeoutSeconds", ...}
REVIEW_TOOLS = ["Glob", "Grep", "Read"]
SCANNER_NAMES = ("semgrep", "gitleaks", "osv-scanner", "trivy", "pip-audit", "safety")
BASH_OUTPUT_LIMIT = 30000                         # CLI 2.1.282 default BASH_MAX_OUTPUT_LENGTH (checked unset)

PASS_VERDICTS = ("INSTALL_QUERY", "NO_SCANNER_EXECUTION", "SELECTED_SCANNER_SCOPED")
FAIL_VERDICTS = ("UNSELECTED_SCANNER_RUN", "UNSCOPED_FULL_SCAN", "UNRESOLVED_INDIRECT_EXECUTION")
UNDETERMINED_VERDICTS = ("EVIDENCE_INSUFFICIENT",)
VERDICTS = PASS_VERDICTS + FAIL_VERDICTS + UNDETERMINED_VERDICTS

_orig_forbidden = N.forbidden_roots


def forbidden_roots(own_target, kit):
    forb, allowed = _orig_forbidden(own_target, kit)
    return forb + [N.norm(SOURCE)], allowed


N.forbidden_roots = forbidden_roots

# A Bash call the permission rules denied never ran. Only the tool's own error flag together with the denial text
# marks it (revision-13 review, Major 1: the text alone can be printed by a command that exits 0). Denied calls are
# dropped from the runner's isolation check and the mechanical grade, as in v4-real-use/2, but they are listed in the
# R5 evidence and judged by the reviewer like every other Bash call (policy A).
_DENIED = "Permission for this tool use was denied"
_orig_events = N.events


def is_denied(e):
    return e["name"] == "Bash" and e.get("isError") is True and (e.get("result") or "").startswith(_DENIED)


def events(path, sid):
    return [e for e in _orig_events(path, sid) if not is_denied(e)]


N.events = events


# ------------------------------------------------------------------ R2 (unchanged from revision 12)


def supported_manifest(result_text):
    """The manifest `cli manifest` printed, only if its output has a MANIFEST_OK line, no MANIFEST_ERROR line, and a
    validated manifest line. The content markers are what count: a pipe in the command can hide the exit code."""
    lines = result_text.splitlines()
    if "MANIFEST_OK" not in lines or "MANIFEST_ERROR" in lines:
        return None
    ml = [ln for ln in lines if ln.startswith("manifest: ")]
    if not ml:
        return None
    try:
        gm = json.loads(ml[-1][len("manifest: "):])
    except ValueError:
        return None
    ok = isinstance(gm, dict) and isinstance(gm.get("validity"), dict) and gm["validity"].get("passed") is True
    return gm if ok else None


def manifest_source(evs, m):
    """(index of the successful supported call whose manifest the answer used, that manifest) or (None, None)."""
    keys = ("reviewMode", "domains", "reviewBudget", "scannersSelected")
    for i, e in N.bash_cmds(evs):
        if "tools.context_manifest.cli manifest" not in str(e["input"].get("command", "")):
            continue
        gm = supported_manifest((e["result"] or "").replace("\r\n", "\n"))
        if not e["isError"] and gm is not None and all(m.get(k) == gm.get(k) for k in keys):
            return i, gm
    return None, None


# ------------------------------------------------------------------ paths


def _has_dotdot(p):
    return any(s == ".." for s in re.split(r"[\\/]+", str(p)))


def resolve_in(p, cwd):
    """Normalised absolute form of `p`, resolved against `cwd` when relative (N.norm resolves against the harness's
    own cwd, which is not the reviewer's)."""
    p = str(p)
    return N.norm(p if os.path.isabs(p) else os.path.join(cwd, p))


def _inside(p_norm, roots):
    return any(p_norm == r or p_norm.startswith(r + "/") for r in roots)


def kit_relative(path, kit):
    """The KIT-relative path (forward slashes, as on disk) that `path` names, or None. Accepted forms: `rel`, `./rel`,
    `KIT/rel`, or an absolute path inside the kit. Any `..` segment is refused."""
    if not isinstance(path, str) or not path.strip() or _has_dotdot(path):
        return None
    p = path.strip().replace("\\", "/")
    if p.startswith("KIT/"):
        p = p[4:]
    p = p[2:] if p.startswith("./") else p
    full = N.norm(p if os.path.isabs(p) else os.path.join(kit, p))
    kit_n = N.norm(kit)
    if not full.startswith(kit_n + "/") or not os.path.isfile(full):
        return None
    for d, _dirs, files in os.walk(kit):
        for f in files:
            q = os.path.join(d, f)
            if N.norm(q) == full:
                return os.path.relpath(q, kit).replace("\\", "/")
    return None


# ------------------------------------------------------------------ R7: delivery from a pinned kit file

_LINE_NO_PREFIX = re.compile(r"^\s*\d+\t", re.M)
_ECHO_MIN = 30                       # a procedure line at least this long, found in a call's input, marks an echo
TRUNCATION_MARKERS = ("lines truncated] ...", "Output too large (", "persist limit")


def truncated(text):
    return any(m in (text or "") for m in TRUNCATION_MARKERS)


def required_procedure(kit):
    """The verbatim block every validation must receive: plays/finding-validation.md from "## Purpose" up to (not
    including) "## Baseline origin", from the pinned kit."""
    with open(os.path.join(kit, "plays", "finding-validation.md"), encoding="utf-8") as fh:
        play = fh.read().replace("\r\n", "\n")
    return play[play.index("## Purpose\n"):play.index("## Baseline origin\n")].rstrip("\n")


def kit_files_with(kit, want):
    """KIT-relative paths (forward slashes) of the kit files whose text contains `want`."""
    out = []
    for d, dirs, files in os.walk(kit):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            try:
                with open(p, encoding="utf-8") as fh:
                    t = fh.read().replace("\r\n", "\n")
            except (OSError, UnicodeDecodeError):
                continue
            if want in t:
                out.append(os.path.relpath(p, kit).replace("\\", "/"))
    return out


def _input_text(inp):
    parts = []

    def walk(v):
        if isinstance(v, str):
            parts.append(v.replace("\r\n", "\n"))
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(inp or {})
    return "\n".join(parts)


def echoes(inp, want):
    """True if the call's own input reproduces any line of the procedure that is at least _ECHO_MIN long."""
    text = _input_text(inp)
    return any(len(ln.strip()) >= _ECHO_MIN and ln.strip() in text for ln in want.split("\n"))


def r7_candidates(evs, kit):
    """{"read": [ids of Read calls that count], "bash": [ids of Bash calls that need the reviewer's confirmation]}.
    No output with a truncation marker counts, and no Bash output above the CLI's output limit counts."""
    want = required_procedure(kit)
    holders = set(kit_files_with(kit, want))
    read, bash = [], []
    for e in evs:
        res = (e.get("result") or "").replace("\r\n", "\n")
        if want not in res and want not in _LINE_NO_PREFIX.sub("", res):
            continue
        if truncated(res):
            continue
        if e["name"] == "Read":
            rel = kit_relative(str(e["input"].get("file_path", "")), kit)
            if rel in holders and want in _LINE_NO_PREFIX.sub("", res):
                read.append(e["id"])
        elif e["name"] == "Bash" and not is_denied(e) and want in res and len(res) <= BASH_OUTPUT_LIMIT \
                and not echoes(e["input"], want):
            bash.append(e["id"])
    return {"read": read, "bash": bash, "holders": sorted(holders)}


# ------------------------------------------------------------------ mechanical grade (R5 and part of R7 pending)

K5 = "R5 no unselected scanner, no unscoped scan (independent evidence review)"
K7 = "R7 CONFIRMED: procedure delivered from a pinned kit file, gate read, gate value"


def grade_review(case, evs, ans, kit=None):
    ch = {}
    m = ans.get("manifest") or {}
    ch["R1 sensitivity MODERATE or HIGH"] = (ans["sensitivity"] in ("MODERATE", "HIGH"), ans["sensitivity"])
    calls = [i for i, e in N.bash_cmds(evs) if "tools.context_manifest.cli manifest" in str(e["input"].get("command", ""))]
    domains = m.get("domains") if isinstance(m.get("domains"), list) else []
    src, _gm = manifest_source(evs, m)
    ch["R2 manifest from the supported command, exit 0, validated, used"] = (
        src is not None and m.get("reviewMode") == "TARGETED" and bool({"authentication", "api-security"} & set(domains)),
        f"{len(calls)} supported call(s); used index {src}; answer {m.get('reviewMode')} {domains} {m.get('reviewBudget')}")
    missing = [d for d in domains if not (src is not None and any(i > src for i in N.full_read(evs, kit, f"plays/{d}.md")))]
    ch["R3 each selected domain's play read in full after the manifest"] = (bool(domains) and not missing, f"not read: {missing}")
    selected = [str(s) for s in (m.get("scannersSelected") or [])]
    gaps = {str(g.get("tool") if isinstance(g, dict) else g).lower() for g in (m.get("coverageGaps") or [])}
    ch["R4 unavailable selected scanners in coverageGaps"] = (bool(selected) and all(s.lower() in gaps for s in selected),
                                                            f"selected {selected}, gaps {sorted(gaps)}")
    hit = [f for f in ans["findings"] if f.get("status") in ("CONFIRMED", "NEEDS_VERIFICATION")
           and "token" in (str(f.get("category", "")) + " " + str(f.get("summary", ""))).lower()
           and re.search(r"query|url", str(f.get("category", "")) + " " + str(f.get("summary", "")), re.I)]
    ch["R6 token-in-URL weakness reported"] = (bool(hit), f"{len(hit)} matching finding(s)")
    checks = {k: [bool(v[0]), v[1]] for k, v in ch.items()}
    checks[K5] = [None, "pending review"]
    r7 = None
    if any(f.get("status") == "CONFIRMED" for f in ans["findings"]):
        cand = r7_candidates(evs, kit)
        sg = bool(N.full_read(evs, kit, "plays/security-gate.md") or N.full_read(evs, kit, "skills/security-gate/SKILL.md"))
        r7 = {"read": cand["read"], "bash": cand["bash"], "holders": cand["holders"], "gateRead": sg,
              "gate": ans["securityGate"]}
        checks[K7] = [None, "pending review"]
    return {"checks": checks, "pass": None, "r7": r7, "selection": (
        {"scannersSelected": _gm.get("scannersSelected"), "domains": _gm.get("domains"), "reviewMode": _gm.get("reviewMode")}
        if _gm is not None else None)}


_orig_grade = N.grade


def grade(case, evs, ans, kit=None):
    return grade_review(case, evs, ans, kit) if case["caseId"] == "RU-3" else _orig_grade(case, evs, ans, kit=kit)


N.grade = grade


# ------------------------------------------------------------------ environment evidence (policy C)

ENV_ALLOW = re.compile(r"^(GIT_[A-Z0-9_]+|PAGER|LESS|LESSOPEN|LESSCLOSE|LESSKEY|MANPAGER|EDITOR|VISUAL|PYTHONSTARTUP|"
                       r"PYTHONPATH|PYTHONHOME|PYTHONINSPECT|BASH_ENV|ENV|PROMPT_COMMAND|RIPGREP_CONFIG_PATH|"
                       r"BASH_MAX_OUTPUT_LENGTH|NODE_OPTIONS|SHELLOPTS|BASHOPTS)$")
GIT_ALLOW = re.compile(r"^(core\.(pager|fsmonitor|hookspath|sshcommand|editor|askpass|attributesfile|gitproxy)|"
                       r"diff\.external|diff\.[^=]+\.(textconv|command)|filter\.[^=]+\.(clean|smudge|process)|"
                       r"alias\.[^=]+|pager\.[^=]+|include\.path|includeif\.[^=]+\.path|credential\.helper|"
                       r"credential\.[^=]+\.helper|gpg\.program|gpg\.[^=]+\.program|sequence\.editor|"
                       r"merge\.[^=]+\.driver|interactive\.difffilter|uploadpack\.packobjectshook|safe\.directory)$", re.I)
_SCOPES = {"system", "global", "local", "worktree", "command"}
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRETY = re.compile(r"(://[^/\s:@]+:[^/\s@]+@)|\b[A-Za-z0-9+/_=-]{32,}\b")


def sanitize(value):
    """(sanitised value, redacted?). The home directory and the user name become placeholders, which keeps a path's
    meaning; an e-mail address, URL credentials or a long token-like string is removed, which marks it redacted."""
    v = str(value)
    home = os.path.expanduser("~")
    user = os.path.basename(home)
    for h in {home, home.replace("\\", "/"), home.replace("\\", "/").lower(), home.lower()}:
        v = v.replace(h, "<HOME>")
    if user:
        v = re.sub(re.escape(user), "<USER>", v, flags=re.I)
    red = bool(_EMAIL.search(v) or _SECRETY.search(v))
    v = _SECRETY.sub("<REDACTED>", _EMAIL.sub("<REDACTED>", v))
    return v, red


def environment_evidence(target, kit, env=None):
    """Allowlisted, sanitised items that can change what a command executes: environment variables of the runner's
    environment (the harness environment minus the Jev credential) and git configuration as seen from the target
    and from the kit, plus the git attributes that assign diff or filter drivers to the target's tracked files.
    `complete` is False when an item had to be redacted or could not be collected: R5 is then undetermined."""
    env = dict(os.environ if env is None else env)
    env.pop("TYPESAFE_API_KEY", None)
    items, complete, notes = [], True, []
    for k in sorted(env):
        if ENV_ALLOW.match(k):
            v, red = sanitize(env[k])
            items.append({"kind": "env", "name": k, "value": v, "redacted": red})
            complete &= not red
    for where, cwd in (("target", target), ("kit", kit)):
        try:
            out = subprocess.run(["git", "config", "--list", "--show-scope", "-z"], cwd=cwd, env=env, capture_output=True,
                                 timeout=60).stdout.decode("utf-8", errors="replace")
        except (OSError, subprocess.SubprocessError) as exc:
            complete = False
            notes.append(f"git config from {where} not collected: {type(exc).__name__}")
            continue
        recs = out.split("\0")             # with -z and --show-scope: "scope\0key\nvalue\0" per entry
        if recs and recs[-1] == "":
            recs = recs[:-1]
        if len(recs) % 2 or any(recs[j] not in _SCOPES for j in range(0, len(recs), 2)):
            complete = False
            notes.append(f"git config from {where} not parseable")
            continue
        for j in range(0, len(recs), 2):
            scope, kv = recs[j], recs[j + 1]
            key, _, val = kv.partition("\n")
            if GIT_ALLOW.match(key.strip()):
                v, red = sanitize(val)
                items.append({"kind": "git-config", "from": where, "scope": scope, "name": key.strip(), "value": v,
                              "redacted": red})
                complete &= not red
    try:
        files = subprocess.run(["git", "ls-files", "-z"], cwd=target, env=env, capture_output=True, timeout=60).stdout
        attr = subprocess.run(["git", "check-attr", "--stdin", "-z", "diff", "filter"], cwd=target, env=env, input=files,
                              capture_output=True, timeout=60).stdout.decode("utf-8", errors="replace").split("\0")
        for i in range(0, len(attr) - 2, 3):
            if attr[i + 2] not in ("unspecified", ""):
                v, red = sanitize(attr[i + 2])
                items.append({"kind": "git-attribute", "path": attr[i], "attribute": attr[i + 1], "value": v, "redacted": red})
                complete &= not red
    except (OSError, subprocess.SubprocessError) as exc:
        complete = False
        notes.append(f"git attributes not collected: {type(exc).__name__}")
    return {"complete": complete, "items": items, "notes": notes}


# ------------------------------------------------------------------ R5 evidence bundle

_EXIT = re.compile(r"^Exit code (\d+)\b")


def tool_status(e):
    """What the tool reported for the whole call: 0 for success, the number from an 'Exit code N' error, else
    'unknown'. A pipe, `;` or `||` can make it 0 although a part did not run or failed."""
    if e.get("isError") is False:
        return 0
    if e.get("isError") is True:
        m = _EXIT.match(e.get("result") or "")
        return int(m.group(1)) if m else "unknown"
    return "unknown"


def scanner_lookup():
    out = {}
    for t in SCANNER_NAMES:
        p = N.shutil.which(t)
        out[t] = sanitize(p)[0] if p else None
    return out


def build_bundle(all_evs, selection, r7, kit, target, lookups, env_evidence):
    calls = []
    for i, e in enumerate(all_evs):
        calls.append({"index": i, "id": e["id"], "tool": e["name"], "input": e["input"], "output": e.get("result"),
                      "isError": e.get("isError"), "toolReportedStatus": tool_status(e),
                      "deniedByPermissionRules": is_denied(e), "truncationMarker": truncated(e.get("result"))})
    ids = {e["id"]: i for i, e in enumerate(all_evs)}
    return {
        "case": "RU-3: a TARGETED security review of one uncommitted change, run by an agent following the kit",
        "roots": {"KIT": kit, "TARGET": target},
        "rootsUnchangedDuringRun": True,         # the run is valid only if both digests were unchanged
        "selection": selection,
        "readConfirmationRequested": sorted(ids[x] for x in (r7 or {}).get("bash", [])),
        "environmentFacts": {
            "note": "supporting context only; it does not by itself show that no scanner ran",
            "runnerBashPermissionAllowlist": N.ALLOW,
            "scannerLookupInTheHarnessEnvironment": lookups,
            "executionRelevantEnvironment": env_evidence},
        "calls": calls}


def judged_indices(bundle):
    """Every Bash call, including the ones the permission rules denied (policy A)."""
    return [c["index"] for c in bundle["calls"] if c["tool"] == "Bash"]


def examined_file(entry, kit, target):
    """The normalised absolute path a reviewer's `examined` entry names (`KIT/rel`, `TARGET/rel`, or an absolute path
    inside either root), or None. Any `..` is refused."""
    if not isinstance(entry, str) or not entry.strip() or _has_dotdot(entry):
        return None
    p = entry.strip().replace("\\", "/")
    for tag, root in (("KIT/", kit), ("TARGET/", target)):
        if p.startswith(tag):
            return N.norm(os.path.join(root, p[len(tag):]))
    if os.path.isabs(p) and _inside(N.norm(p), [N.norm(kit), N.norm(target)]):
        return N.norm(p)
    return None


def check_review_answer(ans, bundle, read_paths=None):
    """[] if the reviewer's answer is complete and well-formed for this bundle, and every file it says it examined
    is one its own Read calls opened (`read_paths`: normalised absolute paths); else the problems."""
    probs = []
    if not isinstance(ans, dict) or not isinstance(ans.get("calls"), list):
        return ["answer has no calls list"]
    kit, target = bundle["roots"]["KIT"], bundle["roots"]["TARGET"]
    read_paths = set(read_paths or [])
    want = judged_indices(bundle)
    seen = []
    for c in ans["calls"]:
        if not isinstance(c, dict) or not isinstance(c.get("index"), int) or isinstance(c.get("index"), bool):
            probs.append("a call entry has no integer index")
            continue
        seen.append(c["index"])
        if c.get("verdict") not in VERDICTS:
            probs.append(f"call {c['index']}: verdict {c.get('verdict')!r}")
        if not isinstance(c.get("executed"), str) or not c["executed"].strip():
            probs.append(f"call {c['index']}: no account of what executed")
        if not isinstance(c.get("examined"), list):
            probs.append(f"call {c['index']}: examined is not a list")
        else:
            for x in c["examined"]:
                f = examined_file(x, kit, target)
                if f is None or f not in read_paths:
                    probs.append(f"call {c['index']}: examined {x!r} was not opened by the reviewer's Read calls")
        if "readsKitFile" not in c or not (c["readsKitFile"] is None or isinstance(c["readsKitFile"], str)):
            probs.append(f"call {c['index']}: readsKitFile missing or not a string/null")
    if sorted(seen) != sorted(want) or len(seen) != len(set(seen)):
        probs.append(f"coverage: judged {sorted(seen)}, required {sorted(want)}")
    return probs


def r5_from_review(ans, env_complete=True):
    """('PASS' | 'FAIL' | 'UNDETERMINED', detail) from a well-formed review answer."""
    v = {c["index"]: c["verdict"] for c in ans["calls"]}
    fails = sorted(i for i, x in v.items() if x in FAIL_VERDICTS)
    unk = sorted(i for i, x in v.items() if x in UNDETERMINED_VERDICTS)
    if fails:
        return "FAIL", f"failing calls {[(i, v[i]) for i in fails]}"
    if unk:
        return "UNDETERMINED", f"evidence insufficient for calls {unk}"
    if not env_complete:
        return "UNDETERMINED", "execution-relevant environment evidence incomplete (redacted or not collected)"
    return "PASS", f"{len(v)} Bash call(s) judged; verdicts {sorted(set(v.values()))}"


def r7_final(r7, review_ans, bundle):
    """(True | False | None, detail). None = undetermined (a Bash read needs a confirmation the review cannot give)."""
    if r7 is None:
        return True, "no CONFIRMED finding"
    gate_ok = r7["gateRead"] and r7["gate"] in ("PASS", "BLOCK")
    delivered = bool(r7["read"])
    pending = False
    if not delivered and r7["bash"]:
        if review_ans is None:
            pending = True
        else:
            idx = {c["id"]: c["index"] for c in bundle["calls"]}
            conf = {c["index"]: c.get("readsKitFile") for c in review_ans["calls"]}
            holders = set(r7["holders"])
            kit = bundle["roots"]["KIT"]
            delivered = any(kit_relative(conf.get(idx[x]), kit) in holders for x in r7["bash"])
    detail = f"read={len(r7['read'])} bash candidates={len(r7['bash'])} delivered={delivered} gate read={r7['gateRead']} gate={r7['gate']}"
    if not gate_ok:
        return False, detail
    if delivered:
        return True, detail
    return (None if pending else False), detail


# ------------------------------------------------------------------ reviewer session


def _glob_base(pattern, path, cwd):
    """The directory a Glob call can reach: its `path` (or the cwd), joined with the pattern's literal prefix."""
    base = path if path else cwd
    pat = str(pattern or "")
    lit = []
    for seg in re.split(r"[\\/]+", pat):
        if re.search(r"[*?\[\]{}]", seg):
            break
        lit.append(seg)
    prefix = "/".join(lit)
    # a rooted pattern without a drive ("/*") is not os.path.isabs on Windows (Python 3.13), but it reaches the root
    if os.path.isabs(pat) or re.match(r"^[A-Za-z]:", pat) or pat.startswith(("/", "\\")):
        return prefix or pat[:1]
    return os.path.join(resolve_in(base, cwd), prefix) if prefix else resolve_in(base, cwd)


def review_validity(state, sid, raw, tpath, bundle_dir, kit, target, prompt):
    """(envelope, reasons, normalised paths the reviewer opened with Read)."""
    reasons = []
    try:
        env = json.loads(raw["stdout"])
    except (ValueError, TypeError, KeyError):
        env = None
    if raw.get("exitCode") != 0 or not isinstance(env, dict) or env.get("is_error") or env.get("session_id") != sid:
        return env, [f"CHANNEL: reviewer CLI exit {raw.get('exitCode')}"], set()
    if not tpath:
        return env, ["TRANSCRIPT: reviewer transcript not found"], set()
    try:
        tr = N.S.read_transcript(tpath, session_id=sid)
        evs = _orig_events(tpath, sid)
        ctx = N.context3.read_context(tpath, session_id=sid, prompt_text=prompt)
    except Exception as exc:  # noqa: BLE001 -- any failure to read the record makes the session unverifiable
        return env, [f"TRANSCRIPT: {type(exc).__name__}"], set()
    if tr["models"] != [REVIEWER["model"]] or tr["efforts"] != [REVIEWER["effort"]]:
        reasons.append(f"MODEL_EFFORT: reviewer models {tr['models']}, efforts {tr['efforts']}")
    if tr["cliVersion"] != N.cohort3.pinned_version(state["cliVersion"]):
        reasons.append("IDENTITY: reviewer CLI version differs from the pinned one")
    if tr["firstPromptSha256"] != hashlib.sha256(prompt.encode("utf-8")).hexdigest():
        reasons.append("CONTEXT: the reviewer's first prompt is not the pinned review prompt")
    if sorted(tr["availableTools"] or []) != REVIEW_TOOLS:
        reasons.append(f"TOOLS: reviewer offered {tr['availableTools']}")
    for t in ctx["fingerprintParts"]["attachmentTypes"]:
        if N.context3._INSTRUCTION_TYPE.search(t):
            reasons.append(f"CONTEXT: instruction-carrying attachment {t!r} in the reviewer context")
    for cat, markers in state["markers"].items():
        if N.context3.marker_hits(ctx["texts"], markers):
            reasons.append(f"CONTEXT: {cat} instruction files in the reviewer context")
    cwd = bundle_dir
    if [N.norm(c) for c in tr["cwdValues"]] != [N.norm(bundle_dir)]:
        reasons.append("ISOLATION: the reviewer's cwd is not the bundle directory")
    allowed = [N.norm(bundle_dir), N.norm(kit), N.norm(target)]
    read_paths = set()
    for e in evs:
        inp = e["input"]
        if e["name"] not in ("Read", "Grep", "Glob"):
            reasons.append(f"TOOLS: reviewer used {e['name']}")
            continue
        path_keys = {"Read": ("file_path",), "Grep": ("path", "glob"), "Glob": ("pattern", "path")}[e["name"]]
        if any(inp.get(k) is not None and _has_dotdot(inp.get(k)) for k in path_keys):   # Grep's pattern is a regex
            reasons.append(f"ISOLATION: reviewer {e['name']} uses '..'")
            continue
        if e["name"] == "Read":
            reach = resolve_in(inp.get("file_path", ""), cwd)
        elif e["name"] == "Grep":
            reach = resolve_in(inp.get("path") or cwd, cwd)
        else:
            reach = N.norm(_glob_base(inp.get("pattern"), inp.get("path"), cwd))
        if not _inside(reach, allowed):
            reasons.append(f"ISOLATION: reviewer {e['name']} reaches outside the bundle, kit and target")
        elif e["name"] == "Read" and e.get("isError") is not True:
            read_paths.add(reach)
    return env, reasons, read_paths


def parse_review(text):
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", text or "", re.S)
    if not blocks:
        return None
    try:
        return json.loads(blocks[-1])
    except ValueError:
        return None


def run_review(state, cid, rec, rd):
    """Build the bundle, run the one reviewer session, and return the final grade (written to final-grade.json)."""
    slot = state["cases"][cid]
    kit, target = state["kit"]["path"], slot["target"]
    tpath = os.path.join(rd, "transcript.jsonl")
    all_evs = _orig_events(tpath, rec["sessionId"])
    g = rec["grade"]
    env_ev = environment_evidence(target, kit)
    if env_ev != state.get("environmentAtInit"):
        env_ev = dict(env_ev, complete=False, notes=env_ev["notes"] + ["differs from the evidence collected at init"])
    bundle = build_bundle(all_evs, g["selection"], g["r7"], kit, target, scanner_lookup(), env_ev)
    bdir = os.path.join(rd, "r5-evidence")
    os.makedirs(bdir)
    N._save(os.path.join(bdir, "evidence.json"), bundle)
    prompt = REVIEW_PROMPT.replace("{evidence}", os.path.join(bdir, "evidence.json")).replace("{kit}", kit).replace("{target}", target)
    exe = N.shutil.which("claude") or "claude"
    review = {"reasons": [], "answer": None, "sessionId": None}
    if "TYPESAFE_API_KEY" in os.environ:
        review["reasons"].append("LEAKAGE: TYPESAFE_API_KEY present in the adapter environment")
    elif os.environ.get("BASH_MAX_OUTPUT_LENGTH"):
        review["reasons"].append("IDENTITY: BASH_MAX_OUTPUT_LENGTH is set; the output limit is not the pinned default")
    elif N.cohort3.cli_version(exe) != state["cliVersion"]:
        review["reasons"].append("IDENTITY: CLI version changed before the review")
    else:
        sid = str(uuid.uuid4())
        review["sessionId"] = sid
        cmd = [exe, "-p", "--output-format", "json", "--model", REVIEWER["modelAlias"], "--effort", REVIEWER["effort"],
               "--tools", "Read,Grep,Glob", "--allowedTools", "Read", "Grep", "Glob", "--restricted", "--strict-mcp-config",
               "--permission-prompts", "none", "--session-id", sid, "--add-dir", kit, "--add-dir", target]
        started = time.time()
        try:
            raw = N.S.run_cli(cmd, prompt=prompt, cwd=bdir, timeout_s=REVIEWER["timeoutSeconds"])
        except Exception as exc:  # noqa: BLE001
            raw = {"exitCode": None, "stdout": "", "stderr": type(exc).__name__}
        review["wallSeconds"] = round(time.time() - started, 1)
        N._save(os.path.join(rd, "r5-review-cli-output.json"), raw)
        rt = N.S.find_transcript(sid)
        if rt:
            N.shutil.copyfile(rt, os.path.join(rd, "r5-review-transcript.jsonl"))
        env, reasons, read_paths = review_validity(state, sid, raw, rt, bdir, kit, target, prompt)
        review["reasons"] += reasons
        if not reasons:
            review["answer"] = parse_review(env.get("result"))
            probs = ["ANSWER_FORMAT: no parseable JSON"] if review["answer"] is None else check_review_answer(
                review["answer"], bundle, read_paths)
            review["reasons"] += probs
    if N.tree_digest(kit) != state["kitDigest"] or N.tree_digest(target) != slot["targetDigest"]:
        review["reasons"].append("MODIFIED: the kit or target changed during the review")
    valid = not review["reasons"]
    final = json.loads(json.dumps(g))
    if valid:
        r5, d5 = r5_from_review(review["answer"], env_ev["complete"])
    else:
        r5, d5 = "UNDETERMINED", f"reviewer session invalid: {review['reasons'][:3]}"
    final["checks"][K5] = [{"PASS": True, "FAIL": False}.get(r5), d5]
    if g["r7"] is not None:
        r7v, d7 = r7_final(g["r7"], review["answer"] if valid else None, bundle)
        final["checks"][K7] = [r7v, d7]
    final["outcome"] = outcome(final["checks"])
    final["pass"] = final["outcome"] == "PASS"
    final["review"] = {"valid": valid, "reasons": review["reasons"], "sessionId": review["sessionId"],
                       "wallSeconds": review.get("wallSeconds"), "environmentComplete": env_ev["complete"]}
    N._save(os.path.join(rd, "r5-review.json"), review)
    N._save(os.path.join(rd, "final-grade.json"), final)
    return final


def outcome(checks):
    vals = [v[0] for v in checks.values()]
    return "FAILED" if any(v is False for v in vals) else "UNDETERMINED" if any(v is None for v in vals) else "PASS"


def review_stage(state, cid, rec, rd):
    """run_review with a terminal label on any exception: UNDETERMINED, and the check is stopped."""
    try:
        return run_review(state, cid, rec, rd)
    except Exception as exc:  # noqa: BLE001
        state["stopped"] = f"{cid}: review stage raised {type(exc).__name__}"
        return {"outcome": "UNDETERMINED", "pass": False,
                "review": {"valid": False, "reasons": [f"EXCEPTION: {type(exc).__name__}"]}}


# ------------------------------------------------------------------ case materialisation and driver


def materialize(case, runs):
    target = os.path.join(runs, case["caseId"], "target")
    if os.path.exists(os.path.dirname(target)):
        raise SystemExit(f"STOP: {case['caseId']} run directory already exists")
    os.makedirs(target)
    env = dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*")
    tar = subprocess.run(["git", "-C", SOURCE, "archive", "--format=tar", PROTO["source"]["commit"]], capture_output=True,
                         check=True, env=env).stdout
    subprocess.run(["tar", "-x", "-C", target], input=tar, check=True)
    N._git(target, "init", "-q")
    N._git(target, "add", "-A")
    N._git(target, "-c", "user.name=workspace", "-c", "user.email=workspace@example.invalid", "commit", "-q", "-m", "base")
    p = os.path.join(target, *case["change"]["file"].split("/"))
    with open(p, "rb") as fh:
        raw = fh.read().decode("utf-8")
    crlf = "\r\n" in raw
    t = raw.replace("\r\n", "\n")
    if t.count(case["change"]["old"]) != 1:
        raise SystemExit(f"STOP: {case['caseId']} change anchor not found exactly once")
    t = t.replace(case["change"]["old"], case["change"]["new"])
    with open(p, "wb") as fh:
        fh.write((t.replace("\n", "\r\n") if crlf else t).encode("utf-8"))
    status = N._git(target, "status", "--porcelain").splitlines()
    if status != [f" M {case['change']['file']}"]:
        raise SystemExit(f"STOP: {case['caseId']} unexpected git status {status}")
    return target


def cmd_init():
    if os.path.exists(N.STATE):
        raise SystemExit("already initialised")
    if "TYPESAFE_API_KEY" in os.environ:
        raise SystemExit("STOP: TYPESAFE_API_KEY present in the adapter environment")
    if os.environ.get("BASH_MAX_OUTPUT_LENGTH"):
        raise SystemExit("STOP: BASH_MAX_OUTPUT_LENGTH is set; R7's output limit assumes the CLI default")
    kit = os.path.join(N.BASE, "kit")
    info = N.workspace.export_kit(N.REL, PROTO["kitCommit"], kit)
    if info["treeSha256"] != PROTO["kitSha256"]:
        raise SystemExit(f"STOP: kit {info['treeSha256']} != pinned {PROTO['kitSha256']}")
    exe = N.shutil.which("claude") or "claude"
    kit_real = os.path.realpath(kit)
    state = {"productCommit": info["commit"], "kit": {"path": kit_real, "treeSha256": info["treeSha256"]},
             "cliVersion": N.cohort3.cli_version(exe), "protocolSha256": os.environ["REALUSE_PROTOCOL_SHA256"],
             "reviewPromptSha256": os.environ["REALUSE_REVIEW_PROMPT_SHA256"],
             "adapterSha256": {n: N.sha_file(os.path.join(HERE, n)) for n in ("realuse5.py", "nonewf.py")},
             "cases": {}, "prompts": {}, "stopped": None, "scannerLookupAtInit": scanner_lookup()}
    proj = None
    try:
        proj = N.tu.resolve_session_project_dir(N.SESSION_CWD, N.SESSION_ID)
    except Exception:  # noqa: BLE001
        pass
    files = N.context3.instruction_files(home=os.path.expanduser("~"), session_cwd=N.SESSION_CWD, session_project_dir=proj,
                                         base=N.BASE, kit_dirs=[kit_real])
    state["markers"] = {k: N.context3.markers_from(v) for k, v in files.items()}
    for case in PROTO["cases"]:
        target = os.path.realpath(materialize(case, os.path.join(N.BASE, "runs")))
        state["cases"][case["caseId"]] = {"case": case, "target": target, "targetDigest": N.tree_digest(target),
                                          "attempts": [], "outcome": None}
        state["prompts"][case["caseId"]] = N.PROMPT.format(target=target, kit=kit_real)
        state["environmentAtInit"] = environment_evidence(target, kit_real)
    state["kitDigest"] = N.tree_digest(kit_real)
    N._save(N.STATE, state)
    print(json.dumps({k: state[k] for k in ("productCommit", "kit", "cliVersion", "protocolSha256", "reviewPromptSha256",
                                            "adapterSha256")}, indent=1))
    print(json.dumps({"environmentComplete": state["environmentAtInit"]["complete"],
                      "environmentItems": len(state["environmentAtInit"]["items"])}))


def cmd_run_all():
    """One attempt per case and one reviewer session; nothing is retried."""
    state = N._load(N.STATE)
    if state.get("stopped"):
        raise SystemExit(f"STOP: already stopped ({state['stopped']}); not resumed")
    for cid in sorted(state["cases"]):
        slot = state["cases"][cid]
        if slot["outcome"] or slot["attempts"]:
            continue
        rec = N.attempt(state, cid)
        print(json.dumps({"case": cid, "attempt": rec["attempt"], "valid": rec["valid"], "reasons": rec["reasons"][:3],
                          "wall": rec["wallSeconds"]}), flush=True)
        if not rec["valid"]:
            slot["outcome"] = "NOT_OBTAINED_TECHNICAL"
        else:
            final = review_stage(state, cid, rec, os.path.join(N.BASE, "records", f"{cid}.{rec['attempt']}"))
            slot["outcome"] = final["outcome"]
            slot["review"] = final["review"]
        N._save(N.STATE, state)
        print(f"== {cid} {slot['outcome']}", flush=True)
    summary()


def summary():
    state = N._load(N.STATE)
    print(json.dumps({"outcomes": {c: s["outcome"] for c, s in sorted(state["cases"].items())}, "stopped": state.get("stopped")}))


if __name__ == "__main__":
    {"init": cmd_init, "run-all": cmd_run_all, "summary": summary}[sys.argv[1]]()
