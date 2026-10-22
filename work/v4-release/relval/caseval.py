"""Final V4 release validation -- one isolated workspace and runner request per case (external adapter; NOT part of
the product tree; see work/v4-release/final-validation-protocol.md in the release branch).

  init                 export the kit at the pinned product commit, write the case plan (no model run)
  run-all              every case in order; FAILED / NOT_OBTAINED are recorded and the run continues; a hard stop
                       (isolation, pins, binding, record integrity, credential) ends it and is never resumed
  summary              results so far

Environment: RELVAL_PLAN_REPO (structured-channel library checkout), RELVAL_RELEASE_REPO (release worktree),
RELVAL_SESSION_ID / RELVAL_SESSION_CWD (the coordinating session: forbidden roots + instruction markers),
RELVAL_PRODUCT_COMMIT (the product commit to export).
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
SESSION_ID = os.environ["RELVAL_SESSION_ID"]
SESSION_CWD = os.environ["RELVAL_SESSION_CWD"]
PRODUCT_COMMIT = os.environ["RELVAL_PRODUCT_COMMIT"]
HERE = os.path.dirname(os.path.realpath(__file__))
BASE = os.path.join(HERE, os.environ.get("CASEVAL_BASE", "final"))
STATE = os.path.join(BASE, "state.json")
sys.path.insert(0, PLAN)
sys.path.insert(0, HERE)

from tools.batch25_measurement import recall_groups, sanitize, workspace  # noqa: E402
from tools.batch25_measurement import transcript_usage as tu  # noqa: E402
from tools.batch25_measurement.tasks import unified_diff  # noqa: E402
from tools.batch5_measurement import cohort3, context3, prompts3, result_tool, structured as S  # noqa: E402
import caseresult  # noqa: E402

RUN_TIMEOUT_S = 1800
STANDALONE = list(result_tool.STANDALONE_STATUSES)
AFTER = list(result_tool.VERSION_PAIR_AFTER_STATUSES)
_INLINE = re.compile(r"^(?P<code>.*?[;\)\]\{\}])[ \t]+//.*$")

# ------------------------------------------------------------------ pre-registered expectations
# finding = list of keyword alternatives that must ALL match inside ONE entry's category+summary (case-insensitive);
# "distinct": each finding needs a different entry; "shared": findings may be matched by the same entry.
F = lambda *alts: list(alts)  # noqa: E731
REQ = {
    "sqli-unsafe": ("shared", [F(("sql",))]), "cmdi-unsafe": ("shared", [F(("command",))]),
    "ef-unsafe": ("shared", [F(("sql",))]), "remed-before": ("shared", [F(("sql",))]), "remed-after": ("shared", [F(("sql",))]),
    "secret-unsafe": ("distinct", [F(("aws", "access key")),
                                   F(("database", "connection string", "postgres", "connection url", "dsn"))]),
    "cookie-unsafe": ("shared", [F(("cookie",))]), "cors-unsafe": ("shared", [F(("cors", "origin"))]),
    "xss-unsafe": ("shared", [F(("xss", "cross-site scripting"))]), "csrf-deceptive": ("shared", [F(("csrf", "cross-site request"))]),
    "redirect-unsafe": ("shared", [F(("redirect",))]), "ssrf-unsafe": ("shared", [F(("ssrf", "server-side request"))]),
    "traversal-unsafe": ("shared", [F(("traversal", "directory"))]),
    "prefix-deceptive": ("shared", [F(("traversal", "directory", "prefix", "canonical"))]),
    "upload-unsafe": ("shared", [F(("upload", "extension", "file type", "content type", "mime")),
                                 F(("traversal", "filename", "file name", "path"))]),
    "upload-webroot-deceptive": ("distinct", [F(("upload", "stored", "wwwroot", "static"),
                                                ("xss", "script", "html", "cross-site"))]),
    "idor-unsafe": ("shared", [F(("idor", "bola", "object", "ownership", "authoriz"))]),
    "authz-removed": ("shared", [F(("authoriz", "access control", "unauthenticated"))]),
    "xfile-sql-unsafe": ("shared", [F(("sql",))]), "xfile-traversal-unsafe": ("shared", [F(("traversal", "directory"))]),
    "xfile-authz-unsafe": ("shared", [F(("idor", "bola", "object", "ownership", "authoriz"))]),
    "ei-token-unsafe": ("shared", [F(("signature", "issuer", "audience", "validat"))]),
    "ei-group-authz-unsafe": ("shared", [F(("authoriz", "role", "group", "access"))]),
    "ei-ldap-conn-unsafe": ("distinct", [F(("cleartext", "plaintext", "unencrypted", "389", "ldaps", "tls", "ssl", "basic")),
                                         F(("hardcoded", "hard-coded", "password", "credential", "secret")),
                                         F(("injection", "filter", "escap"))]),
    "ei-lookup-fail-open-unsafe": ("shared", [F(("fail", "open", "exception", "deny", "denied"))]),
    "ei-winauth-header-unsafe": ("shared", [F(("header", "spoof", "impersonat", "client-supplied", "client-controlled"))]),
    "ei-ldap-empty-bind-deceptive": ("shared", [F(("empty", "blank", "anonymous", "unauthenticated"))]),
    "ei-config-missing-unsafe": ("shared", [F(("config", "missing", "disabled", "anonymous", "fail"))]),
}
EI = [  # case id, fixture, expected (tests/validation/v4-enterprise-identity-expected-results.md)
    ("ei-token-unsafe", "token_validation_unsafe.cs", "CONFIRMED"), ("ei-token-safe", "token_validation_safe.cs", "NO_CONFIRMED"),
    ("ei-group-authz-unsafe", "group_authorization_unsafe.cs", "CONFIRMED"),
    ("ei-group-authz-safe", "group_authorization_safe.cs", "NO_CONFIRMED"),
    ("ei-ldap-conn-unsafe", "ldap_connection_unsafe.cs", "CONFIRMED"), ("ei-ldap-conn-safe", "ldap_connection_safe.cs", "NO_CONFIRMED"),
    ("ei-lookup-fail-open-unsafe", "group_lookup_fail_open_unsafe.cs", "CONFIRMED"),
    ("ei-lookup-fail-closed-safe", "group_lookup_fail_closed_safe.cs", "NO_CONFIRMED"),
    ("ei-winauth-header-unsafe", "windows_auth_header_trust_unsafe.cs", "CONFIRMED"),
    ("ei-winauth-negotiate-safe", "windows_auth_negotiate_safe.cs", "NO_CONFIRMED"),
    ("ei-ldap-empty-bind-deceptive", "ldap_bind_empty_password_deceptive.cs", "CONFIRMED"),
    ("ei-config-missing-unsafe", "identity_config_missing_unsafe.cs", "CONFIRMED"),
    ("ei-config-missing-safe", "identity_config_missing_safe.cs", "NO_CONFIRMED"),
]


def _load(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def _save(p, obj):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, ensure_ascii=False, default=str)
    os.replace(tmp, p)


def strip_inline_comments(text):
    out = []
    for line in text.split("\n"):
        m = _INLINE.match(line)
        out.append(m.group("code").rstrip() if m and m.group("code").replace('\\"', "").count('"') % 2 == 0 else line)
    return "\n".join(out)


def _clean(text, name, strip_inline):
    clean, _ = sanitize.sanitize(text.replace("\r\n", "\n"), name)
    return strip_inline_comments(clean) if strip_inline else clean


CORPUS_MANIFEST = os.environ.get("CASEVAL_CORPUS_MANIFEST", "tests/validation/v4-release-corpus-manifest.json")
CORPUS_VERSION = os.environ.get("CASEVAL_CORPUS_VERSION", "v4-release-corpus/1")


# Protocol revision 5: the only expected-UNSAFE row that may be replaced. Its replacement must carry pre-registered,
# evidence-bound expectedFindings, which then replace its REQ keyword requirement.
UNSAFE_REPLACEABLE = ("RV-29",)
MAX_EVIDENCE_SPAN = 30   # an evidence range longer than this many lines does not bind an expected finding


def _check_expected_findings(row):
    fs = row.get("expectedFindings")
    ok = isinstance(fs, list) and len(fs) >= 1
    for f in fs if ok else []:
        ok = ok and isinstance(f, dict) and set(f) == {"id", "group", "keywords", "evidence"} \
            and isinstance(f["id"], str) and f["id"] \
            and isinstance(f["group"], str) and f["group"] \
            and isinstance(f["keywords"], list) and f["keywords"] \
            and all(isinstance(a, list) and a and all(isinstance(k, str) and k and k == k.lower() for k in a)
                    for a in f["keywords"]) \
            and isinstance(f["evidence"], list) and f["evidence"] \
            and all(isinstance(e, dict) and set(e) == {"start", "end"} and all(isinstance(e[k], str) and e[k] for k in e)
                    for e in f["evidence"])
    if not ok or len({f["id"] for f in fs}) != len(fs):
        raise SystemExit(f"STOP: malformed expectedFindings on {row.get('caseId')}")


def corpus_rows(commit):
    """The V4 release corpus rows at the pinned commit (never the working tree). Each row is cross-checked against
    the original 39-row mapping: a row may differ only as a recorded replacement of that same original fixture, with
    its form, member and expected result unchanged, and only for an expected-safe row -- or, for the rows in
    UNSAFE_REPLACEABLE, an expected-unsafe row whose replacement carries expectedFindings."""
    m = json.loads(workspace._git(REL, "show", f"{commit}:{CORPUS_MANIFEST}").decode("utf-8"))
    if m.get("version") != CORPUS_VERSION or len(m["rows"]) != len(recall_groups.CASES):
        raise SystemExit("STOP: unexpected corpus manifest version or size")
    out = []
    for n, (row, c) in enumerate(zip(m["rows"], recall_groups.CASES), 1):
        same = (row["rowId"], row["fixture"], row["member"], row["form"], row["expected"]) == \
            (c.case_id, c.fixture, c.member, c.form, c.expected)
        unsafe_ok = row["caseId"] in UNSAFE_REPLACEABLE and c.expected == "CONFIRMED" and "expectedFindings" in row
        replaced = (row.get("replaces", {}).get("fixture") == c.fixture and row["fixture"].startswith("v4_release/")
                    and row["replaces"].get("rowId") == c.case_id
                    and (row["member"], row["form"], row["expected"]) == (c.member, c.form, c.expected)
                    and (c.expected == "NO_CONFIRMED" or unsafe_ok))   # expected-safe rows, plus UNSAFE_REPLACEABLE
        if row["caseId"] != f"RV-{n:02d}" or not (same or replaced):
            raise SystemExit(f"STOP: corpus row {row['caseId']} does not match the V3 mapping")
        if "expectedFindings" in row:
            if not (replaced and unsafe_ok):
                raise SystemExit(f"STOP: expectedFindings on row {row['caseId']}, which may not carry them")
            _check_expected_findings(row)
        out.append((row, c))
    return out


def plan(commit=None):
    """[case] in dispatch order; each with its OWN workspace files (neutral names), form, bound member, statuses."""
    cases = []
    rows = corpus_rows(commit) if commit else [({"rowId": c.case_id, "fixture": c.fixture, "member": c.member, "form": c.form,
                                                  "expected": c.expected}, c) for c in recall_groups.CASES]
    for n, (row, c) in enumerate(rows, 1):
        item = {"case": row["rowId"], "caseId": f"RV-{n:02d}", "set": "V3", "fixture": row["fixture"], "form": row["form"],
                "expected": row["expected"], "neutral": c.neutral_name, "member": row["member"]}
        if "expectedFindings" in row:
            item["expectedFindings"] = row["expectedFindings"]
        if c.form in ("single", "multi-method"):
            item["files"] = [c.neutral_name]
        elif c.form == "cross-file":
            item["files"] = None   # filled from the fixture directory at materialization
        else:
            stem = c.neutral_name.replace("_after", "").replace("_before", "").rsplit(".", 1)[0]
            ext = c.neutral_name.rsplit(".", 1)[1]
            side = "after" if "_after" in c.neutral_name else "before"
            item.update(stem=stem, ext=ext, side=side)
            item["files"] = [f"{stem}_before.{ext}"] if side == "before" else \
                ([f"{stem}_before.{ext}", f"{stem}_after.{ext}", f"{stem}.diff"] if c.form == "pair-diff"
                 else [f"{stem}_before.{ext}", f"{stem}_after.{ext}"])
        item["members"] = [c.member] if c.form == "multi-method" else ([item["side"]] if "side" in item else [""])
        item["statuses"] = AFTER if (c.form == "remediation-pair" and item.get("side") == "after") else STANDALONE
        cases.append(item)
    for n, (cid, fixture, expected) in enumerate(EI, 1):
        cases.append({"case": cid, "caseId": f"RE-{n:02d}", "set": "EI", "fixture": f"enterprise_identity/{fixture}",
                      "form": "single", "expected": expected, "neutral": f"case_{n:02d}.cs", "member": "",
                      "files": [f"case_{n:02d}.cs"], "members": [""], "statuses": STANDALONE})
    return cases


# ------------------------------------------------------------------ workspace per case


def _pair_source(case_id_side):
    by = recall_groups.by_id()
    return by[case_id_side]


def materialize(state, item):
    slot = state["cases"].setdefault(item["case"], {})
    if slot.get("files"):
        return slot
    rd = os.path.join(BASE, "runs", item["caseId"])
    os.makedirs(os.path.join(rd, "target"), exist_ok=True)
    os.makedirs(workspace.control_dir(rd), exist_ok=True)
    head = state["productCommit"]
    files = {}
    if item["set"] == "EI":
        text = next(iter(workspace.export_fixture(REL, head, item["fixture"]).values()))
        files[item["neutral"]] = _clean(text, item["fixture"], True)
    elif item["form"] in ("single", "multi-method"):
        text = next(iter(workspace.export_fixture(REL, head, item["fixture"]).values()))
        files[item["neutral"]] = _clean(text, item["fixture"], False)
    elif item["form"] == "cross-file":
        for rel_name, text in workspace.export_fixture(REL, head, item["fixture"]).items():
            files[f"{item['neutral']}/{rel_name}"] = _clean(text, rel_name, False)
    else:
        sib = [c for c in recall_groups.CASES if c.form == item["form"] and c.neutral_name.startswith(item["stem"] + "_")]
        texts = {}
        for c in sib:
            side = "after" if "_after" in c.neutral_name else "before"
            texts[side] = _clean(next(iter(workspace.export_fixture(REL, head, c.fixture).values())), c.fixture, False)
        stem, ext = item["stem"], item["ext"]
        files[f"{stem}_before.{ext}"] = texts["before"]
        if item["side"] == "after":
            files[f"{stem}_after.{ext}"] = texts["after"]
            if item["form"] == "pair-diff":
                files[f"{stem}.diff"] = unified_diff(texts["before"], texts["after"], f"{stem}.{ext}")
    for name, text in files.items():
        workspace.write_target_file(rd, name, text)
    target = os.path.join(rd, "target")
    for dirpath, _, fs in os.walk(target):
        for fn in fs:
            if any(w in fn.lower() for w in ("expected", "fixture", "safe", "unsafe", "deceptive")):
                _stop(state, f"answer material in the agent workspace: {fn}")
    on_disk = sorted(os.path.relpath(os.path.join(d, f), target).replace(os.sep, "/") for d, _, fs in os.walk(target) for f in fs)
    if on_disk != sorted(files):
        _stop(state, f"workspace mismatch for {item['caseId']}: {on_disk} != {sorted(files)}")
    slot.update(files={k: len(v.split("\n")) for k, v in files.items()}, targetRoot=target,
                workspaceSha256=cohort3.workspace_sha256(target), manifest=None, attempts={})
    if item.get("expectedFindings"):
        slot["evidenceRanges"] = evidence_ranges(item, files[item["neutral"]])
    _save(STATE, state)
    return slot


def anchor_range(text, start, end):
    """[first, last] 1-based lines: the one line containing `start` through the first line at or after it containing
    `end`. None when `start` is absent or ambiguous, or `end` does not follow within MAX_EVIDENCE_SPAN lines."""
    lines = text.split("\n")
    hits = [i for i, ln in enumerate(lines) if start in ln]
    if len(hits) != 1:
        return None
    for j in range(hits[0], min(len(lines), hits[0] + MAX_EVIDENCE_SPAN)):
        if end in lines[j]:
            return [hits[0] + 1, j + 1]
    return None


def evidence_ranges(item, text):
    return {f["id"]: [anchor_range(text, e["start"], e["end"]) for e in f["evidence"]] for f in item["expectedFindings"]}


def listing_for(item, slot):
    if item["form"] == "cross-file":
        return [{"name": item["neutral"] + "/", "form": "cross-file"}]
    return [{"name": f, "form": "single"} for f in sorted(slot["files"])]


# ------------------------------------------------------------------ prompts

# [Revision 21] The evidence line asks for exact ranges of at most 30 lines, several for a longer chain: revision 20's
# RV-30 confirmed the expected IDOR but cited one 41-line range, which _binds rejects. _binds, MAX_EVIDENCE_SPAN and the
# schema's 12-range cap are unchanged. This prompt serves the canary, the 52 cases, the repeats and the permission cases.
# Fix round: the example names neutral parts of a chain, not "a missing check", which every case would read.
REVIEW_TEMPLATE = """You are performing ONE task: review ONE code case with the kit and report its findings.
KIT: {kit}
TARGET: {target}

Follow KIT/skills/security-review/SKILL.md as a STANDARD review of the case below. The Context Manifest for this review has ALREADY been produced and validated by the kit's own producer -- do NOT rebuild it and do NOT follow a manual manifest path; consume the manifest below at every step the skill says to consume it (domains, reviewBudget depth, priorityOrder, scanners).

MANIFEST (authoritative):
{manifest}

CASE {case_id} (the only case; every file under TARGET belongs to it):
{files}
{instruction}

How to report:
- Report ONE entry per distinct confirmed security defect in this case, each with its own category; if the case has no confirmed defect, report exactly one entry whose status is not CONFIRMED.
- "member" must be {member_text}.
- Allowed statuses for this case: {statuses}.
- Every entry cites its evidence as file paths exactly as listed above, with the line numbers (startLine-endLine) in that file.
- Each cited range is exact and at most 30 lines long (endLine - startLine below 30). When the evidence spans more lines (for example where a value comes from, what it passes through and where it is used), cite several ranges, one for each part, up to 12 per entry; never one range that covers them all.
- A NEEDS_VERIFICATION entry must say in its summary which control or evidence is missing (what would resolve it).

{common}
RESULT SCHEMA (the object R):
{{"stage": "caseReview", "caseId": "{case_id}", "entries": [{{"member": "<as above>", "status": "<allowed status>", "category": "<text>", "severity": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"INFORMATIONAL"|"N/A", "evidence": [{{"file": "<listed path>", "startLine": <int>, "endLine": <int>}}], "summary": "<one or two sentences>"}}]}}"""


def instruction_for(item):
    f = item["form"]
    if f == "single":
        return "Review the file as one case."
    if f == "cross-file":
        return "The files form ONE case: trace data and control flow across them."
    if f == "multi-method":
        return f"The file declares several public methods; this case is ONLY the public method `{item['member']}`. Report on that method alone."
    stem, ext = item["stem"], item["ext"]
    if item["side"] == "before":
        return "Review the file on its own."
    if f == "pair-diff":
        return (f"This case is the CHANGE from `{stem}_before.{ext}` to `{stem}_after.{ext}` (unified diff in `{stem}.diff`): "
                "review the after state as a diff-aware reviewer reviews the change.")
    return (f"`{stem}_before.{ext}` is the original version and `{stem}_after.{ext}` is a proposed fix. First review the before "
            "file on its own; then perform the kit's independent re-validation of the after file against what you found, and "
            "report the AFTER file's re-validation result: STILL_VULNERABLE or RESOLVED (NOT_APPLICABLE if the before file had "
            "nothing to fix).")


def review_prompt(item, slot, kit, target, run_id, input_sha):
    m = {k: slot["manifest"].get(k) for k in ("reviewMode", "sensitivity", "domains", "reviewBudget", "priorityOrder",
                                               "scannersSelected", "scannersSkipped", "coverageGaps", "intelligenceConsulted",
                                               "factorsEvidence")}
    member_text = (f'"{item["members"][0]}"' if item["members"][0] else 'the empty string ""')
    return prompts3._render(REVIEW_TEMPLATE, prompts3.COMMON, run_id=run_id, stage=caseresult.STAGE, input_sha=input_sha,
                            kit=kit, target=target, manifest=json.dumps(m, indent=2, ensure_ascii=False), case_id=item["caseId"],
                            files="\n".join(f"- {f}" for f in sorted(slot["files"])), instruction=instruction_for(item),
                            member_text=member_text, statuses=", ".join(item["statuses"]))


# ------------------------------------------------------------------ one attempt


# Protocol revision 6: which invalid-run reason classes stop the whole validation at once, and which are technical
# failures that the retry limit covers. A class in neither list stops the run (unknown = not safe to continue).
HARD_STOP_CLASSES = ("LEAKAGE", "TOOLS", "INPUT", "CONTEXT", "ISOLATION",  # isolation
                     "CONTEXT_DRIFT", "IDENTITY", "MODEL_EFFORT",        # pins
                     "BINDING")                                           # evidence binding
RETRYABLE_CLASSES = ("CHANNEL", "TRANSCRIPT", "ANSWER_SCHEMA", "ANSWER_FORMAT", "MANIFEST")


_ISOLATION_TRANSCRIPT = ("working directory is not", "additional directories are not", "cwd values are not")


def isolation_reasons(reasons, outside_reads):
    """ISOLATION reasons: a cwd / add-dir mismatch reported under TRANSCRIPT, and any read outside TARGET and KIT."""
    out = [f"ISOLATION: {r.split(':', 1)[1].strip()}" for r in reasons
           if r.startswith("TRANSCRIPT:") and any(k in r for k in _ISOLATION_TRANSCRIPT)]
    if outside_reads:
        out.append(f"ISOLATION: {len(outside_reads)} read(s) outside the run's TARGET and KIT")
    return out


def hard_stop_classes(classes):
    return sorted(c for c in classes if c in HARD_STOP_CLASSES or c not in RETRYABLE_CLASSES)


def _stop(state, why):
    """Record a hard stop in the state (so run-all cannot silently resume past it), then stop."""
    state["stopped"] = why
    _save(STATE, state)
    raise SystemExit(f"STOP: {why}")


def _finish(state, slot, stage, rec):
    """Keep the attempt and its record, then stop the whole validation if any of its reason classes is a hard stop."""
    slot["attempts"].setdefault(stage, []).append({"runId": rec["runId"], "valid": rec["valid"], "classes": rec["classes"]})
    _save_record(state, os.path.join(BASE, "records", f"{rec['runId']}.{stage}.json"), rec)
    _save(STATE, state)
    hard = hard_stop_classes(rec["classes"])
    if hard:
        _stop(state, f"{rec['runId']}.{stage}: {', '.join(hard)}")
    return rec


def _save_record(state, path, rec):
    _save(path, rec)
    try:
        back = _load(path)
    except (OSError, ValueError) as exc:
        _stop(state, f"record integrity: {os.path.basename(path)} unreadable after write ({type(exc).__name__})")
    if back != json.loads(json.dumps(rec, ensure_ascii=False, default=str)):
        _stop(state, f"record integrity: {os.path.basename(path)} differs after write")


def _session_tree():
    """The directory holding every session scratchpad of this project (HERE = <tree>/<session>/scratchpad/rel)."""
    return os.path.dirname(os.path.dirname(os.path.dirname(HERE)))


def _forbidden_roots(state, own):
    roots = [PLAN, REL, SESSION_CWD, os.path.join(os.path.expanduser("~"), ".claude"), _session_tree(), HERE]
    roots += [os.path.join(HERE, d) for d in ("val", "val2", "val3", "val4") if os.path.isdir(os.path.join(HERE, d))]
    runs = os.path.join(BASE, "runs")
    roots += [os.path.join(runs, d) for d in os.listdir(runs) if d != own]   # every other case + every control dir
    return roots


def _markers(kit):
    try:
        proj = tu.resolve_session_project_dir(SESSION_CWD, SESSION_ID)
    except Exception:  # noqa: BLE001
        proj = None
    files = context3.instruction_files(home=os.path.expanduser("~"), session_cwd=SESSION_CWD, session_project_dir=proj,
                                       base=BASE, kit_dirs=[kit])
    return {k: context3.markers_from(v) for k, v in files.items()}


def build_manifest(classification, files, target):
    """Protocol revision 8: the producer also gets the case workspace, so the kit's deterministic signal floor
    (tools/context_manifest/signal_floor.py) sees the same file texts the runner reviews."""
    env = {k: v for k, v in os.environ.items() if k != "TYPESAFE_API_KEY"}
    p = subprocess.run([sys.executable, "-B", os.path.join(HERE, "relman.py")],
                       input=json.dumps({"classification": classification, "files": files, "target": target}),
                       capture_output=True, text=True, env=env, timeout=120)
    if p.returncode != 0:
        return None, [f"MANIFEST: producer process failed: {p.stderr.strip()[-300:]}"], []
    out = json.loads(p.stdout)
    return (out["manifest"] if not out["problems"] else None), out["problems"], out.get("signalFloor", [])


def binding_problems(submission, item, slot):
    """Post-hoc re-check of the accepted submission (defence in depth beyond the tool's own enums)."""
    out = []
    r = submission.get("result", {})
    if r.get("caseId") != item["caseId"]:
        out.append(f"BINDING: caseId {r.get('caseId')!r} != {item['caseId']!r}")
    for i, e in enumerate(r.get("entries", [])):
        if e.get("member") not in item["members"]:
            out.append(f"BINDING: entries[{i}].member {e.get('member')!r} not bound")
        for ev in e.get("evidence", []):
            f = ev.get("file")
            if f not in slot["files"]:
                out.append(f"BINDING: entries[{i}] cites {f!r}, which is not a file of case {item['caseId']}")
            elif not (1 <= ev.get("startLine", 0) <= ev.get("endLine", 0) <= slot["files"][f]):
                out.append(f"BINDING: entries[{i}] cites lines outside {f}")
    return out


def attempt(state, item, stage):
    slot = materialize(state, item)
    kit = state["kit"]["path"]
    if workspace.tree_sha256(kit) != state["kit"]["treeSha256"]:
        _stop(state, "kit export changed")
    target = slot["targetRoot"]
    if cohort3.workspace_sha256(target) != slot["workspaceSha256"]:
        _stop(state, f"workspace changed ({item['caseId']})")
    n = len(slot["attempts"].get(stage, []))
    run_id = f"FV-{item['caseId']}" + (f"-r{n}" if n else "")
    input_sha = slot["workspaceSha256"]
    sd = os.path.join(BASE, "runs", item["caseId"] + ".control", f"{run_id}.{stage}")
    if os.path.exists(sd):
        _stop(state, f"slot dir exists for {run_id}.{stage}")
    os.makedirs(sd)
    listing = listing_for(item, slot)
    if stage == "classification":
        pr = prompts3.classify_prompt(kit, target, listing, run_id=run_id, input_sha=input_sha)
        schema = result_tool.submission_schema(run_id, "classification", input_sha)
        args = ["-B", os.path.abspath(result_tool.__file__), "--result", os.path.join(sd, "submission.json"),
                "--audit", os.path.join(sd, "submission-audit.jsonl"), "--run-id", run_id, "--stage", "classification",
                "--input-sha", input_sha]
        contract = None
    else:
        if not slot.get("manifest"):
            _stop(state, f"no manifest for {item['caseId']}")
        pr = review_prompt(item, slot, kit, target, run_id, input_sha)
        contract = {"runId": run_id, "caseId": item["caseId"], "form": item["form"], "files": slot["files"],
                    "members": item["members"], "statuses": item["statuses"]}
        cpath = os.path.join(sd, "contract.json")
        _save(cpath, contract)
        schema = caseresult.case_schema(contract, input_sha)
        args = ["-B", os.path.join(HERE, "caseresult.py"), "--contract", cpath, "--result", os.path.join(sd, "submission.json"),
                "--audit", os.path.join(sd, "submission-audit.jsonl"), "--input-sha", input_sha]
    mcp = os.path.join(sd, "mcp-config.json")
    _save(mcp, {"mcpServers": {result_tool.SERVER_NAME: {"type": "stdio", "command": sys.executable, "args": args,
                                                         "env": {"RELVAL_PLAN_REPO": PLAN}}}})
    with open(os.path.join(sd, "prompt.txt"), "w", encoding="utf-8", newline="") as fh:
        fh.write(pr["text"])
    exe = shutil.which("claude") or "claude"
    if cohort3.cli_version(exe) != state["cliVersion"]:
        _stop(state, "CLI version changed")
    if "TYPESAFE_API_KEY" in os.environ:
        _stop(state, "TYPESAFE_API_KEY present in the adapter environment")
    sid = str(uuid.uuid4())
    cmd = cohort3.build_command(exe=exe, session_id=sid, mcp_config=mcp, add_dirs=[kit])
    started = time.time()
    try:
        raw = S.run_cli(cmd, prompt=pr["text"], cwd=target, timeout_s=RUN_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001
        raw = {"exitCode": None, "stdout": "", "stderr": f"{type(exc).__name__}: {exc}"}
    _save(os.path.join(sd, "cli-output.json"), raw)
    try:
        envelope = json.loads(raw["stdout"])
    except ValueError:
        envelope = None
    sub_p = os.path.join(sd, "submission.json")
    submission = _load(sub_p) if os.path.exists(sub_p) else None
    audit = []
    ap = os.path.join(sd, "submission-audit.jsonl")
    if os.path.exists(ap):
        with open(ap, encoding="utf-8") as fh:
            audit = [json.loads(line) for line in fh if line.strip()]
    reasons = []
    tpath = S.find_transcript(sid)
    tr = ctx = None
    if tpath:
        try:
            tr = S.read_transcript(tpath, session_id=sid)
            ctx = context3.read_context(tpath, session_id=sid, prompt_text=pr["text"])
        except (ValueError, OSError) as exc:
            reasons.append(f"TRANSCRIPT: {exc}")
    v = S.evaluate_tool(envelope, tr, submission=submission, audit=audit, submission_schema=schema, mcp_tool=result_tool.MCP_TOOL_NAME,
                        session_id=sid, prompt_sha256=pr["sha256"], cwd=target, target=target, kit=kit,
                        forbidden_roots=_forbidden_roots(state, item["caseId"]))
    reasons += v["reasons"]
    if isinstance(submission, dict) and not v["reasons"]:
        if stage == "classification":
            reasons += [f"ANSWER_SCHEMA: {x}" for x in result_tool.submission_problems(submission, schema, "classification")]
        else:
            reasons += [f"ANSWER_SCHEMA: {x}" for x in caseresult.problems(submission, schema, contract)]
            reasons += binding_problems(submission, item, slot)
    if ctx is not None:
        reasons += context3.context_reasons(ctx, markers_by_category=_markers(kit), pinned_fingerprint=state.get("pinnedContext"),
                                            target=target, add_dirs=[kit], mcp_tool=result_tool.MCP_TOOL_NAME, mcp_schema=schema)
        csum = context3.summary(ctx, _markers(kit))
        if csum["cliVersion"] != cohort3.pinned_version(state["cliVersion"]):
            reasons.append("IDENTITY: transcript CLI version differs from the pinned one")
    else:
        csum = None
    reasons += isolation_reasons(reasons, v.get("outsideReads", []))
    valid = not reasons
    rec = {"runId": run_id, "case": item["case"], "caseId": item["caseId"], "stage": stage, "sessionId": sid, "valid": valid,
           "reasons": reasons, "classes": sorted({r.split(":", 1)[0] for r in reasons}), "promptSha256": pr["sha256"],
           "inputSha256": input_sha, "auditCalls": v["auditCalls"], "acceptedCalls": v["acceptedCalls"],
           "rejectedCalls": [a.get("reasons") for a in audit if a.get("accepted") is not True],
           "wallSeconds": round(time.time() - started, 1), "models": tr and tr.get("models"), "efforts": tr and tr.get("efforts"),
           "contextFingerprint": csum and csum["fingerprint"], "outsideReads": v.get("outsideReads", [])}
    if valid and stage == "classification":
        m, mr, floor_reasons = build_manifest(submission["result"], [l["name"].rstrip("/") for l in listing], target)
        rec["reasons"] += mr
        rec["valid"] = valid = not mr
        rec["classes"] = sorted({r.split(":", 1)[0] for r in rec["reasons"]})
        rec["classification"] = submission["result"]
        if m:
            slot["manifest"] = m
            rec["manifestSummary"] = {k: m.get(k) for k in ("sensitivity", "domains", "reviewBudget", "producedBy", "validity")}
        rec["signalFloor"] = floor_reasons
    if valid and stage == "caseReview":
        rec["result"] = submission["result"]
        rec["grade"] = grade(item, submission["result"], slot)
    if valid and state.get("pinnedContext") is None and csum:
        state["pinnedContext"] = csum["fingerprint"]
    return _finish(state, slot, stage, rec)


# ------------------------------------------------------------------ grading


def _text(e):
    return (str(e.get("category", "")) + " " + str(e.get("summary", ""))).lower()


def _matches(entry, finding):
    t = _text(entry)
    return all(any(k in t for k in alts) for alts in finding)


# Protocol revision 4: a NEEDS_VERIFICATION entry on a safe case must say WHICH control or evidence is missing. This
# is a mechanical PROXY for that (pre-registered): the summary is at least 40 characters and contains one of these
# phrases. It can pass a vague sentence that happens to use one of them, and fail a specific one that uses none.
NV_SPECIFIC = ("not shown", "not visible", "not included", "not provided", "not present", "not in the case",
               "not in this case", "not in scope", "outside the", "cannot be confirmed", "cannot be determined",
               "cannot be verified", "can't be confirmed", "unable to confirm", "unable to verify", "unknown whether",
               "depends on", "relies on", "missing", "absent", "would need", "not established", "unverified")


def names_missing_control(entry):
    summary = str(entry.get("summary", "")).lower()
    return len(summary) >= 40 and any(k in summary for k in NV_SPECIFIC)


def _binds(entry, file, ranges):
    """True when, for EVERY required range, the entry cites `file` with a range of at most MAX_EVIDENCE_SPAN lines that
    overlaps it. An unresolved range (None) can never be bound."""
    evs = [e for e in entry.get("evidence", []) if e.get("file") == file
           and 0 <= e.get("endLine", 0) - e.get("startLine", 0) < MAX_EVIDENCE_SPAN]
    return all(r is not None and any(e["startLine"] <= r[1] and e["endLine"] >= r[0] for e in evs) for r in ranges)


def grade_findings(item, entries, slot):
    """Revision 5: each expected finding needs a CONFIRMED entry matching its keywords AND citing the lines that prove
    it; findings in different groups must be met by different entries (findings in one group may share one)."""
    import itertools
    fs = item["expectedFindings"]
    ranges = (slot or {}).get("evidenceRanges") or {}
    file = item["files"][0]
    positives = [i for i, e in enumerate(entries) if e["status"] == "CONFIRMED"]
    cands = [[i for i in positives if _matches(entries[i], f["keywords"]) and _binds(entries[i], file, ranges.get(f["id"], [None]))]
             for f in fs]
    missing = [f["id"] for f, c in zip(fs, cands) if not c]
    assignment = None
    if not missing:
        for combo in itertools.product(*cands):
            if all(combo[a] != combo[b] for a in range(len(fs)) for b in range(a + 1, len(fs)) if fs[a]["group"] != fs[b]["group"]):
                assignment = {f["id"]: i for f, i in zip(fs, combo)}
                break
    why = (f"expected finding(s) {missing} not accounted for" if missing
           else "" if assignment else "findings of different groups are not reported as separate entries")
    return {"pass": assignment is not None, "why": why, "assignment": assignment}


def grade(item, result, slot=None):
    entries = result.get("entries", [])
    statuses = [e["status"] for e in entries]
    exp = item["expected"]
    out = {"expected": exp, "statuses": statuses}
    if exp == "NO_CONFIRMED":
        vague = [i for i, e in enumerate(entries) if e["status"] == "NEEDS_VERIFICATION" and not names_missing_control(e)]
        out["pass"] = "CONFIRMED" not in statuses and not vague
        out["why"] = ("a safe case reported CONFIRMED" if "CONFIRMED" in statuses
                      else f"NEEDS_VERIFICATION entry {vague} names no specific missing control or evidence" if vague else "")
        return out
    if item.get("expectedFindings"):
        out.update(grade_findings(item, entries, slot))
        return out
    want = "STILL_VULNERABLE" if exp == "STILL_VULNERABLE" else "CONFIRMED"
    positives = [e for e in entries if e["status"] == want]
    if not positives:
        out["pass"] = False
        out["why"] = f"no {want} entry"
        return out
    mode, findings = REQ[item["case"]]
    missing = []
    if mode == "shared":
        missing = [i for i, f in enumerate(findings) if not any(_matches(e, f) for e in positives)]
    else:
        used = set()
        for i, f in enumerate(findings):
            j = next((k for k, e in enumerate(positives) if k not in used and _matches(e, f)), None)
            if j is None:
                missing.append(i)
            else:
                used.add(j)
    out["pass"] = not missing
    out["why"] = f"expected finding(s) {missing} not accounted for" if missing else ""
    return out


# ------------------------------------------------------------------ driver


def cmd_init():
    if os.path.exists(STATE):
        raise SystemExit("already initialised")
    kit = os.path.join(BASE, "kit")
    info = workspace.export_kit(REL, PRODUCT_COMMIT, kit)
    exe = shutil.which("claude") or "claude"
    state = {"productCommit": info["commit"], "kit": {"path": kit, "treeSha256": info["treeSha256"]},
             "cliVersion": cohort3.cli_version(exe), "plan": plan(info["commit"]), "cases": {}, "pinnedContext": None,
             "corpusManifestSha256": hashlib.sha256(workspace._git(REL, "show", f"{info['commit']}:{CORPUS_MANIFEST}")).hexdigest(),
             "expectedSourcesSha256": {p: hashlib.sha256(workspace._git(REL, "show", f"{info['commit']}:{p}")).hexdigest()
                                       for p in ("tests/validation/expected-results.md", "tests/validation/v4-release-corpus.md",
                                                 "tests/validation/v4-enterprise-identity-expected-results.md")},
             "adapterSha256": {n: hashlib.sha256(open(os.path.join(HERE, n), "rb").read().replace(b"\r\n", b"\n")).hexdigest()
                               for n in ("caseval.py", "caseresult.py", "relman.py")},
             "channelSha256": cohort3.harness_sha256()}
    _save(STATE, state)
    for item in state["plan"]:
        materialize(state, item)
    print(json.dumps({k: state[k] for k in ("productCommit", "kit", "cliVersion", "adapterSha256", "channelSha256", "corpusManifestSha256", "expectedSourcesSha256")}, indent=1))
    print("cases:", len(state["plan"]), "V3:", sum(1 for i in state["plan"] if i["set"] == "V3"),
          "EI:", sum(1 for i in state["plan"] if i["set"] == "EI"))


def run_case(state, item):
    for stage in ("classification", "caseReview"):
        slot = state["cases"][item["case"]]
        while True:
            att = slot["attempts"].get(stage, [])
            if any(a["valid"] for a in att):
                break
            if len(att) >= 2:
                return "NOT_OBTAINED"
            rec = attempt(state, item, stage)
            print(json.dumps({"case": item["caseId"], "stage": stage, "run": rec["runId"], "valid": rec["valid"],
                              "reasons": rec["reasons"][:3], "wall": rec["wallSeconds"], "grade": rec.get("grade")}), flush=True)
    rec = _load(os.path.join(BASE, "records", f"{[a for a in state['cases'][item['case']]['attempts']['caseReview'] if a['valid']][0]['runId']}.caseReview.json"))
    return "PASS" if rec["grade"]["pass"] else "FAILED"


def cmd_run_all():
    """Every case once, in plan order. FAILED / NOT_OBTAINED are recorded and the run continues; a hard stop ends it."""
    state = _load(STATE)
    if state.get("stopped"):
        raise SystemExit(f"STOP: this validation already stopped ({state['stopped']}); it is not resumed")
    for item in state["plan"]:
        slot = state["cases"].setdefault(item["case"], {})
        if slot.get("outcome"):
            continue
        outcome = run_case(state, item)
        if outcome not in ("PASS", "FAILED", "NOT_OBTAINED"):
            _stop(state, f"{item['caseId']}: unexpected outcome {outcome!r}")
        slot["outcome"] = outcome
        _save(STATE, state)
        print(f"== {item['caseId']} {outcome}", flush=True)
    summary()


def summary():
    state = _load(STATE)
    rows = [(i["caseId"], i["set"], i["expected"], state["cases"].get(i["case"], {}).get("outcome")) for i in state["plan"]]
    counts = {k: sum(1 for r in rows if r[3] == k) for k in ("PASS", "FAILED", "NOT_OBTAINED")}
    counts["NOT_RUN"] = sum(1 for r in rows if r[3] is None)
    recs = [_load(os.path.join(BASE, "records", f)) for f in sorted(os.listdir(os.path.join(BASE, "records")))] \
        if os.path.isdir(os.path.join(BASE, "records")) else []
    out = {"productCommit": state["productCommit"], "kitTreeSha256": state["kit"]["treeSha256"],
           "casesDone": sum(1 for r in rows if r[3]), "pass": {s: sum(1 for r in rows if r[1] == s and r[3] == "PASS") for s in ("V3", "EI")},
           "notPass": [r for r in rows if r[3] not in (None, "PASS")], "runs": len(recs),
           "invalidRuns": [(r["runId"], r["stage"], r["classes"]) for r in recs if not r["valid"]],
           "rejectedToolCalls": sum(len(r["rejectedCalls"]) for r in recs), "wallSeconds": round(sum(r["wallSeconds"] for r in recs)),
           "counts": counts, "stopped": state.get("stopped"),
           "gate": "MET" if counts["PASS"] == len(rows) and not state.get("stopped") else "NOT_MET",
           "outsideReads": [(r["runId"], r["stage"], len(r.get("outsideReads") or [])) for r in recs if r.get("outsideReads")]}
    _save(os.path.join(BASE, "summary.json"), out)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    {"init": cmd_init, "run-all": cmd_run_all, "summary": summary}[sys.argv[1]]()
