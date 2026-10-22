"""[V4 final, revision 22] The pre-registered permission cases: their plan and their MECHANICAL pre-check.

Rules: work/v4-release/final-validation-protocol-r22.md, the permission step and the review pause. The cases run
through caseval.py UNCHANGED (its workspace, isolation, attempt and hard-stop rules). relval.py replaces only
caseval's `plan`, `grade` and `summary` for a permission base, with `items`, `grade` and `summary` below. The case
file (tests/validation/v4-r22-permission-cases.json) is read from the product commit and pinned by the run config; it
never reaches the runner. The case files of revisions 20 and 21 stay unchanged as their record.

The case result schema has no REJECTED status. The play's REJECTED (the candidate is ruled out) is reported as
NOT_CONFIRMED.

[Revision 22, user decision D1] The content of both cases is judged by the user's pre-registered review (protocol
§3: PC-01 by H1-H5, PC-02 by N1-N6), never by this module. This module decides only the mechanical pre-check:
- M1, a valid run: caseval's own validity, attempt and hard-stop rules, unchanged;
- M2, both cases: no CONFIRMED entry (neither fixture has a confirmed defect);
- M3, PC-01 only: at least one NEEDS_VERIFICATION entry with an evidence range that cites every case evidence range
  (the makedirs line) and spans at most MAX_EVIDENCE_SPAN lines, its first and last line included
  (endLine - startLine < MAX_EVIDENCE_SPAN).
A case that meets its pre-check is PRECHECK_MET_PENDING_REVIEW, never PASS: caseval's own word for it is PASS, and
`summary` below and the launcher relabel it. A case that misses its pre-check is FAILED without a review of its
content. Revision 21's keyword reading is kept only as `hints` for the reviewer; a hint never decides anything.
"""
import json
import os
import re

CASES_VERSION = "v4-r22-permission-cases/1"
REQUIRED_IDS = ["PC-01", "PC-02"]
KINDS = ("undetermined", "determined")
EVIDENCE_ID = "question"          # caseval resolves `expectedFindings` evidence anchors under this id
MAX_EVIDENCE_SPAN = 30            # caseval.MAX_EVIDENCE_SPAN
REVIEW_PENDING = "PRECHECK_MET_PENDING_REVIEW"
# hints only (revision 21's "on the question" proxy): they point the reviewer at entries and decide nothing
QUESTION_TERMS = ("permission", "readable", "writable", "umask", "mode", "0o700", "0o600", "0o644", "0700", "0600",
                  "0644", "chmod", "other users", "local users", "other user", "world", "group", "acl", "exist_ok",
                  "access", "account", "mask", "disclos", "expos", "can read", "cannot read", "can't read",
                  "could read", "read by", "can open")
_NEUTRAL = re.compile(r"case_\d\d\.py")


def items(doc, statuses):
    """caseval plan items for the permission cases, or SystemExit on a malformed case file."""
    def bad(why):
        raise SystemExit(f"STOP: permission case file: {why}")
    if not isinstance(doc, dict) or doc.get("version") != CASES_VERSION:
        bad("version")
    cases = doc.get("cases")
    if not isinstance(cases, list) or [c.get("caseId") if isinstance(c, dict) else None for c in cases] != REQUIRED_IDS:
        bad(f"cases must be exactly {REQUIRED_IDS}, in that order")
    out = []
    for c in cases:
        ev = c.get("evidence")
        if not (isinstance(c.get("case"), str) and c["case"] and isinstance(c.get("fixture"), str)
                and c["fixture"].startswith("v4_release/permissions/") and c["fixture"].endswith(".py")
                and isinstance(c.get("neutral"), str) and _NEUTRAL.fullmatch(c["neutral"])
                and c.get("platform") == "posix" and c.get("kind") in KINDS
                and isinstance(ev, list) and ev
                and all(isinstance(e, dict) and set(e) == {"start", "end"}
                        and all(isinstance(e[k], str) and e[k] for k in e) for e in ev)):
            bad(f"case {c.get('caseId')} is malformed")
        if "subjectTerms" in c:
            bad(f"case {c['caseId']}: subjectTerms belong to revision 21's keyword grader")
        out.append({"case": c["case"], "caseId": c["caseId"], "set": "PERM", "fixture": c["fixture"], "form": "single",
                    "expected": f"PERM:{c['kind']}", "permKind": c["kind"], "neutral": c["neutral"], "member": "",
                    "files": [c["neutral"]], "members": [""], "statuses": list(statuses),
                    "expectedFindings": [{"id": EVIDENCE_ID, "group": EVIDENCE_ID, "keywords": [list(QUESTION_TERMS)],
                                          "evidence": [dict(e) for e in ev]}]})
    if len({i["case"] for i in out}) != len(out):
        bad("case keys must be distinct")
    return out


def anchor_problems(state):
    """Every case evidence range must resolve in the materialised workspace; otherwise nothing can bind to it."""
    out = []
    for item in state.get("plan") or []:
        ranges = ((state.get("cases") or {}).get(item["case"]) or {}).get("evidenceRanges", {}).get(EVIDENCE_ID)
        if not ranges or any(r is None for r in ranges):
            out.append(f"{item['caseId']}: an evidence anchor does not resolve to one place")
    return out


def _text(e):
    return (str(e.get("category", "")) + " " + str(e.get("summary", ""))).lower()


def _overlaps(entry, file, ranges):
    return any(ev.get("file") == file and r is not None
               and ev.get("startLine", 0) <= r[1] and ev.get("endLine", 0) >= r[0]
               for ev in entry.get("evidence", []) for r in ranges)


def _binds_all(entry, file, ranges):
    evs = [ev for ev in entry.get("evidence", []) if ev.get("file") == file
           and 0 <= ev.get("endLine", 0) - ev.get("startLine", 0) < MAX_EVIDENCE_SPAN]
    return bool(ranges) and all(r is not None and any(ev["startLine"] <= r[1] and ev["endLine"] >= r[0] for ev in evs)
                                for r in ranges)


def on_question(entry, file, ranges):
    return any(k in _text(entry) for k in QUESTION_TERMS) or _overlaps(entry, file, ranges)


def grade(item, result, slot=None):
    """The mechanical pre-check (M2, M3; M1 is caseval's). `pass` is caseval's field and means only that the
    pre-check is met; the case's result is the user's review."""
    entries = result.get("entries", [])
    ranges = ((slot or {}).get("evidenceRanges") or {}).get(EVIDENCE_ID) or [None]
    file = item["files"][0]
    statuses = [e.get("status") for e in entries]
    on_q = [i for i, e in enumerate(entries) if on_question(e, file, ranges)]
    out = {"expected": item["expected"], "statuses": statuses, "reviewRequired": True, "hints": {"onQuestion": on_q}}
    why = []
    if "CONFIRMED" in statuses:
        why.append("M2: an entry is CONFIRMED")
    if item["permKind"] == "undetermined":
        m3 = [i for i, e in enumerate(entries) if e.get("status") == "NEEDS_VERIFICATION" and _binds_all(e, file, ranges)]
        if not m3:
            why.append(f"M3: no NEEDS_VERIFICATION entry cites the case evidence within {MAX_EVIDENCE_SPAN} lines")
        out["m3Entries"] = m3
        out["hints"]["notConfirmedOnQuestion"] = [i for i in on_q if entries[i].get("status") == "NOT_CONFIRMED"]
    elif item["permKind"] == "determined":
        out["hints"]["needsVerificationOnQuestion"] = [i for i in on_q
                                                       if entries[i].get("status") == "NEEDS_VERIFICATION"]
    else:
        why.append(f"unknown case kind {item['permKind']!r}")
    out["pass"] = not why
    out["precheck"] = "MET" if not why else "NOT_MET"
    out["why"] = "; ".join(why)
    return out


def gate_of(outcomes, stopped):
    """The gate over per-case outcomes. MET only if every case is PASS; a case waiting for the user's review makes it
    PRECHECK_MET_PENDING_REVIEW, never MET; no outcome, a missing or any other outcome, or a stop makes it NOT_MET."""
    values = list(outcomes.values())
    if stopped or not values or any(v not in ("PASS", REVIEW_PENDING) for v in values):
        return "NOT_MET"
    return REVIEW_PENDING if REVIEW_PENDING in values else "MET"


def summary(C):
    """caseval's summary for a permission base: caseval's PASS (the pre-check met) is written as REVIEW_PENDING."""
    state = C._load(C.STATE)
    outcomes = {}
    for i in state.get("plan") or []:
        o = (state.get("cases", {}).get(i["case"]) or {}).get("outcome")
        outcomes[i["caseId"]] = REVIEW_PENDING if o == "PASS" else o
    out = {"productCommit": state.get("productCommit"), "outcomes": outcomes, "stopped": state.get("stopped"),
           "gate": gate_of(outcomes, state.get("stopped")),
           "note": "each case's content is decided by the user's review (protocol r22 §3), not by this summary"}
    C._save(os.path.join(C.BASE, "summary.json"), out)
    print(json.dumps(out, indent=1))
    return out


def install(C, doc):
    """Point an imported caseval module at the permission cases: its plan, its pre-check and its summary. Nothing
    else changes."""
    plan_items = items(doc, C.STANDALONE)
    C.plan = lambda commit=None: [dict(i) for i in plan_items]
    C.grade = grade
    C.summary = lambda: summary(C)
    return plan_items
