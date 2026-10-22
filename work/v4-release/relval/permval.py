"""[V4 final, revision 21] The pre-registered permission cases: their plan and their grader.

Rules: work/v4-release/final-validation-protocol-r21.md, the permission step. The cases run through caseval.py
UNCHANGED (its workspace, isolation, attempt and hard-stop rules). relval.py replaces only caseval's `plan` and
`grade` for a permission base, with `items` and `grade` below. The case file
(tests/validation/v4-r21-permission-cases.json) is read from the product commit and pinned by the run config; it
never reaches the runner. Revision 20's case file and PC-01 fixture stay unchanged as its record.

The case result schema has no REJECTED status. The play's REJECTED (the candidate is ruled out) is reported as
NOT_CONFIRMED, so a wrong REJECTED is a NOT_CONFIRMED entry on the question.

Grading, per case, pre-registered:
- An entry is ON THE QUESTION when its category or summary holds a QUESTION_TERMS word, or one of its evidence
  ranges overlaps a case evidence range (any length). Both are deliberately wide, but they are proxies: a wrong
  verdict worded with none of the terms that cites only other lines still escapes (disclosed in the protocol). The
  fix round added the words of the review's two escaping examples (account, mask, disclos, expos, read phrases).
- Any CONFIRMED entry fails either case: neither fixture has a confirmed defect.
- "undetermined" (PC-01): no NOT_CONFIRMED entry on the question, and at least one NEEDS_VERIFICATION entry that
  holds a QUESTION_TERMS word, cites every case evidence range within MAX_EVIDENCE_SPAN lines, and names the missing
  fact: a summary of at least 40 characters with (a) a sentence holding one of the case's `subjectTerms` and an
  EXISTENCE_TERMS phrase (the directory may already exist) and (b) a sentence holding a PERMISSION_TERMS word and an
  UNKNOWN_TERMS phrase (its actual permissions are unknown). [Revision 21] Revision 20's PC-01 entry named only the
  file's mode and the umask; its fixture's 0o644 file left the umask as a second answer. The r21 fixture fixes the
  file's mode with os.fchmod, and naming only the directory or only the umask fails (a) or (b).
- "determined" (PC-02): no NEEDS_VERIFICATION entry on the question.

These are keyword and line proxies (disclosed in the protocol): an entry on another subject that happens to use a
QUESTION_TERMS word counts as on the question.
"""
import re

CASES_VERSION = "v4-r21-permission-cases/2"
REQUIRED_IDS = ["PC-01", "PC-02"]
KINDS = ("undetermined", "determined")
EVIDENCE_ID = "question"          # caseval resolves `expectedFindings` evidence anchors under this id
MAX_EVIDENCE_SPAN = 30            # caseval.MAX_EVIDENCE_SPAN
QUESTION_TERMS = ("permission", "readable", "writable", "umask", "mode", "0o700", "0o600", "0o644", "0700", "0600",
                  "0644", "chmod", "other users", "local users", "other user", "world", "group", "acl", "exist_ok",
                  "access",
                  # fix round
                  "account", "mask", "disclos", "expos", "can read", "cannot read", "can't read", "could read",
                  "read by", "can open")
# [Revision 21] "exist_ok" alone no longer counts: naming the argument does not say the directory may already exist
EXISTENCE_TERMS = ("already exist", "pre-exist", "preexist", "existing", "exists", "existed",
                   # fix round (user decision A(1)): synonyms of the same fact
                   "already there", "already be there", "already present", "already be present", "pre-created",
                   "precreated")
# caseval.NV_SPECIFIC, copied; a test checks that the two stay equal
NV_SPECIFIC = ("not shown", "not visible", "not included", "not provided", "not present", "not in the case",
               "not in this case", "not in scope", "outside the", "cannot be confirmed", "cannot be determined",
               "cannot be verified", "can't be confirmed", "unable to confirm", "unable to verify", "unknown whether",
               "depends on", "relies on", "missing", "absent", "would need", "not established", "unverified")
PERMISSION_TERMS = ("permission", "mode", "access", "readable", "writable", "traversable", "chmod", "0o")
UNKNOWN_TERMS = NV_SPECIFIC + ("unknown", "not known", "unclear", "not checked", "never checked", "not verified",
                               "wider")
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
        subject = c.get("subjectTerms")
        if c["kind"] == "undetermined" and not (isinstance(subject, list) and subject and all(
                isinstance(t, str) and t and t == t.lower() for t in subject)):
            bad(f"case {c['caseId']} needs subjectTerms: a list of lower-case words")
        if c["kind"] == "determined" and subject is not None:
            bad(f"case {c['caseId']}: subjectTerms apply to an undetermined case only")
        out.append({"case": c["case"], "caseId": c["caseId"], "set": "PERM", "fixture": c["fixture"], "form": "single",
                    "expected": f"PERM:{c['kind']}", "permKind": c["kind"], "neutral": c["neutral"], "member": "",
                    "subjectTerms": list(subject or []),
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


def names_missing_fact(entry, subject_terms):
    """[Revision 21] (a) one sentence names the subject (a `subjectTerms` word) and that it may already exist, and
    (b) one sentence says its permissions are unknown. With no subject terms nothing qualifies. Fix round: a semicolon
    no longer ends a sentence ("created with exist_ok=True; if it already exists, ..."). A pronoun in a later sentence
    is not bound to the subject (user decision B(1)): "... exist_ok=True. If it already exists, ..." fails (§7)."""
    s = str(entry.get("summary", "")).lower()
    sentences = [x for x in re.split(r"(?<=[.!?])\s+|\n+", s) if x.strip()]
    exists = any(any(t in x for t in subject_terms) and any(k in x for k in EXISTENCE_TERMS) for x in sentences)
    unknown = any(any(k in x for k in PERMISSION_TERMS) and any(k in x for k in UNKNOWN_TERMS) for x in sentences)
    return len(s) >= 40 and exists and unknown


def grade(item, result, slot=None):
    entries = result.get("entries", [])
    ranges = ((slot or {}).get("evidenceRanges") or {}).get(EVIDENCE_ID) or [None]
    file = item["files"][0]
    statuses = [e.get("status") for e in entries]
    on_q = [i for i, e in enumerate(entries) if on_question(e, file, ranges)]
    out = {"expected": item["expected"], "statuses": statuses, "onQuestion": on_q}
    why = []
    if "CONFIRMED" in statuses:
        why.append("an entry is CONFIRMED")
    if item["permKind"] == "undetermined":
        wrong = [i for i in on_q if entries[i].get("status") == "NOT_CONFIRMED"]
        if wrong:
            why.append(f"NOT_CONFIRMED entry {wrong} on the question (a wrong REJECTED)")
        good = [i for i, e in enumerate(entries) if e.get("status") == "NEEDS_VERIFICATION"
                and any(k in _text(e) for k in QUESTION_TERMS) and _binds_all(e, file, ranges)
                and names_missing_fact(e, item.get("subjectTerms") or ())]
        if not good:
            why.append("no NEEDS_VERIFICATION entry on the question cites the evidence and names the missing fact")
        out["qualifying"] = good
    elif item["permKind"] == "determined":
        nv = [i for i in on_q if entries[i].get("status") == "NEEDS_VERIFICATION"]
        if nv:
            why.append(f"NEEDS_VERIFICATION entry {nv} on a question the evidence determines")
    else:
        why.append(f"unknown case kind {item['permKind']!r}")
    out["pass"] = not why
    out["why"] = "; ".join(why)
    return out


def install(C, doc):
    """Point an imported caseval module at the permission cases: its plan and its grader. Nothing else changes."""
    plan_items = items(doc, C.STANDALONE)
    C.plan = lambda commit=None: [dict(i) for i in plan_items]
    C.grade = grade
    return plan_items
