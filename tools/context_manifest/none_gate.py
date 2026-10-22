"""The NONE gate: the check a change must pass before it may stop at NONE. [V4 release hardening]

Item 0 -- the sensitivity and domain classification -- is agent reasoning, not code. The workflow's "NONE -> stop
here" (plays/secure-development-workflow.md) comes before skills/security-review step 1, which is the only other
place the signal floor (signal_floor.py) runs. So without this gate, an agent that classifies a change NONE and does
not notice the CSRF signal pair never runs the deterministic check at all.

    the change's files -> read their whole texts -> signal_floor.required_domains()
        |- no domain required               -> STOP_NONE           (cli exit 0)
        |- a domain required (web-security) -> TARGETED_EXCEPTION  (cli exit 1)
        '- a file unreadable, no files, or
           the check itself failed          -> MANUAL_CHECK        (cli exit 2)

The scope is the files the change touches as they are after it (untracked files included, deleted files left out),
and each file's WHOLE text, not the diff: that matches the floor's own definition and is the conservative direction.
It can fire for a comment-only change to a file that already holds the pair; the cost is one play read.

What this guarantees:
- `decide()` calls `signal_floor.required_domains()` on the texts it read before it can return STOP_NONE.
- STOP_NONE requires, all together: every given file read, every file plain UTF-8 text (no NUL byte; the whole
  file decodes strictly as UTF-8), `required_domains()` completed, and no domain required. Nothing else can give it.
- No failure returns STOP_NONE. An unreadable or missing file, a file that is not plain UTF-8 (UTF-16/32, a legacy
  encoding, a binary file), an empty file list, a bad argument, or an exception from
  the floor returns MANUAL_CHECK with the reason. When the files that could be read already require a domain, the
  result is TARGETED_EXCEPTION even if others could not be read: the unread files cannot remove a domain. The
  unread files are returned separately (`unread`, and `unread:` lines from the CLI) so the report can say so.
- The CLI exits 0 only for STOP_NONE. Any other exit -- including Python's own exit 1 for an interpreter that cannot
  import this package -- means "do not stop at NONE".

What it does not guarantee: that the agent calls it. The workflow is Markdown that the agent follows. The documents
require the gate before every NONE stop and give a manual check for when it cannot run, but nothing in code can force
an agent that skips both. This is a disclosed limit, not a mechanical guarantee.

Nothing here prints or stores the contents of the files under review. Reasons name files by the path the caller
gave. [V4 final, revision 17] On the exception path the CLI prints the whole text of each play the manifest selects,
read from this kit (`exception_plays`), so the review has the full play in front of it. That delivery does not show
that the agent read, understood or followed the play.

[V4 final, revision 18] A decision also carries the sha256 of each file's bytes as read (`digests`). The CLI prints
them in an `input:` line (`input_line`), so the output says which inputs it was computed from and can be re-computed
from that line alone. The line describes the inputs; it is not evidence that the command ran.

[V4 final, revision 19] On the exception path the CLI also prints a `report:` line (`report_line`): the play's rule
for a no-finding report, next to the result. Revision 18's NW-2 had the whole play and still closed with a claim about
the change as a whole. The line repeats the rule; nothing here checks the report.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterable as _Iterable
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, Mapping, Optional, Tuple

from . import signal_floor

STOP_NONE = "STOP_NONE"
TARGETED_EXCEPTION = "TARGETED_EXCEPTION"
MANUAL_CHECK = "MANUAL_CHECK"


@dataclass(frozen=True)
class NoneGateDecision:
    action: str                                              # STOP_NONE | TARGETED_EXCEPTION | MANUAL_CHECK
    domains: FrozenSet[str] = frozenset()                    # the domains the exception reviews
    reasons: Tuple[str, ...] = ()                            # why
    unread: Tuple[str, ...] = ()                             # given files the gate could not read, and why
    scope_texts: Mapping[str, str] = field(default_factory=dict)  # the texts checked: pass the same to
    #                                                          produce_manifest(scope_texts=...) on the exception path
    digests: Mapping[str, str] = field(default_factory=dict)  # [r18] sha256 of each file's bytes as read, by given path


_WIDE = ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")
_NON_ASCII = re.compile(r"[^\x00-\x7f]")
_WIDE_LIMIT = 1024 * 1024   # bytes; above this, a file that is not plain UTF-8 gets no UTF-16/32 detection readings


def plain_utf8_problem(data: bytes):
    """None if the bytes are plain UTF-8 text -- no NUL byte, and the whole file decodes strictly as UTF-8 (a UTF-8
    BOM is allowed) -- else why not. Only such a file can let the gate stop at NONE. [V4 release hardening, policy]

    This is the whole reliability rule, on purpose. It does not try to recognise UTF-16/32, legacy encodings or
    binary files as "reliable": a decoder that accepts some bytes is not evidence that the file's real text was read.
    Every other file is reported unread, so the gate returns MANUAL_CHECK (or TARGETED_EXCEPTION if a signal is
    found anyway).

    Not covered, disclosed: a 7-bit encoding whose bytes are all ASCII (UTF-7, ISO-2022-*, HZ) is valid UTF-8, so it
    counts as plain here, although its real text differs from its UTF-8 reading."""
    if b"\x00" in data:
        return "not plain UTF-8 text: it contains NUL bytes"
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return "not plain UTF-8 text: it is not valid UTF-8"
    return None


def _readings(data: bytes):
    """The texts the floor searches for one file, and why the file cannot be relied on (None if it can).

    A plain UTF-8 file (see `plain_utf8_problem`) is read once, and that reading is the one the STOP_NONE decision
    rests on. Any other file is unreliable, full stop. Its readings are for DETECTION only -- to take the exception
    when a signal pair is visible anyway, never to allow STOP_NONE:
    - UTF-8 with bad bytes replaced (keeps ASCII for ASCII-compatible legacy encodings);
    - for a file with NUL bytes (up to _WIDE_LIMIT), UTF-16 LE/BE at both alignments and UTF-32 LE/BE at all four.
    Every reading, plain files' included, is also added with each non-ASCII character replaced by a space, so a
    signal glued to a non-ASCII letter (a CJK character right before `ConfigureApplicationCookie(`) still matches.
    Readings never decide reliability: that is `plain_utf8_problem` alone. The floor only adds domains, so extra
    readings can only add."""
    why = plain_utf8_problem(data)
    texts = [data.decode("utf-8", errors="replace")]
    if why is not None and b"\x00" in data and len(data) <= _WIDE_LIMIT:
        for enc in _WIDE:
            width = 2 if enc.startswith("utf-16") else 4
            texts += [data[offset:].decode(enc, errors="replace") for offset in range(width)]
    texts += [y for y in (_NON_ASCII.sub(" ", x) for x in texts) if y not in texts]
    return texts, why


def read_scope_texts(paths: Iterable[str], root: str = ".",
                     digests: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Read each file's whole text. Returns (texts keyed by the given path, problems). A file's text is all of its
    readings (see `_readings`) joined. Every file that is not plain UTF-8 is a problem, so the gate cannot stop at
    NONE on it. [r18] When `digests` is a dict, it receives the sha256 of the very bytes read, by given path."""
    texts: Dict[str, str] = {}
    problems = []
    for p in paths:
        if not isinstance(p, str) or not p.strip():
            problems.append(f"{p!r}: not a file path")
            continue
        full = os.path.join(root, p)
        if not os.path.isfile(full):
            problems.append(f"{p}: not found or not a regular file")
            continue
        try:
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            problems.append(f"{p}: unreadable ({type(exc).__name__})")
            continue
        if digests is not None:
            digests[p] = hashlib.sha256(data).hexdigest()
        readings, why = _readings(data)
        texts[p] = "\n".join(readings)
        if why is not None:
            problems.append(f"{p}: cannot be decoded reliably ({why})")
    return texts, tuple(problems)


def decide(paths: Iterable[str], root: str = ".") -> NoneGateDecision:
    """May this change stop at NONE? See the module docstring for the three results."""
    if isinstance(paths, (str, bytes)) or not isinstance(paths, _Iterable):
        return NoneGateDecision(MANUAL_CHECK, reasons=("the NONE gate needs a list of file paths",))
    try:
        paths = list(paths)
    except Exception as exc:  # noqa: BLE001
        return NoneGateDecision(MANUAL_CHECK, reasons=(f"the file list could not be read ({type(exc).__name__})",))
    if not paths:
        return NoneGateDecision(MANUAL_CHECK, reasons=("no files given: the NONE gate needs the change's files",))
    digests: Dict[str, str] = {}
    try:
        texts, problems = read_scope_texts(paths, root, digests)
    except Exception as exc:  # noqa: BLE001 -- a check that could not run is never a NONE stop
        return NoneGateDecision(MANUAL_CHECK, reasons=(f"reading the scope failed ({type(exc).__name__})",))
    try:
        floor = signal_floor.required_domains(texts)
    except Exception as exc:  # noqa: BLE001
        return NoneGateDecision(MANUAL_CHECK, reasons=(f"the signal floor raised {type(exc).__name__}",),
                                unread=problems, scope_texts=texts, digests=digests)
    if floor.domains:
        # The unread files cannot remove a domain today (one rule, add-only). They are reported, not dropped: the
        # exception's report lists them as not covered. Re-check this branch if the floor ever gains a second rule.
        return NoneGateDecision(TARGETED_EXCEPTION, domains=floor.domains, reasons=floor.reasons, unread=problems,
                                scope_texts=texts, digests=digests)
    if problems:
        return NoneGateDecision(MANUAL_CHECK, reasons=("some given files could not be read",), unread=problems,
                                scope_texts=texts, digests=digests)
    return NoneGateDecision(STOP_NONE, reasons=floor.reasons, scope_texts=texts, digests=digests)


def exception_manifest(decision: NoneGateDecision, target_files: Iterable[str]):
    """The signal-pair exception's manifest, built by the approved entry and validated. [V4 release hardening, r11]

    Calls `orchestrator.produce_manifest()` in TARGETED mode with item 0's NONE classification and the SAME file
    texts the gate read as `scope_texts`, so the signal floor adds the domain exactly as it did for the gate. No token
    is offered, so no Jev call is made and the built-in producer runs. Nothing is filled in by hand.

    Returns (manifest, None) when the manifest passed the validator and carries the gate's domains, else (None, why).
    A caller must never replace a failed manifest with a hand-written one."""
    if decision.action != TARGETED_EXCEPTION:
        return None, "no signal-pair exception"
    try:
        from . import orchestrator
        from .validator import Classification
        res = orchestrator.produce_manifest(
            review_mode="TARGETED",
            classification=Classification(sensitivity="NONE", implicated_domains=frozenset()),
            target_change_files=list(target_files),
            scope_texts=decision.scope_texts,
            token_provider=lambda: None,
        )
    except Exception as exc:  # noqa: BLE001 -- a manifest that could not be built is never replaced by a guess
        return None, f"the manifest could not be built ({type(exc).__name__})"
    m = res.manifest
    problems = []
    if res.produced_by != "built_in" or res.audit.get("jev_called"):
        problems.append("not the built-in producer")
    if not (isinstance(m.get("validity"), dict) and m["validity"].get("passed") is True):
        problems.append("did not pass validation")
    if not set(decision.domains) <= set(m.get("domains") or ()):
        problems.append("does not carry the gate's domains")
    if m.get("reviewMode") != "TARGETED" or m.get("sensitivity") != "NONE":
        problems.append("is not a TARGETED/NONE manifest")
    if problems:
        return None, "the manifest " + "; ".join(problems)
    return m, None


KIT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PLAY_BEGIN = "=== BEGIN PLAY {rel} ==="
PLAY_END = "=== END PLAY {rel} ==="


def play_path(domain: str) -> str:
    """The kit-relative path of a domain's play."""
    return f"plays/{domain}.md"


def exception_plays(manifest):
    """The whole text of every play the exception's manifest selects, from this kit. [V4 final, revision 17]

    Returns ([(path, text, sha256, lines)], None), in the manifest's own `domains` order, or (None, why). The text is
    the file exactly (CRLF read as LF), from the kit this module belongs to: never the working directory, never the
    repository under review. A play that cannot be read as plain UTF-8, or that holds one of its block's own
    boundary lines, cannot be delivered unambiguously; the caller then reports MANUAL_CHECK, never a partial
    delivery. `sha256` is of the file's bytes."""
    import hashlib
    out = []
    domains = manifest.get("domains") if isinstance(manifest, dict) else None
    if not isinstance(domains, list) or not domains or not all(
            isinstance(d, str) and re.fullmatch(r"[a-z][a-z-]*", d) for d in domains):
        return None, "the manifest selects no domain"
    for d in domains:
        rel = play_path(d)
        full = os.path.join(KIT_ROOT, *rel.split("/"))
        try:
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            return None, f"the play {rel} cannot be read from the kit ({type(exc).__name__})"
        why = plain_utf8_problem(data)
        if why is not None:
            return None, f"the play {rel} is {why}"
        text = data.decode("utf-8").replace("\r\n", "\n")
        lines = text.split("\n")
        if PLAY_BEGIN.format(rel=rel) in lines or PLAY_END.format(rel=rel) in lines:
            return None, f"the play {rel} contains its own boundary line"
        out.append((rel, text, hashlib.sha256(data).hexdigest(), len(text.splitlines())))
    return out, None


def play_block(rel: str, text: str, sha256: str, lines: int) -> str:
    """One delivered play, as the CLI prints it: a `play:` header naming the path, the file's sha256 and its line
    count, then the whole text between a BEGIN and an END line. The text keeps its own lines; one newline is added
    only when the file does not end with one."""
    body = text if text.endswith("\n") else text + "\n"
    return (f"play: {rel} sha256={sha256} lines={lines}\n{PLAY_BEGIN.format(rel=rel)}\n{body}"
            f"{PLAY_END.format(rel=rel)}")


def report_line(domains: Iterable[str]) -> str:
    """[V4 final, revision 19] One line, as the CLI prints it after `report: ` on the exception path: how the
    exception reports when it has no finding (plays/security-change-detection.md's "What the exception runs and
    reports"). It repeats that rule next to the result; it does not check or enforce the report. [Revision 21] It
    also repeats the rule that the result names its domain and makes no gate claim."""
    names = ", ".join(sorted(domains))
    return (f'with no finding of any domain, the whole report is one line: "Signal-pair exception, {names} only: '
            f'reviewed <files> against its play; no {names} finding[; not covered: <unread files>][; coverage gaps: '
            f'<tools>]. Other domains were not reviewed." Name the domain in the result itself ("no {names} finding", '
            f'never a bare "no finding") and do not say whether a gate is needed (no "no gate needed"). '
            f'Claim nothing about the change as a whole or about domains '
            f'that were not reviewed (no "no issues", "secure" or "safe to commit" for the change). That does not '
            f'silence other domains: a concrete candidate of another domain seen in the code is still judged by that '
            f'domain\'s play and reported, and a finding of any domain is validated, gated and reported like any '
            f'finding.')


def manifest_line(manifest) -> str:
    """One line, as the CLI prints it after `manifest: `. Canonical JSON (sorted keys) of the validated manifest."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def input_line(files, digests: Mapping[str, str], **options) -> str:
    """[V4 final, revision 18] One line, as the CLI prints it after `input: `: canonical JSON (sorted keys, ASCII) of
    the command's options and of each given file, in the order given, as the path given and the sha256 of the bytes
    read (null for a file that could not be read). It says what the output was computed from, so the output can be
    re-computed from it. It is not evidence that the command ran: anything can print such a line."""
    entries = [{"path": p, "sha256": digests.get(p)} for p in files]
    return json.dumps(dict(options, files=entries), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
