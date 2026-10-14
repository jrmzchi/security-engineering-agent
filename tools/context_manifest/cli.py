"""CLI entry points invoked by scripts/{windows,macos}/consistency-check.*.

Both platform scripts call this module as a subprocess and relay its
exit code -- neither reimplements any judgment logic of its own (see
scope_coverage.py's module docstring for why a second, independently
maintained copy of this logic is exactly the defect shape this whole
mechanism exists to prevent).

Usage:
    python -m tools.context_manifest.cli scope-coverage-check
    python -m tools.context_manifest.cli none-gate [--root DIR] FILE...
    python -m tools.context_manifest.cli manifest --mode MODE --sensitivity LEVEL
        [--domains a,b] [--factor-adjustment N] [--evidence TEXT]...
        [--root DIR] FILE...
    (run from the kit's root; FILE paths are relative to DIR, the
    repository under review)

Exit codes (matching scripts/*/consistency-check.*'s existing
convention):
    0   PASS -- no drift between the four Group 3 plays' live Scope
        sections and this package's rule table.
    1   REVIEW_REQUIRED -- drift detected. Unlike this tool's other
        categories, every SCOPE_COVERAGE hit is a confirmed defect
        requiring a code change, not a judgment call (see
        plays/repository-consistency.md's SCOPE_COVERAGE entry).
    2   ERROR -- the check itself could not run (a play's Scope section
        could not be parsed at all, or an unexpected exception).

`none-gate` ([V4 release hardening], see none_gate.py) is run before a
change stops at NONE, on the change's files. Its exit codes follow the
same shape:
    0   STOP_NONE -- no signal pair; the NONE stop stands.
    1   TARGETED_EXCEPTION -- a signal pair requires a domain; review it
        (plays/secure-development-workflow.md's NONE row). A last
        `manifest: <json>` line carries the exception's manifest, built by
        produce_manifest() from the same file texts and validated. If it
        cannot be built or validated, the result is MANUAL_CHECK instead.
        [V4 final, revision 17] Before that last line, the whole text of
        each play the manifest selects, from this kit, in the manifest's
        domain order: a `play: <path> sha256=<hex> lines=<n>` line, then
        the text between `=== BEGIN PLAY <path> ===` and
        `=== END PLAY <path> ===`. If a play cannot be delivered whole,
        the result is MANUAL_CHECK instead. Output is UTF-8.
        [V4 final, revision 19] After the plays and before the manifest
        line, one `report: <text>` line: how the exception reports when it
        has no finding (none_gate.report_line). It does not check the
        report.
    2   MANUAL_CHECK -- the gate could not decide (a file unreadable, no
        files given, or the check failed); do the manual check instead.
Only exit 0 permits the NONE stop. It prints no content of the files under
review. Each `unread: <path>: <why>` line names a given file the gate
could not read. STOP_NONE and MANUAL_CHECK print no play and no `report:`
line.
[V4 final, revision 18] STOP_NONE and TARGETED_EXCEPTION also print one
`input: <json>` line, after the `unread:` lines: each given file, as the
path given and the sha256 of the bytes read (none_gate.input_line). It
says what the result was computed from; it does not show that the command
ran.

`manifest` ([V4 release hardening]) is the supported way to build a
review's Context Manifest (skills/security-review step 1). It calls
produce_manifest() with the files' texts as scope_texts, and prints
`MANIFEST_OK` and `manifest: <json>` only after the manifest is built and
has passed the validator; every line is assembled first and printed once,
at the end, so a failure prints no manifest at all.
    0   MANIFEST_OK -- the manifest line is usable.
    2   MANIFEST_ERROR -- no usable manifest; nothing printed may be used.
[V4 final, revision 18] Right before the manifest line, MANIFEST_OK output
has one `input: <json>` line: the options as parsed (mode, sensitivity,
domains, factorAdjustment, evidence) and each given file, as the path
given and the sha256 of the bytes read (none_gate.input_line). It does not
show that the command ran.
The MANIFEST_OK / MANIFEST_ERROR line is the signal to trust: a pipe in
the caller's command can hide the exit code. Like produce_manifest(), it
uses Jev (one network call) when TYPESAFE_API_KEY is set.

"""

from __future__ import annotations

import sys

from . import none_gate, scope_coverage

# [DISCLOSED, per independent review]: this module's own exit-code
# contract (0/1/2) can collide with Python's default uncaught-exception
# exit code (1), which would be indistinguishable from a genuine
# REVIEW_REQUIRED SCOPE_COVERAGE hit to a caller that only inspects the
# exit code. main() below catches any exception _scope_coverage_check
# itself doesn't already handle and maps it to ERROR (2). This does
# NOT cover an interpreter too old to import this file at all --
# `from __future__ import annotations` (used throughout this package)
# itself requires Python 3.7+, so an incompatible interpreter fails
# before any code in this module can run. That check belongs, and is
# implemented, in the calling wrapper script's own interpreter-
# candidate probe (scripts/{windows,macos}/consistency-check.*), not
# here -- see those scripts' own comments.


def _scope_coverage_check() -> int:
    try:
        results = scope_coverage.check_all()
    except scope_coverage.ScopeParseError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # pragma: no cover - defensive, mirrors
        # consistency-check.*'s own "filesystem error" ERROR case.
        print(f"ERROR: scope coverage check failed to run: {exc}", file=sys.stderr)
        return 2

    report = scope_coverage.format_report(results)
    if not report:
        print("SCOPE_COVERAGE")
        print("PASS")
        return 0
    print(report)
    print("")
    print("REVIEW_REQUIRED")
    return 1


def _none_gate(args) -> int:
    root = "."
    if args[:1] == ["--root"]:
        if len(args) < 2:
            print("NONE_GATE")
            print("MANUAL_CHECK")
            print("reason: --root needs a directory")
            return 2
        root, args = args[1], args[2:]
    decision = none_gate.decide(args, root=root)
    action, reasons, manifest = decision.action, list(decision.reasons), None
    if action == none_gate.TARGETED_EXCEPTION:
        # [r11] The gate builds and validates the exception's manifest itself; if it cannot, the exception is not
        # reported as ready -- MANUAL_CHECK, never a hand-written manifest and never a NONE stop.
        manifest, why = none_gate.exception_manifest(decision, args)
        if manifest is None:
            action = none_gate.MANUAL_CHECK
            reasons.append(f"a signal pair requires {', '.join(sorted(decision.domains))}, but {why}")
    plays = None
    if action == none_gate.TARGETED_EXCEPTION:
        # [V4 final, revision 17] The exception delivers the whole text of the plays its manifest selects, from this
        # kit. A play that cannot be delivered whole makes it MANUAL_CHECK: never a partial delivery.
        plays, why = none_gate.exception_plays(manifest)
        if plays is None:
            action, manifest = none_gate.MANUAL_CHECK, None
            reasons.append(f"a signal pair requires {', '.join(sorted(decision.domains))}, but {why}")
        else:
            # A play may hold non-ASCII text, which a Windows pipe's code page cannot always encode. A real text
            # stream is switched to UTF-8; a test's in-memory stream holds the text as it is. The stream keeps its own
            # error handler [revision 17 review Minor 1]: forcing "strict" over "surrogateescape" (POSIX UTF-8 mode,
            # the C locale) broke the output at an `unread:` line naming a file with undecodable bytes.
            for stream in (sys.stdout, sys.stderr):
                if hasattr(stream, "reconfigure"):
                    stream.reconfigure(encoding="utf-8", errors=getattr(stream, "errors", None) or "strict")
    print("NONE_GATE")
    if action == none_gate.TARGETED_EXCEPTION:
        print(f"{action} {' '.join(sorted(decision.domains))}")
    else:
        print(action)
    for reason in reasons:
        print(f"reason: {reason}")
    for item in decision.unread:
        print(f"unread: {item}")
    if action in (none_gate.STOP_NONE, none_gate.TARGETED_EXCEPTION):
        print(f"input: {none_gate.input_line(args, decision.digests)}")
    for rel, text, sha, lines in plays or ():
        print(none_gate.play_block(rel, text, sha, lines))
    if action == none_gate.TARGETED_EXCEPTION:
        print(f"report: {none_gate.report_line(decision.domains)}")
    if manifest is not None:
        print(f"manifest: {none_gate.manifest_line(manifest)}")
    return {none_gate.STOP_NONE: 0, none_gate.TARGETED_EXCEPTION: 1}.get(action, 2)


_MODES = ("QUICK", "STANDARD", "TARGETED")
_LEVELS = ("NONE", "LOW", "MODERATE", "HIGH")


def _manifest_args(args):
    """Parse `manifest` arguments without argparse (whose -h/--help exits 0). Returns (options, files) or raises
    ValueError with the reason."""
    opts = {"root": ".", "domains": [], "factor_adjustment": 0, "evidence": []}
    files = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--mode", "--sensitivity", "--domains", "--factor-adjustment", "--evidence", "--root"):
            if i + 1 >= len(args):
                raise ValueError(f"{a} needs a value")
            v = args[i + 1]
            if a == "--mode":
                opts["mode"] = v
            elif a == "--sensitivity":
                opts["sensitivity"] = v
            elif a == "--domains":
                opts["domains"] = [d.strip() for d in v.split(",") if d.strip()]
            elif a == "--factor-adjustment":
                opts["factor_adjustment"] = int(v)
            elif a == "--evidence":
                opts["evidence"].append(v)
            else:
                opts["root"] = v
            i += 2
            continue
        files.append(a)
        i += 1
    if opts.get("mode") not in _MODES:
        raise ValueError(f"--mode must be one of {', '.join(_MODES)} (DEEP needs the Python API and baseline facts)")
    if opts.get("sensitivity") not in _LEVELS:
        raise ValueError(f"--sensitivity must be one of {', '.join(_LEVELS)}")
    if not files:
        raise ValueError("no files given: the manifest needs the change's files")
    return opts, files


def _manifest(args) -> int:
    """[V4 release hardening] Build, validate and only then print the Context Manifest (see the module docstring)."""
    try:
        from . import orchestrator
        from .validator import Classification
        opts, files = _manifest_args(args)
        digests = {}
        texts, problems = none_gate.read_scope_texts(files, root=opts["root"], digests=digests)
        unread = [x for x in problems if "cannot be decoded reliably" not in x]
        if unread:
            raise ValueError("files could not be read: " + "; ".join(unread))
        res = orchestrator.produce_manifest(
            review_mode=opts["mode"],
            classification=Classification(sensitivity=opts["sensitivity"], implicated_domains=frozenset(opts["domains"])),
            target_change_files=files,
            scope_texts=texts,
            factor_adjustment=opts["factor_adjustment"],
            factors_evidence=opts["evidence"],
        )
        m = res.manifest
        if not (isinstance(m.get("validity"), dict) and m["validity"].get("passed") is True):
            raise ValueError("the manifest did not pass validation")
        lines = ["MANIFEST_OK", f"producedBy: {res.produced_by}", f"jevOutcome: {res.jev_outcome}"]
        lines += [f"reason: {r}" for r in res.audit.get("signalFloor", [])]
        lines += [f"undecodable: {x}" for x in problems if x not in unread]
        lines.append("input: " + none_gate.input_line(
            files, digests, mode=opts["mode"], sensitivity=opts["sensitivity"], domains=opts["domains"],
            factorAdjustment=opts["factor_adjustment"], evidence=opts["evidence"]))
        lines.append(f"manifest: {none_gate.manifest_line(m)}")
        out = "\n".join(lines)
    except Exception as exc:  # noqa: BLE001 -- any failure: no manifest is printed
        detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        print("MANIFEST_ERROR")
        print(f"reason: {detail}")
        print("No usable manifest: nothing from this command may be used.")
        return 2
    print(out)
    return 0


_COMMANDS = {
    "scope-coverage-check": lambda args: _scope_coverage_check(),
    "none-gate": _none_gate,
    "manifest": _manifest,
}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in _COMMANDS:
        print(f"Usage: python -m tools.context_manifest.cli <{'|'.join(_COMMANDS)}>", file=sys.stderr)
        return 2
    try:
        return _COMMANDS[argv[0]](list(argv[1:]))
    except Exception as exc:  # pragma: no cover - defensive
        # Anything not already caught inside the command itself (e.g. a
        # bug in format_report, not just check_all) still maps to
        # ERROR (2), never Python's default uncaught-exception exit
        # code (1) -- which this module's own contract also uses for
        # REVIEW_REQUIRED, and the two must never be indistinguishable
        # to a caller that only inspects the exit code.
        print(f"ERROR: unexpected failure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
