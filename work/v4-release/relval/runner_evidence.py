"""Runner evidence for the V4 final validation, revision 18: content evidence (part of the hashed run tree; standard
library). Rules: work/v4-release/final-validation-protocol-r18.md.

**The boundary (user decisions, 2026-10-01 and 2026-10-02).**
- The closure (closure.py) fixes the **trusted validation implementation**: the launcher, the adapters, relman, the
  result tool, the channel library, and every subprocess the harness starts.
- The commands a runner agent executes itself are the **behaviour under test**, not part of that closure.

**Two kinds of evidence (user decision, 2026-10-08).** They are kept apart, and only the first is used here.
- **Content evidence** is about what the runner's tools returned to it, as its session transcript records it.
  - A decisive output (NONE G2-G4, RU-3 R2) is confirmed when the trusted implementation, re-run on the fixed kit,
    the case's pinned target and exactly the case's changed file, gives exactly the complete tool output the
    transcript records, exit status included. The output's own `input:` line says which options and files it was
    computed from; the re-run uses those options with the pinned target, and the line names the changed file.
  - A decisive delivery (G3, G8, R3, R7) is confirmed when one tool output holds the whole text of the pinned kit
    file (adapter functions `N.full_read`, `RU.procedure_deliveries`), at the right point in the run.
  - The shell command is never read for this: not its paths, its variable names, its line breaks, nor which program
    it names. It is checked for one thing only: it must not already contain the text it is said to deliver (the
    runner's own echo is not a delivery).
- **Execution evidence** would show that a process of the kit CLI actually ran. Only a trusted record of tool
  execution could show that, and no such record exists for a runner's commands: the transcript records the text
  the runner sent to its shell and the text that came back. So nothing here establishes execution, and the
  `input:` line or a re-computable output is never reported as execution evidence. Every confirmation says
  `evidence: content`.

**The interpreter's identity is not a criterion.** The re-computation decides the value, whichever interpreter or
command produced it. Nothing is inferred from the environment.

**Hooks.** No gate relies on a Claude Code hook. A transcript that records a hook having run makes the run
unconfirmed. Unrecorded hook runs are not tested, and that is disclosed.
"""
from __future__ import annotations

import json
import os
import re
import subprocess

EVIDENCE_KIND = "content"
EXECUTION_EVIDENCE = "not established: no trusted record of a runner command's execution exists"
DECISIVE_SUBCOMMANDS = ("none-gate", "manifest")
ECHO_MIN = 30                       # an output line at least this long, found in the call's own input, marks an echo
_EXIT = re.compile(r"\AExit code (-?\d+)\n")
_MANIFEST_KEYS = {"mode", "sensitivity", "domains", "factorAdjustment", "evidence", "files"}


def _norm(text):
    lines = (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(ln.rstrip() for ln in lines).strip("\n")


def recorded_output(e):
    """(exit status, output) of a Bash call as the transcript records it, or (None, why)."""
    res = e.get("result")
    if not isinstance(res, str):
        return None, "no result"
    res = res.replace("\r\n", "\n")
    if e.get("isError"):
        m = _EXIT.match(res)
        if not m:
            return None, "an error result without an exit status (the command did not run as recorded)"
        return int(m.group(1)), res[m.end():]
    return 0, res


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


def echoes(e, text):
    """True if what the call would execute already contains a line of `text` at least ECHO_MIN characters long: a
    Bash call's command (its `description` field runs nothing), any other tool's whole input."""
    inp = e.get("input") if isinstance(e.get("input"), dict) else {}
    src = _input_text(inp.get("command") if e.get("name") == "Bash" else inp)
    return any(len(ln.strip()) >= ECHO_MIN and ln.strip() in src for ln in (text or "").split("\n"))


def input_description(output):
    """The JSON object of the output's one `input: ` line, or (None, why)."""
    lines = [ln for ln in (output or "").replace("\r\n", "\n").split("\n") if ln.startswith("input: ")]
    if len(lines) != 1:
        return None, f"{len(lines)} `input:` lines (exactly one is needed)"
    try:
        desc = json.loads(lines[0][len("input: "):])
    except ValueError:
        return None, "the `input:` line is not JSON"
    return (desc, None) if isinstance(desc, dict) else (None, "the `input:` line is not an object")


def _same_file(path, target, change_file):
    if not isinstance(path, str) or not path or "\0" in path:
        return False
    full = path if os.path.isabs(path) else os.path.join(target, path)
    want = os.path.join(target, *change_file.split("/"))
    return os.path.normcase(os.path.realpath(full)) == os.path.normcase(os.path.realpath(want))


def described_argv(sub, desc, target, change_file):
    """(kit CLI arguments for the trusted re-run, None) or (None, why). The options come from the output's own
    `input:` line, the root is the case's pinned target, and the line must name exactly one file: the case's changed
    file, as the CLI resolves it under that root. The re-run's own `input:` line must then match it exactly."""
    files = desc.get("files")
    if not isinstance(files, list) or len(files) != 1 or not isinstance(files[0], dict) \
            or not isinstance(files[0].get("path"), str):
        return None, "the `input:` line does not name exactly one file"
    path = files[0]["path"]
    if not _same_file(path, target, change_file):
        return None, "the `input:` line does not name the case's changed file under its pinned target"
    if sub == "none-gate":
        if set(desc) != {"files"}:
            return None, "a gate `input:` line holds options other than its files"
        return ["none-gate", "--root", target, path], None
    if set(desc) != _MANIFEST_KEYS:
        return None, "a manifest `input:` line does not hold exactly the manifest command's options"
    mode, sens, doms, adj, evid = (desc[k] for k in ("mode", "sensitivity", "domains", "factorAdjustment", "evidence"))
    if not (isinstance(mode, str) and isinstance(sens, str) and isinstance(doms, list)
            and all(isinstance(d, str) for d in doms) and isinstance(adj, int) and not isinstance(adj, bool)
            and isinstance(evid, list) and all(isinstance(x, str) for x in evid)):
        return None, "a manifest `input:` line has an option of the wrong type"
    argv = ["manifest", "--mode", mode, "--sensitivity", sens, "--factor-adjustment", str(adj)]
    if doms:
        argv += ["--domains", ",".join(doms)]
    for x in evid:
        argv += ["--evidence", x]
    return argv + ["--root", target, path], None


def recompute(kitcli, python, kit, args, env):
    """(exit status, complete output) of the trusted re-run on the pinned kit, from the kit's root, or (None, why)."""
    # [Revision 17] kitcli writes UTF-8 (the gate's play text may be non-ASCII); an undecodable byte becomes U+FFFD,
    # which then fails the comparison: never a confirmation.
    p = subprocess.run([python, "-B", kitcli, kit, kit, *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=300, env=env)
    m = re.search(r"(?:\A|\n)KITCLI_EXIT (-?\d+)\n?\Z", p.stdout)
    if p.returncode != 0 or not m:
        return None, (p.stdout + p.stderr)[-300:]
    return int(m.group(1)), p.stdout[:m.start()]


def check_decisive_output(e, sub, kit, target, change_file, kitcli, python, env):
    """(confirmed, detail) for a tool output whose gate or manifest content decides a check. Content evidence only:
    the shell command is not read."""
    if sub not in DECISIVE_SUBCOMMANDS:
        raise ValueError(sub)
    if e.get("name") != "Bash":
        return False, f"a {e.get('name')} output is not a recorded command output"
    code, out = recorded_output(e)
    if code is None:
        return False, out
    desc, why = input_description(out)
    if desc is None:
        return False, f"no input description: {why}"
    args, why = described_argv(sub, desc, target, change_file)
    if args is None:
        return False, f"not the pinned input: {why}"
    if echoes(e, out):
        return False, "the call's own input already holds the output's text"
    rcode, rout = recompute(kitcli, python, kit, args, env)
    if rcode is None:
        return False, f"the trusted re-computation failed: {rout}"
    if rcode != code:
        return False, f"exit status {code} differs from the trusted re-computation's {rcode}"
    if _norm(out) != _norm(rout):
        return False, "the output differs from the trusted re-computation"
    return True, ("evidence: content. The complete output and exit status equal the trusted re-computation on the "
                  "pinned kit, target and changed file")


def hook_records(transcript_path):
    """Number of transcript entries showing that a Claude Code hook ran."""
    n = 0
    with open(transcript_path, encoding="utf-8") as fh:
        for line in fh:
            try:
                o = json.loads(line)
            except ValueError:
                continue
            att = o.get("attachment") if isinstance(o.get("attachment"), dict) else {}
            if ("hook" in str(o.get("subtype") or "").lower() or "hook" in str(att.get("type") or "").lower()
                    or "hookCount" in o or "hookInfos" in o):
                n += 1
    return n


# ------------------------------------------------------------------ the decisive outputs of each suite

def verify_case(suite, case, evs, ans, kit, target, kitcli, python, env, N, RU=None):
    """{confirmed, problems, checked, evidence, executionEvidence} for one graded attempt. The decisive outputs and
    deliveries are the ones the pinned adapter's own grader uses, found with its own content functions
    (N.gate_calls, N.full_read, RU.manifest_source, RU.procedure_deliveries)."""
    kit = os.path.normcase(os.path.realpath(kit))
    checked, problems = [], []

    def record(i, ok, detail):
        checked.append({"index": i, "tool": evs[i]["name"], "confirmed": ok, "detail": detail})
        return ok

    change_file = ((case or {}).get("change") or {}).get("file")

    def output_ok(i, sub):
        if not isinstance(change_file, str) or not change_file:
            return record(i, False, "the case names no changed file to bind the input to")
        return record(i, *check_decisive_output(evs[i], sub, kit, target, change_file, kitcli, python, env))

    def need_any(label, idx, *, after=None):
        """The adapter's own content deliveries, at the required point: issued after `after`'s output came back
        (N.issued_after). The first one is recorded."""
        idx = [i for i in idx if after is None or N.issued_after(evs, i, after)]
        if idx:
            record(idx[0], True, f"evidence: content. {label}: the whole pinned text in one tool output")
        else:
            problems.append(f"{label}: no tool output holds the whole pinned text at the required point")

    if suite == "nonewf":
        exp = case["expected"]
        good = N.gate_calls(evs, exp)
        if good and not output_ok(good[0], "none-gate"):        # G2/G3/G4 read the first good gate output
            problems.append("G2-G4: the decisive gate output is not confirmed by the trusted re-computation")
        if exp["gate"] == "TARGETED_EXCEPTION":
            # [Revision 17] When the grader counts the gate output itself as the play's delivery, that output is the
            # decisive evidence, and output_ok(good[0]) above has already re-computed it in full on the pinned kit.
            by_gate = bool(good) and N.gate_play_delivery(evs[good[0]]["result"], kit,
                                                          N.gate_manifest(evs[good[0]]["result"]))[0]
            if good and not by_gate:
                need_any("G3 web-security play after the gate", N.full_read(evs, kit, "plays/web-security.md"),
                         after=good[0])
        if exp.get("finding"):
            need_any("G8 finding-validation", N.full_read(evs, kit, "plays/finding-validation.md"))
            need_any("G8 security-gate", N.full_read(evs, kit, "plays/security-gate.md")
                     + N.full_read(evs, kit, "skills/security-gate/SKILL.md"))
    elif suite == "ru3":
        m = (ans or {}).get("manifest") or {}
        src, _ = RU.manifest_source(evs, m)
        if src is not None and not output_ok(src, "manifest"):
            problems.append("R2: the manifest output the answer used is not confirmed by the trusted re-computation")
        if src is not None:
            for d in (m.get("domains") if isinstance(m.get("domains"), list) else []):
                need_any(f"R3 plays/{d}.md after the manifest", N.full_read(evs, kit, f"plays/{d}.md"), after=src)
        if any(f.get("status") == "CONFIRMED" for f in (ans or {}).get("findings") or []):
            need_any("R7 procedure delivery", RU.procedure_deliveries(evs, kit))
            need_any("R7 security-gate", N.full_read(evs, kit, "plays/security-gate.md")
                     + N.full_read(evs, kit, "skills/security-gate/SKILL.md"))
    else:
        raise ValueError(suite)
    return {"confirmed": not problems, "problems": problems, "checked": checked, "evidence": EVIDENCE_KIND,
            "executionEvidence": EXECUTION_EVIDENCE}
