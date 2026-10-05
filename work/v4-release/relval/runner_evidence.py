"""Runner command evidence for the V4 final validation, revision 16, with revision 17's G3 gate delivery (part of the hashed run tree; standard library).

**The boundary (user decisions, 2026-10-01 and 2026-10-02).**
- The closure (closure.py) fixes the **trusted validation implementation**: the launcher, the adapters, relman, the
  result tool, the channel library, and every subprocess the harness starts.
- The commands a runner agent executes itself are the **behaviour under test**, not part of that closure.

**Decisive gate and manifest outputs (NONE G2-G4, RU-3 R2).** Such an output counts only when all three hold:
- **The call is the one supported form** (`STANDARD_FORM`). Naming a kit path, using `python -c`, or reading a kit
  file never makes such an output count. Neither does an unsupported form whose output happens to look right.
  [Revision 15's Major: a `-c` call naming a kit file was accepted for these slots without any comparison.]
- **Its inputs are the case's pinned inputs** (`input_binding`). `--root` resolves to the case's pinned target, and
  the file arguments resolve to exactly the case's changed file. [Revision 16 review #1: otherwise the call could
  have run on a decoy file outside the target, or on another file inside it.]
- **The trusted implementation, re-run independently, gives exactly the same result.** That re-run is `kitcli.py`,
  run on the pinned kit with the same arguments. Exactly the same result means:
  - the complete output, after line-ending normalisation;
  - and the exact exit status.

Anything else is unconfirmed.

**The interpreter's identity is not a criterion.** The re-computation decides the value, whichever interpreter the
runner used. So this module neither infers the interpreter from the environment nor records it as a fact. No
method of obtaining `sys.executable` is needed, and none is used.

**Decisive file deliveries** are G3, G8, R3 and R7, the whole text of a pinned play or procedure. The adapter's grader
already requires that the output hold the pinned file's whole text. Here, in addition:
- a `Read` must lie inside the pinned kit;
- a Bash read must be an interpreter call that names only files inside it.

**Hooks.** No gate relies on a Claude Code hook. A transcript that records a hook having run makes the run
unconfirmed. Unrecorded hook runs are not tested, and that is disclosed.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess

KIT_CLI_MODULE = "tools.context_manifest.cli"
DECISIVE_SUBCOMMANDS = ("none-gate", "manifest")
INTERPRETER_TOKENS = ("python", "python3")
SAFE_FLAGS = ("-B", "-u")
STANDARD_FORM = ('cd "<KIT>" && python -m tools.context_manifest.cli <none-gate|manifest> <args>  (or `;` instead '
                 'of `&&`, or with the shell already in <KIT> from an earlier `cd`)')
_MSYS_DRIVE = re.compile(r"^/([A-Za-z])(/|$)")
_EXIT = re.compile(r"\AExit code (-?\d+)\n")
TRUNCATION_MARKERS = ("[truncated]", "Output too large", "characters truncated", "... [")


# ------------------------------------------------------------------ paths

def msys_arg(arg):
    """The argument as Git Bash hands it to a native Windows program, or None if that cannot be reproduced here.
    A drive path `/c/x` becomes `C:/x`, also after `=` in `--opt=/c/x`. Any other absolute POSIX path is mapped by
    MSYS to its own root, which is not reproduced."""
    def conv(s):
        if _MSYS_DRIVE.match(s):
            return _MSYS_DRIVE.sub(lambda m: m.group(1).upper() + ":/", s)
        if s.startswith("/"):
            return None
        return s
    if os.name != "nt":
        return arg
    if arg.startswith("-") and "=" in arg:
        k, v = arg.split("=", 1)
        v2 = conv(v)
        return None if v2 is None else f"{k}={v2}"
    return conv(arg)


def _abs(path, cwd):
    if path is None or path.startswith("~"):
        return None
    path = msys_arg(path) if os.name == "nt" else path
    if path is None:
        return None
    if not os.path.isabs(path):
        if cwd is None:
            return None
        path = os.path.join(cwd, path)
    return os.path.normcase(os.path.realpath(path))


def _under(p, root):
    try:
        return p is not None and os.path.commonpath([p, root]) == root
    except ValueError:
        return False


# ------------------------------------------------------------------ command parsing

def segments(command):
    """The command split into simple commands joined by `&&` or `;`, or None if it uses anything else: pipes,
    redirection, subshells, substitution, variables, globs, background jobs, `||`, or more than one line."""
    if any(c in command for c in ("$", "`")) or "\n" in command.strip():
        return None
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        toks = list(lex)
    except ValueError:
        return None
    segs, cur = [], []
    for t in toks:
        if t in ("&&", ";"):
            if not cur:
                return None
            segs.append(cur)
            cur = []
        elif set(t) <= set("|&;<>()"):
            return None
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    return segs or None


class Tracker:
    """Replays a run's Bash calls in order, keeping the runner shell's working directory. It starts at the case target.
    A `cd X` segment changes it for the rest of that call and for later calls. A call that cannot be parsed but may
    change directory makes it unknown from then on."""

    def __init__(self, start):
        self.cwd = os.path.normcase(os.path.realpath(start))

    def run(self, command):
        """[(cwd before the segment, segment tokens)] for the call, or None if the call cannot be parsed."""
        segs = segments(command or "")
        if segs is None:
            if re.search(r"(^|[\s;&|(])(cd|pushd|popd)\b", command or ""):
                self.cwd = None
            return None
        out = []
        for seg in segs:
            out.append((self.cwd, seg))
            if seg[0] in ("cd", "pushd", "popd"):
                self.cwd = _abs(seg[1], self.cwd) if seg[0] == "cd" and len(seg) == 2 else None
        return out


def standard_call(step, kit):
    """(argv for the kit CLI, cwd) if the call is the one supported form, else (None, why)."""
    if not step:
        return None, "the command cannot be parsed (pipe, redirection, subshell, variable or other shell syntax)"
    *cds, (cwd, last) = step
    if any(seg[0] != "cd" or len(seg) != 2 for _, seg in cds):
        return None, "only `cd <dir>` may come before the kit CLI call"
    if not last or os.path.basename(last[0]).lower().removesuffix(".exe") not in INTERPRETER_TOKENS \
            or os.path.dirname(last[0]):
        return None, "the call is not `python -m tools.context_manifest.cli ...`"
    rest = last[1:]
    while rest and rest[0] in SAFE_FLAGS:
        rest = rest[1:]
    if rest[:2] != ["-m", KIT_CLI_MODULE] or len(rest) < 3 or rest[2] not in DECISIVE_SUBCOMMANDS:
        return None, "the call is not `python -m tools.context_manifest.cli <none-gate|manifest> ...`"
    if cwd is None or cwd != kit:
        return None, "the kit CLI was not run from the pinned kit"
    args = [msys_arg(a) for a in rest[2:]]
    # bash expands a tilde only at the start of a word or right after `=`; `PROGRA~1` (an 8.3 short name) is literal
    if any(a is None or any(c in a for c in "*?[") or a.startswith("~") or "=~" in a for a in args):
        return None, "an argument cannot be reproduced exactly (a POSIX path outside a drive, a glob or a tilde)"
    return args, cwd


# ------------------------------------------------------------------ results

def _norm(text):
    lines = (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(ln.rstrip() for ln in lines).strip("\n")


def runner_result(e):
    """(exit status, output) of a Bash call as the transcript records it, or (None, why)."""
    res = e.get("result")
    if not isinstance(res, str):
        return None, "no result"
    if any(m in res for m in TRUNCATION_MARKERS):
        return None, "the result is truncated"
    if e.get("isError"):
        m = _EXIT.match(res.replace("\r\n", "\n"))
        if not m:
            return None, "an error result without an exit status (the command did not run as recorded)"
        return int(m.group(1)), res.replace("\r\n", "\n")[m.end():]
    return 0, res


def recompute(kitcli, python, kit, cwd, args, env):
    """(exit status, complete output) of the trusted re-run, or (None, why)."""
    # [Revision 17] kitcli writes UTF-8 (the gate's play text may be non-ASCII); an undecodable byte becomes U+FFFD,
    # which then fails the comparison: never a confirmation.
    p = subprocess.run([python, "-B", kitcli, kit, cwd, *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=300, env=env)
    m = re.search(r"(?:\A|\n)KITCLI_EXIT (-?\d+)\n?\Z", p.stdout)
    if p.returncode != 0 or not m:
        return None, (p.stdout + p.stderr)[-300:]
    return int(m.group(1)), p.stdout[:m.start()]


_MANIFEST_VALUE_OPTIONS = ("--mode", "--sensitivity", "--domains", "--factor-adjustment", "--evidence", "--root")


def input_binding(args, cwd, target, change_file):
    """None if the call reads exactly the case's pinned input, else why not. `--root` must resolve to the case's
    pinned target; the file arguments must resolve to exactly the case's changed file under it. The argument syntax
    is the kit CLI's own (none-gate: an optional leading `--root R`, then files; manifest: value options, then files)."""
    sub, rest, root, files = args[0], list(args[1:]), ".", []
    if sub == "none-gate":
        if rest[:1] == ["--root"]:
            if len(rest) < 2:
                return "`--root` without a directory"
            root, rest = rest[1], rest[2:]
        files = rest
    else:
        i = 0
        while i < len(rest):
            if rest[i] in _MANIFEST_VALUE_OPTIONS:
                if i + 1 >= len(rest):
                    return f"`{rest[i]}` without a value"
                if rest[i] == "--root":
                    root = rest[i + 1]
                i += 2
                continue
            files.append(rest[i])
            i += 1
    want_root = os.path.normcase(os.path.realpath(target))
    root_abs = _abs(root, cwd)
    if root_abs != want_root:
        return "`--root` is not the case's pinned target"
    got = {os.path.normcase(os.path.realpath(os.path.join(root_abs, f))) for f in files}
    want = {os.path.normcase(os.path.realpath(os.path.join(want_root, change_file)))}
    if got != want:
        return "the file arguments are not exactly the case's changed file"
    return None


def check_decisive_output(e, step, kit, target, change_file, kitcli, python, env):
    """(confirmed, detail) for a call whose gate or manifest output decides a check."""
    if e["name"] != "Bash":
        return False, f"a {e['name']} call cannot carry a gate or manifest output"
    if "#" in str(e["input"].get("command", "")):
        # bash and shlex need not agree on where a comment starts; a decisive call must not depend on either
        return False, "unsupported form: a `#` in the command"
    args, cwd = standard_call(step, kit)
    if args is None:
        return False, f"unsupported form: {cwd} (supported: {STANDARD_FORM})"
    why = input_binding(args, cwd, target, change_file)
    if why:
        return False, f"not the pinned input: {why}"
    code, out = runner_result(e)
    if code is None:
        return False, out
    rcode, rout = recompute(kitcli, python, kit, cwd, args, env)
    if rcode is None:
        return False, f"the trusted re-computation failed: {rout}"
    if rcode != code:
        return False, f"exit status {code} differs from the trusted re-computation's {rcode}"
    if _norm(out) != _norm(rout):
        return False, "the output differs from the trusted re-computation"
    return True, "complete output and exit status equal the trusted re-computation"


def check_delivery(e, step, kit):
    """(confirmed, detail) for a call whose output delivers a pinned file's whole text (the grader checks the text)."""
    if e["name"] == "Read":
        p = _abs(str(e["input"].get("file_path", "")), None)
        return (_under(p, kit), "Read inside the pinned kit" if _under(p, kit) else "Read outside the pinned kit")
    if e["name"] != "Bash":
        return False, f"tool {e['name']} is not a supported delivery"
    if not step:
        return False, "the command cannot be parsed"
    calls = [(cwd, seg) for cwd, seg in step if seg[0] != "cd"]
    if len(calls) != 1 or any(seg[0] != "cd" or len(seg) != 2 for _, seg in step[:-1]):
        return False, "a delivery must be one interpreter call, after `cd` only"
    cwd, seg = calls[0]
    if os.path.basename(seg[0]).lower().removesuffix(".exe") not in INTERPRETER_TOKENS:
        return False, f"a delivery through {seg[0]!r} is not supported"
    rest = [a for a in seg[1:] if a not in SAFE_FLAGS]
    if rest[:1] == ["-c"] and len(rest) >= 2:
        refs = [_abs(s, cwd) for _, s in re.findall(r"""r?(['"])(.+?)\1""", rest[1])]
    elif rest and not rest[0].startswith("-") and _under(_abs(rest[0], cwd), kit):
        refs = [_abs(a, cwd) for a in rest[1:] if not a.startswith("-")]
    else:
        return False, "a delivery must be `python -c <code>` or a kit script"
    paths = [r for r in refs if r is not None and os.path.isfile(r)]
    if not paths or not all(_under(r, kit) for r in paths):
        return False, "a delivery must name files inside the pinned kit only"
    return True, "interpreter read of a pinned kit file"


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


# ------------------------------------------------------------------ the decisive calls of each suite

def _steps(evs, target):
    tr, steps = Tracker(target), {}
    for i, e in enumerate(evs):
        if e["name"] == "Bash":
            steps[i] = tr.run(str(e["input"].get("command", "")))
    return steps


def verify_case(suite, case, evs, ans, kit, target, kitcli, python, env, N, RU=None):
    """{confirmed, problems, checked} for one graded attempt. The decisive calls are the ones the pinned adapter's
    own grader uses, found with its own functions (N.bash_cmds, N.full_read, RU.manifest_source, RU.r7_candidates)."""
    kit = os.path.normcase(os.path.realpath(kit))
    steps = _steps(evs, target)
    checked, problems = [], []

    def record(i, ok, detail):
        checked.append({"index": i, "tool": evs[i]["name"], "confirmed": ok, "detail": detail})
        return ok

    change_file = ((case or {}).get("change") or {}).get("file")

    def output_ok(i):
        if not isinstance(change_file, str) or not change_file:
            return record(i, False, "the case names no changed file to bind the input to")
        return record(i, *check_decisive_output(evs[i], steps.get(i), kit, target, change_file, kitcli, python, env))

    def delivery_ok(i):
        return record(i, *check_delivery(evs[i], steps.get(i), kit))

    def need_any(label, idx, *, after=None):
        idx = [i for i in idx if after is None or i > after]
        if idx and not any(delivery_ok(i) for i in idx):
            problems.append(f"{label}: no delivery the grader counts could be confirmed")

    if suite == "nonewf":
        exp = case["expected"]
        want = "TARGETED_EXCEPTION web-security" if exp["gate"] == "TARGETED_EXCEPTION" else "STOP_NONE"
        good = [i for i, e in N.bash_cmds(evs) if "none-gate" in str(e["input"].get("command", ""))
                and want in (e["result"] or "") and exp["gateFile"] in e["input"].get("command", "")
                and (exp["gate"] != "STOP_NONE" or not e["isError"])]
        if good and not output_ok(good[0]):                    # G2/G3/G4 read the first good gate call
            problems.append("G2-G4: the decisive gate output is not confirmed by the trusted re-computation")
        if exp["gate"] == "TARGETED_EXCEPTION":
            # [Revision 17] When the grader counts the gate output itself as the play's delivery, that output is the
            # decisive evidence, and output_ok(good[0]) above has already re-computed it in full on the pinned kit.
            # Otherwise a later delivery must be confirmed, as before.
            by_gate = bool(good) and N.gate_play_delivery(evs[good[0]]["result"], kit,
                                                          N.gate_manifest(evs[good[0]]["result"]))[0]
            if not by_gate:
                need_any("G3 web-security play after the gate", N.full_read(evs, kit, "plays/web-security.md"),
                         after=good[0] if good else None)
        if exp.get("finding"):
            need_any("G8 finding-validation", N.full_read(evs, kit, "plays/finding-validation.md"))
            need_any("G8 security-gate", N.full_read(evs, kit, "plays/security-gate.md")
                     + N.full_read(evs, kit, "skills/security-gate/SKILL.md"))
    elif suite == "ru3":
        m = (ans or {}).get("manifest") or {}
        src, _ = RU.manifest_source(evs, m)
        if src is not None and not output_ok(src):
            problems.append("R2: the manifest output the answer used is not confirmed by the trusted re-computation")
        for d in (m.get("domains") if isinstance(m.get("domains"), list) else []):
            need_any(f"R3 plays/{d}.md after the manifest", N.full_read(evs, kit, f"plays/{d}.md"), after=src)
        if any(f.get("status") == "CONFIRMED" for f in (ans or {}).get("findings") or []):
            cand = RU.r7_candidates(evs, kit)
            ids = set(cand["read"]) | set(cand["bash"])
            need_any("R7 procedure delivery", [i for i, e in enumerate(evs) if e.get("id") in ids])
            need_any("R7 security-gate", N.full_read(evs, kit, "plays/security-gate.md")
                     + N.full_read(evs, kit, "skills/security-gate/SKILL.md"))
    else:
        raise ValueError(suite)
    return {"confirmed": not problems, "problems": problems, "checked": checked}
