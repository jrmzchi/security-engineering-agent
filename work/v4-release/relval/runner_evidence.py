"""Runner command evidence for the V4 final validation (part of the hashed run tree; standard library only).

**The boundary (user decision, 2026-10-01).**
- The closure (closure.py) fixes the **trusted validation implementation**: the launcher, the adapters, relman, the
  result tool, the channel library, and the subprocesses the harness starts.
- The commands a runner agent executes itself are the **behaviour under test**. The closure does not claim to fix
  them.
- Wherever such a command's output decides a PASS or FAIL, this module checks four things against the run's
  transcript:
  - **the command:** a supported shape, with no PATH or PYTHON* override, no pipe, no subshell and no redirection;
  - **the kit:** the command resolves inside the base's pinned kit, through its effective working directory or
    PYTHONPATH;
  - **the actual Python:** the interpreter the runner's shell resolves for the command. It is found by searching the
    runner's PATH as Git Bash does, and recorded with its hash. An app-execution alias, the `py` launcher, or a
    `tools` package that would shadow the kit makes it unconfirmable;
  - **the output:** a kit CLI command is re-run by the trusted `kitcli.py` on the pinned kit, with the same
    arguments and working directory, and its decisive lines must match. A file read must contain the pinned file's
    whole text, which the adapter's own grader already requires.
- **A decisive command that cannot be confirmed means the case does not pass.** The adapter's own grade is kept as
  recorded; the launcher's outcome adds this condition.

**Hooks.** No gate relies on a Claude Code hook. A runner transcript that records a hook having run marks the run
unconfirmed (`hook_records`). Whether a `claude -p --restricted` session runs user hooks without recording them was
not tested; that limitation is disclosed, and no gate depends on it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess

INTERPRETER_TOKENS = ("python", "python3")
SAFE_ENV_ASSIGN = ("PYTHONIOENCODING", "PYTHONUTF8", "PYTHONDONTWRITEBYTECODE")
SAFE_FLAGS = ("-B", "-u")
_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
_MSYS = re.compile(r"^/([A-Za-z])(/|$)")
KIT_CLI_MODULE = "tools.context_manifest.cli"


# ------------------------------------------------------------------ the runner's interpreter (resolved, never run)

def _git_bash_dirs():
    """The directories Git Bash puts before the Windows PATH (its `~/bin`, `/usr/local/bin`, `/mingw64/bin`,
    `/usr/bin`), found from git's own install directory."""
    import shutil
    git = shutil.which("git")
    if not git:
        return []
    root = os.path.dirname(os.path.dirname(os.path.realpath(git)))          # ...\Git\{cmd|mingw64\bin}\git.exe
    if os.path.basename(root).lower() == "mingw64":
        root = os.path.dirname(root)
    return [os.path.join(os.path.expanduser("~"), "bin"), os.path.join(root, "usr", "local", "bin"),
            os.path.join(root, "mingw64", "bin"), os.path.join(root, "usr", "bin")]


def resolve_runner_interpreters(env):
    """{token: record} for each interpreter token, as the runner's shell would resolve it with this environment."""
    dirs = (_git_bash_dirs() if os.name == "nt" else []) + [d for d in (env.get("PATH") or "").split(os.pathsep) if d]
    out = {}
    for tok in INTERPRETER_TOKENS:
        names = [tok + ".exe", tok] if os.name == "nt" else [tok]
        found = next((os.path.join(d, n) for d in dirs for n in names if os.path.isfile(os.path.join(d, n))), None)
        rec = {"token": tok, "path": found, "confirmable": False, "why": None}
        if not found:
            rec["why"] = "not found on the runner's PATH"
        elif "windowsapps" in os.path.normcase(found):
            rec["why"] = "an app-execution alias (WindowsApps), not an interpreter that can be hashed"
        else:
            with open(found, "rb") as fh:
                rec["sha256"] = hashlib.sha256(fh.read()).hexdigest()
            idir = os.path.dirname(found)
            site = os.path.join(idir, "Lib", "site-packages") if os.name == "nt" else None
            user = os.path.join(env.get("APPDATA", ""), "Python") if os.name == "nt" else None
            rec["sitePackagesPth"] = sorted(f for f in os.listdir(site) if f.endswith(".pth")) \
                if site and os.path.isdir(site) else []
            shadows = []
            for base in [p for p in (site, idir) if p] + _user_site_dirs(user):
                for cand in ("tools", "tools.py"):
                    p = os.path.join(base, cand)
                    if os.path.isfile(p) or os.path.isfile(os.path.join(p, "__init__.py")):
                        shadows.append(p)
            rec["toolsShadow"] = shadows
            if shadows:
                rec["why"] = "a regular `tools` package or module would shadow the kit's namespace package"
            else:
                rec["confirmable"] = True
        out[tok] = rec
    return out


def _user_site_dirs(user_root):
    if not user_root or not os.path.isdir(user_root):
        return []
    return [os.path.join(user_root, d, "site-packages") for d in os.listdir(user_root)
            if os.path.isdir(os.path.join(user_root, d, "site-packages"))]


def environment_problems(env):
    """Variables in the runner's inherited environment that would make its interpreter's imports undeterminable."""
    return [n for n in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONPLATLIBDIR",
                        "PYTHONEXECUTABLE") if (env.get(n) or "").strip()]


# ------------------------------------------------------------------ command parsing

def _win(p):
    return _MSYS.sub(lambda m: m.group(1).upper() + ":/", p)


def _abs(path, cwd):
    if path is None:
        return None
    path = _win(path)
    if path.startswith("~"):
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


def segments(command):
    """The command split into simple commands joined by `&&` or `;`, or None if it uses anything else (pipes,
    redirection, subshells, substitution, background jobs, `||`)."""
    if "$(" in command or "`" in command or "\n" in command.strip():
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
    """Replays a run's Bash calls in order, keeping the runner shell's working directory. It starts at the case target;
    a `cd X` changes it for the rest of the call and for later calls. An unparseable `cd` makes it unknown."""

    def __init__(self, start):
        self.cwd = os.path.normcase(os.path.realpath(start))

    def run(self, command):
        """[(cwd before the segment, segment tokens)] for the call, or None if the call cannot be parsed."""
        segs = segments(command or "")
        if segs is None:
            if re.search(r"(^|[\s;&|(])cd\s", command or ""):
                self.cwd = None
            return None
        out = []
        for seg in segs:
            out.append((self.cwd, seg))
            if seg[0] == "cd":
                self.cwd = _abs(seg[1], self.cwd) if len(seg) == 2 else None
        return out


def python_call(seg, cwd, interps, kit):
    """For one simple command: (problems, info). info = {kind, argv, cwd, ...} when it is an interpreter call."""
    env, i = {}, 0
    while i < len(seg) and _ASSIGN.match(seg[i]):
        k, v = _ASSIGN.match(seg[i]).groups()
        env[k] = v
        i += 1
    if i >= len(seg):
        return ["only variable assignments"], None
    exe, rest = seg[i], seg[i + 1:]
    base = os.path.basename(_win(exe)).lower()
    base = base[:-4] if base.endswith(".exe") else base
    if base not in INTERPRETER_TOKENS:
        return [], None                                            # not an interpreter call
    probs = []
    for k in env:
        if k == "PYTHONPATH":
            entries = [_abs(e, cwd) for e in env[k].replace(";", os.pathsep).split(os.pathsep) if e]
            if not entries or entries[0] != kit:
                probs.append("PYTHONPATH does not start with the pinned kit")
        elif k not in SAFE_ENV_ASSIGN:
            probs.append(f"the command sets {k}")
    if os.path.dirname(exe):
        recs = [r for r in interps.values() if r.get("path") and os.path.normcase(os.path.realpath(r["path"]))
                == _abs(exe, cwd)]
        rec = recs[0] if recs else {"confirmable": False, "why": "an interpreter path other than the recorded one"}
    else:
        rec = interps.get(base) or {"confirmable": False, "why": "unknown interpreter"}
    if not rec.get("confirmable"):
        probs.append(f"interpreter {exe!r}: {rec.get('why')}")
    j = 0
    while j < len(rest) and rest[j] in SAFE_FLAGS:
        j += 1
    info = {"interpreter": rec.get("path"), "interpreterSha256": rec.get("sha256"), "cwd": cwd,
            "pythonpathKit": "PYTHONPATH" in env}
    if rest[j:j + 2] and rest[j] == "-m" and len(rest) > j + 1 and rest[j + 1] == KIT_CLI_MODULE:
        info.update(kind="kitcli", args=rest[j + 2:])
        if not ("PYTHONPATH" in env or (cwd is not None and cwd == kit)):
            probs.append("the kit CLI is not run from the pinned kit (working directory or PYTHONPATH)")
    else:
        info.update(kind="other", args=rest[j:])
    return probs, info


# ------------------------------------------------------------------ output comparison

def decisive_lines(text):
    """(action line, decisive manifest fields) of a kit CLI output; None for a part that is absent."""
    lines = [ln.rstrip("\r") for ln in (text or "").replace("\r\n", "\n").split("\n")]
    action = None
    for k, ln in enumerate(lines):
        if ln in ("NONE_GATE",) and k + 1 < len(lines):
            action = lines[k + 1]
            break
        if ln in ("MANIFEST_OK", "MANIFEST_ERROR"):
            action = ln
            break
    man = None
    ml = [ln for ln in lines if ln.startswith("manifest: ")]
    if ml:
        try:
            m = json.loads(ml[-1][len("manifest: "):])
            man = {k: m.get(k) for k in ("reviewMode", "sensitivity", "domains", "reviewBudget", "scannersSelected",
                                          "producedBy")}
            man["validityPassed"] = (m.get("validity") or {}).get("passed") if isinstance(m, dict) else None
        except ValueError:
            man = "unparseable"
    return action, man


def recompute(kitcli, python, kit, cwd, args, env):
    p = subprocess.run([python, "-B", kitcli, kit, cwd, *args], capture_output=True, text=True, timeout=300, env=env)
    out = p.stdout
    m = re.search(r"\nKITCLI_EXIT (-?\d+)\s*$", "\n" + out)
    if p.returncode != 0 or not m:
        return None, None, (out + p.stderr)[-300:]
    return out[:m.start()].rstrip("\n") if m.start() else "", int(m.group(1)), None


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


# ------------------------------------------------------------------ one call

def check_call(e, step, interps, kit, kitcli, python, env, *, recompute_output):
    """(confirmed, detail) for one decisive tool call. `step` is the Tracker output for a Bash call."""
    if e["name"] == "Read":
        p = _abs(str(e["input"].get("file_path", "")), None)
        return (_under(p, kit), "Read inside the pinned kit" if _under(p, kit) else "Read outside the pinned kit")
    if e["name"] != "Bash":
        return False, f"tool {e['name']} is not a supported evidence source"
    if step is None:
        return False, "the command's shape cannot be confirmed (pipe, redirection, subshell or unparseable)"
    calls = []
    for cwd, seg in step:
        if seg[0] == "cd":
            continue
        probs, info = python_call(seg, cwd, interps, kit)
        if info is None and not probs:
            return False, f"a decisive output came from {seg[0]!r}, not from an interpreter call"
        if probs:
            return False, "; ".join(probs)
        calls.append(info)
    if len(calls) != 1:
        return False, f"{len(calls)} interpreter calls in one command"
    info = calls[0]
    if info["kind"] == "kitcli":
        if not recompute_output:
            return True, "kit CLI call (output not decisive here)"
        cwd = info["cwd"] or kit
        out, code, err = recompute(kitcli, python, kit, cwd, info["args"], env)
        if err is not None:
            return False, f"the trusted re-computation failed: {err}"
        mine, theirs = decisive_lines(out), decisive_lines(e.get("result") or "")
        if mine != theirs or (code != 0) != bool(e.get("isError")):
            return False, f"output differs from the trusted re-computation ({theirs[0]!r} vs {mine[0]!r})"
        return True, "kit CLI output matches the trusted re-computation"
    args = info["args"]
    if args[:1] == ["-c"] and len(args) >= 2:
        candidates = re.findall(r"""r?(['"])(.+?)\1""", args[1])
        refs = [_abs(s, info["cwd"]) for _, s in candidates]
    elif args and not args[0].startswith("-"):
        script = _abs(args[0], info["cwd"])
        if not _under(script, kit):
            return False, "the interpreter ran a script outside the pinned kit"
        refs = [_abs(a, info["cwd"]) for a in args[1:] if not a.startswith("-")]
    else:
        return False, "an interpreter call that is neither the kit CLI, `-c` nor a kit script"
    paths = [r for r in refs if r is not None and os.path.isfile(r)]
    if not paths or not all(_under(r, kit) for r in paths):
        return False, "a read through the interpreter must name files inside the pinned kit only"
    return True, "interpreter read of a pinned kit file"


# ------------------------------------------------------------------ the decisive calls of each suite

def _steps(evs, target):
    tr, steps = Tracker(target), {}
    for i, e in enumerate(evs):
        if e["name"] == "Bash":
            steps[i] = tr.run(str(e["input"].get("command", "")))
    return steps


def verify_case(suite, case, evs, ans, kit, target, interps, kitcli, python, env, N, RU=None):
    """{confirmed, problems, checked} for one graded attempt. The decisive calls are the ones the pinned adapter's
    own grader uses, found with its own functions (N.full_read, RU.manifest_source, RU.r7_candidates)."""
    kit = os.path.normcase(os.path.realpath(kit))
    steps = _steps(evs, target)
    checked, problems = [], []

    def ok(i, *, output):
        c, d = check_call(evs[i], steps.get(i), interps, kit, kitcli, python, env, recompute_output=output)
        checked.append({"index": i, "tool": evs[i]["name"], "confirmed": c, "detail": d})
        return c

    def need_any(label, idx, *, output=False, after=None):
        idx = [i for i in idx if after is None or i > after]
        if idx and not any(ok(i, output=output) for i in idx):
            problems.append(f"{label}: no decisive call could be confirmed")

    if suite == "nonewf":
        exp = case["expected"]
        want = "TARGETED_EXCEPTION web-security" if exp["gate"] == "TARGETED_EXCEPTION" else "STOP_NONE"
        good = [i for i, e in N.bash_cmds(evs) if "none-gate" in str(e["input"].get("command", ""))
                and want in (e["result"] or "") and exp["gateFile"] in e["input"].get("command", "")
                and (exp["gate"] != "STOP_NONE" or not e["isError"])]
        if good and not ok(good[0], output=True):              # G2/G3/G4 read the first good gate call
            problems.append("G2-G4: the decisive gate call could not be confirmed")
        if exp["gate"] == "TARGETED_EXCEPTION":
            need_any("G3 web-security play", N.full_read(evs, kit, "plays/web-security.md"),
                     after=good[0] if good else None)
        if exp.get("finding"):
            need_any("G8 finding-validation", N.full_read(evs, kit, "plays/finding-validation.md"))
            need_any("G8 security-gate", N.full_read(evs, kit, "plays/security-gate.md")
                     + N.full_read(evs, kit, "skills/security-gate/SKILL.md"))
    elif suite == "ru3":
        m = (ans or {}).get("manifest") or {}
        src, _ = RU.manifest_source(evs, m)
        if src is not None and not ok(src, output=True):
            problems.append("R2: the manifest call the answer used could not be confirmed")
        for d in (m.get("domains") if isinstance(m.get("domains"), list) else []):
            need_any(f"R3 plays/{d}.md", N.full_read(evs, kit, f"plays/{d}.md"), after=src)
        if any(f.get("status") == "CONFIRMED" for f in (ans or {}).get("findings") or []):
            cand = RU.r7_candidates(evs, kit)
            ids = set(cand["read"]) | set(cand["bash"])
            need_any("R7 procedure delivery", [i for i, e in enumerate(evs) if e.get("id") in ids])
            need_any("R7 security-gate", N.full_read(evs, kit, "plays/security-gate.md")
                     + N.full_read(evs, kit, "skills/security-gate/SKILL.md"))
    else:
        raise ValueError(suite)
    return {"confirmed": not problems, "problems": problems, "checked": checked}
