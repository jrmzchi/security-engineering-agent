"""Closure checks for the V4 final validation package (standard library only).

The condition (V4 final, B3): every piece of non-standard-library Python code that the harness runs, in the launcher
process and in every Python subprocess it starts, lies in a tree whose files are pinned by hash. It is checked
mechanically, by every command, before any model is started.

How the condition is met:
- **The interpreter is a pinned embedded CPython.** Its `python313._pth` puts it in isolated mode: no `site`, no user
  site, no `.pth` files, and PYTHONPATH and the current directory are ignored. Its directory, standard-library zip
  included, must match a pinned file list exactly (`interpreter_problems`). Every Python subprocess the harness starts
  uses `sys.executable`, so it runs under the same interpreter.
- **The import path holds only hashed trees.** sys.path is the interpreter's two entries plus the trees the process
  inserts (the run tree, the channel-library tree, the exported kit). Each of those must match its pinned file list
  exactly, so nothing else is importable (`tree_problems`).
- **The modules actually loaded are checked as well** (`module_problems`): each must have come from one of the
  process's allowed roots, or be built in or frozen.
- **Subprocesses are limited by an audit hook** (`install_subprocess_guard`):
  - only git, tar, the pinned CLI, and this interpreter running a script from the run tree may start;
  - on Windows the hook checks `_winapi.CreateProcess`, so it judges the program that really starts;
  - the other process-starting calls (`os.system`, `os.exec*`, `os.spawn*`, `os.posix_spawn*`, `os.startfile`) are
    refused.

Out of scope:
- git, tar and the operating system are trusted tools, not pinned;
- the CLI is pinned by version and by the hash of its executable;
- the model service is external;
- code that calls the OS directly (ctypes) bypasses the hook, and no pinned code does;
- the runner's own tool environment is the user's real environment, disclosed in the protocol.
"""
from __future__ import annotations

import hashlib
import os
import sys

STDLIB_ZIP = "python313.zip"


def sha_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def sha_raw(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def file_sha(path: str, *, binary: bool = False) -> str:
    with open(path, "rb") as fh:
        raw = fh.read()
    return sha_raw(raw) if binary else sha_bytes(raw)


def _under(path: str, root: str) -> bool:
    path, root = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(root))
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:                      # different drives
        return False


def list_files(root: str, *, skip_dirs=()) -> dict:
    """{relative posix path: absolute path} of every file under `root`, skipping the named top-level directories."""
    out = {}
    for d, dirs, files in os.walk(root):
        rel_d = os.path.relpath(d, root).replace(os.sep, "/")
        if rel_d == ".":
            dirs[:] = sorted(x for x in dirs if x not in skip_dirs)
        for f in files:
            rel = f if rel_d == "." else f"{rel_d}/{f}"
            out[rel] = os.path.join(d, f)
        for x in list(dirs):
            p = os.path.join(d, x)
            if os.path.islink(p) or is_junction(p):   # a link or junction to a directory is listed, never followed
                out[(x if rel_d == "." else f"{rel_d}/{x}") + "/"] = p
                dirs.remove(x)
    return out


def tree_digest(pins: dict) -> str:
    """One hash for a {relative path: sha256} file list."""
    h = hashlib.sha256()
    for rel in sorted(pins):
        h.update(f"{rel}\0{pins[rel]}\n".encode("utf-8"))
    return h.hexdigest()


def tree_problems(name: str, root: str, pins: dict, *, skip_dirs=(), binary: bool = False) -> list:
    """[] if `root` holds exactly the pinned files with the pinned hashes (skipping `skip_dirs` at the top level)."""
    if not isinstance(pins, dict) or not pins:
        return [f"{name}: no pinned file list"]
    if not os.path.isdir(root):
        return [f"{name}: {root!r} is not a directory"]
    found = list_files(root, skip_dirs=skip_dirs)
    out = []
    extra = sorted(set(found) - set(pins))
    missing = sorted(set(pins) - set(found))
    if extra:
        out.append(f"{name}: unpinned file(s) {extra[:5]}")
    if missing:
        out.append(f"{name}: missing file(s) {missing[:5]}")
    for rel in sorted(set(found) & set(pins)):
        p = found[rel]
        if os.path.islink(p):
            out.append(f"{name}: {rel} is a link")
            continue
        try:
            if file_sha(p, binary=binary) != pins[rel]:
                out.append(f"{name}: {rel} differs from its pin")
        except OSError as exc:
            out.append(f"{name}: {rel} unreadable ({type(exc).__name__})")
    return out


def kit_tree_sha256(root: str) -> str:
    """The same digest as the channel library's `workspace.tree_sha256` (the kit hash every run config pins).
    Re-implemented here because a kit process must not import the channel library (both are packages named `tools`);
    tests assert the two agree."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            with open(p, "rb") as fh:
                h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def interpreter_dir() -> str:
    return os.path.dirname(os.path.realpath(sys.executable))


def interpreter_problems(pin: dict) -> list:
    """[] if this process runs on the pinned, isolated embedded interpreter."""
    if not isinstance(pin, dict):
        return ["interpreter: no pin"]
    out = []
    if sys.version != pin.get("version"):
        out.append(f"interpreter: version {sys.version!r} is not the pinned one")
    if not (sys.flags.isolated and sys.flags.ignore_environment):
        out.append("interpreter: not in isolated mode (the embedded python313._pth must be in force)")
    if "site" in sys.modules:       # without site, no user site, no site-packages and no .pth file is processed
        out.append("interpreter: the site module was imported")
    out += tree_problems("interpreter", interpreter_dir(), pin.get("files"), binary=True)
    return out


def module_problems(allowed_roots) -> list:
    """[] if every loaded module came from one of `allowed_roots`, or is built in or frozen."""
    roots = [r for r in allowed_roots if r]
    out = []
    for name, mod in sorted(sys.modules.items()):
        if mod is None:
            continue
        spec = getattr(mod, "__spec__", None)
        origin = getattr(spec, "origin", None) if spec is not None else None
        paths = []
        if origin and origin not in ("built-in", "frozen"):
            paths.append(origin)
        f = getattr(mod, "__file__", None)
        if f:
            paths.append(f)
        for p in getattr(mod, "__path__", None) or []:     # a package's (or namespace package's) directories
            paths.append(p)
        for p in paths:
            if not any(_under(p, r) for r in roots):
                out.append(f"module {name} loaded from outside the pinned trees")
                break
    return out



def is_junction(path: str) -> bool:
    f = getattr(os.path, "isjunction", None)
    return bool(f and f(path))


def _norm_exe(p) -> str:
    return os.path.normcase(os.path.realpath(os.fspath(p))) if p else ""


def resolve_program(name: str, cwd: str = None) -> str:
    """The file a bare or relative program name actually starts.
    - On Windows this follows CreateProcess (lpApplicationName NULL). `.exe` is appended when the name has no
      extension. A name with a directory part is taken as is. A bare name is searched for in: the directory this
      interpreter was loaded from, the current directory, the system directory, the 16-bit system directory, the
      Windows directory, then PATH.
      [B3 review #3] `shutil.which` searches PATH first, so it named Git's tar while System32's tar actually ran.
    - On POSIX it is `shutil.which`."""
    name = os.fspath(name)
    if os.name != "nt":
        import shutil
        return shutil.which(name) or name if not os.path.dirname(name) else name
    if not os.path.splitext(os.path.basename(name))[1]:
        name += ".exe"
    if os.path.dirname(name):
        return os.path.join(cwd or os.getcwd(), name)
    windir = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    dirs = [os.path.dirname(sys.executable), cwd or os.getcwd(), os.path.join(windir, "System32"),
            os.path.join(windir, "System"), windir] + [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    for d in dirs:
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p
    return name


def install_subprocess_guard(*, programs, python_scripts_root=None) -> None:
    """Refuse, inside this process, every process start except the allowed programs and this interpreter running a
    script under `python_scripts_root` (None: this interpreter may start nothing). `programs` maps a name (for
    messages) to a program name or path, resolved here the same way the start itself resolves it.

    [B3 review #3]
    - **The `subprocess.Popen` event is checked.** The program is resolved as the OS start will resolve it
      (`resolve_program`), not by `shutil.which`.
    - **On Windows, `_winapi.CreateProcess` must follow an approved Popen.** It is the call every Python-level start
      goes through, including multiprocessing's spawn. Its audit arguments are not used: this CPython build passes
      them garbled; the command line arrives as `'\\x02'`. Instead, an approved Popen leaves a one-time pass in
      thread-local storage, and the CreateProcess call consumes it. So a start that did not go through an approved
      Popen (multiprocessing, a direct `_winapi.CreateProcess`) is refused.
    - Code that calls the OS directly (ctypes) is outside this guard; no pinned code does."""
    import threading
    allowed = {_norm_exe(resolve_program(p)) for p in programs.values() if p}
    py = _norm_exe(sys.executable)
    approved = threading.local()

    def _script_ok(argv) -> bool:
        rest = [a for a in argv[1:] if a not in ("-B", "-I")]
        return python_scripts_root is not None and bool(rest) and not rest[0].startswith("-") \
            and rest[0].endswith(".py") and _under(rest[0], python_scripts_root)

    def _check(target, argv, label):
        if target == py:
            if not _script_ok([str(a) for a in argv]):
                raise RuntimeError("closure: this interpreter may only run a script from the run tree")
        elif target not in allowed:
            raise RuntimeError(f"closure: starting {os.path.basename(str(label))!r} is not allowed")

    def hook(event, args):
        if event == "subprocess.Popen":
            approved.ok = False
            executable, argv = args[0], args[1]
            if isinstance(argv, bytes):
                argv = os.fsdecode(argv)
            if isinstance(argv, str):        # Windows: the joined command line handed to CreateProcess
                argv = split_command_line(argv) if os.name == "nt" else [argv]
            else:
                argv = [os.fsdecode(a) for a in (argv or [])]
            if executable:
                target = _norm_exe(resolve_program(executable))
            elif argv:
                target = _norm_exe(resolve_program(argv[0]))   # CreateProcess searches the parent's cwd
            else:
                raise RuntimeError("closure: a process start without a program is not allowed")
            _check(target, argv, executable or argv[0])
            approved.ok = True
        elif os.name == "nt" and event == "_winapi.CreateProcess":
            if not getattr(approved, "ok", False):
                raise RuntimeError("closure: a process start that did not go through an approved subprocess call "
                                   "is not allowed")
            approved.ok = False
        elif event in ("os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile"):
            raise RuntimeError(f"closure: {event} is not allowed")
    sys.addaudithook(hook)


def split_command_line(line: str) -> list:
    """The argument vector of a command line. On Windows it is split exactly as the started program will split it
    (CommandLineToArgvW)."""
    if os.name != "nt":
        import shlex
        return shlex.split(line)
    if not line.strip():
        return []
    import ctypes
    from ctypes import wintypes
    fn = ctypes.windll.shell32.CommandLineToArgvW
    fn.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    fn.restype = ctypes.POINTER(wintypes.LPWSTR)
    n = ctypes.c_int(0)
    ptr = fn(line, ctypes.byref(n))
    if not ptr:
        raise RuntimeError("closure: the command line could not be parsed")
    try:
        return [ptr[i] for i in range(n.value)]
    finally:
        ctypes.windll.kernel32.LocalFree(ptr)
