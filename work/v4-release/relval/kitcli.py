"""Trusted re-computation of a kit CLI command (part of the hashed run tree; standard library plus the pinned kit).

  <embedded python> -B kitcli.py <kit dir> <cwd> <cli command> [args ...]

relval.py uses it to check a runner's decisive gate or manifest output:
- it runs the same `tools.context_manifest.cli` command, with the same arguments and working directory;
- it runs on the pinned interpreter and the base's pinned kit;
- it prints exactly what the CLI writes, stdout and stderr together, in the order written, and then one final line
  `KITCLI_EXIT <code>`.

Before importing the kit it checks two things: that it runs isolated, and that the kit hashes to RELVAL_KIT_SHA256.
After running, every loaded module must be from the kit, the run tree or the interpreter. It may start no process:
the kit CLI starts none.
"""
import io
import os
import sys
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import closure  # noqa: E402


def fail(why):
    print(f"KITCLI_REFUSED {why}")
    sys.exit(3)


if not (sys.flags.isolated and sys.flags.ignore_environment) or "site" in sys.modules:
    fail("not on the isolated interpreter")
if len(sys.argv) < 4:
    fail("usage")
KIT, CWD, ARGS = os.path.realpath(sys.argv[1]), sys.argv[2], sys.argv[3:]
closure.install_subprocess_guard(programs={})
want = (os.environ.get("RELVAL_KIT_SHA256") or "").strip()
if not want or not closure._under(KIT, HERE) or closure.kit_tree_sha256(KIT) != want:
    fail("the kit is not the pinned kit of a base in the run tree")
sys.path.insert(0, KIT)
os.chdir(CWD)
from tools.context_manifest import cli  # noqa: E402

buf = io.StringIO()
with redirect_stdout(buf), redirect_stderr(buf):
    try:
        code = cli.main(ARGS)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
leaks = closure.module_problems([KIT, HERE, closure.interpreter_dir()])
if leaks:
    fail(f"closure: {leaks[:3]}")
out = buf.getvalue()
# [Revision 17] The gate now delivers play text, which may be non-ASCII: written as UTF-8 whatever the console or pipe
# code page, and read back as UTF-8 by runner_evidence.recompute().
sys.stdout.reconfigure(encoding="utf-8", errors="strict")
sys.stdout.write(out if not out or out.endswith("\n") else out + "\n")
print(f"KITCLI_EXIT {code}")
