"""Trusted re-computation of a kit CLI command (part of the hashed run tree; standard library plus the pinned kit).

  <embedded python> -B kitcli.py <kit dir> <cwd> <cli command> [args ...]

relval.py uses it to check a runner's decisive command:
- it runs the same `tools.context_manifest.cli` command, with the same arguments and working directory;
- it runs on the pinned interpreter and the base's pinned kit;
- it prints exactly what the CLI prints, then one final line `KITCLI_EXIT <code>`.

Before importing the kit it checks isolation and that the kit hashes to RELVAL_KIT_SHA256. After running, every loaded
module must be from the kit, the run tree or the interpreter. The only process it may start is git, which the NONE
gate can call.
"""
import io
import os
import sys
from contextlib import redirect_stdout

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
closure.install_subprocess_guard(programs={"git": "git"})
want = (os.environ.get("RELVAL_KIT_SHA256") or "").strip()
if not want or not closure._under(KIT, HERE) or closure.kit_tree_sha256(KIT) != want:
    fail("the kit is not the pinned kit of a base in the run tree")
sys.path.insert(0, KIT)
os.chdir(CWD)
from tools.context_manifest import cli  # noqa: E402

buf = io.StringIO()
with redirect_stdout(buf):
    try:
        code = cli.main(ARGS)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
leaks = closure.module_problems([KIT, HERE, closure.interpreter_dir()])
if leaks:
    fail(f"closure: {leaks[:3]}")
sys.stdout.write(buf.getvalue())
print(f"KITCLI_EXIT {code}")
