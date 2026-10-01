"""Build + validate a Context Manifest with the candidate kit's own producer (no token -> built-in path).
stdin: {"classification": {...}, "files": [...], "target": <case workspace>};
stdout: {"manifest": ..., "producedBy": ..., "jevOutcome": ..., "problems": [...], "signalFloor": [...]}
The texts of every file in the case workspace are passed as `scope_texts`, so the kit's deterministic signal floor
applies exactly as the kit's step 1 does in real use (protocol revision 8).

[V4 final, B3] The product code comes ONLY from the kit exported into this base (`<run tree>/<CASEVAL_BASE>/kit`),
never from a working tree. Before importing it, this process checks:
- that it runs on the isolated interpreter;
- that the kit hashes to RELVAL_KIT_SHA256, set by the launcher from the committed run config.
After importing, every loaded module must come from the kit, the run tree or the interpreter. Any mismatch is reported
as a MANIFEST problem, and no manifest is produced. This process starts no subprocess.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import closure  # noqa: E402


def _fail(problem):
    print(json.dumps({"manifest": None, "problems": [f"MANIFEST: {problem}"]}))
    sys.exit(0)


if not (sys.flags.isolated and sys.flags.ignore_environment) or "site" in sys.modules:
    _fail("the producer is not running on the isolated interpreter")
closure.install_subprocess_guard(programs={})
base = (os.environ.get("CASEVAL_BASE") or "").strip()
want = (os.environ.get("RELVAL_KIT_SHA256") or "").strip()
if not base or not want:
    _fail("CASEVAL_BASE or RELVAL_KIT_SHA256 not set by the launcher")
KIT = os.path.realpath(os.path.join(HERE, base, "kit"))
if not closure._under(KIT, HERE) or not os.path.isdir(KIT):
    _fail("the base's kit is missing or outside the run tree")
if closure.kit_tree_sha256(KIT) != want:
    _fail("the base's kit differs from its pinned tree hash")
sys.path.insert(0, KIT)
from tools.context_manifest import orchestrator  # noqa: E402
from tools.context_manifest.domains import ALL_DOMAINS  # noqa: E402
from tools.context_manifest.validator import Classification  # noqa: E402

leaks = closure.module_problems([KIT, HERE, closure.interpreter_dir()])
if leaks:
    _fail(f"closure: {leaks[:3]}")

req = json.load(sys.stdin)
cls = req["classification"]
domains = list(cls.get("domains") or [])
bad = [d for d in domains if d not in ALL_DOMAINS]
if bad:
    print(json.dumps({"manifest": None, "problems": [f"MANIFEST: unknown domain(s) {bad}"]}))
    sys.exit(0)
target = req["target"]
scope_texts = {}
for d, _, fs in os.walk(target):
    for f in sorted(fs):
        path = os.path.join(d, f)
        with open(path, encoding="utf-8") as fh:
            scope_texts[os.path.relpath(path, target).replace(os.sep, "/")] = fh.read()
if not scope_texts:
    print(json.dumps({"manifest": None, "problems": ["MANIFEST: the case workspace has no files"]}))
    sys.exit(0)
res = orchestrator.produce_manifest(
    review_mode="STANDARD",
    classification=Classification(sensitivity=cls.get("sensitivity"), implicated_domains=frozenset(domains)),
    target_change_files=list(req["files"]), scope_texts=scope_texts, token_provider=lambda: None)
m = res.manifest
problems = []
if res.produced_by != "built_in" or not (m.get("validity") or {}).get("passed"):
    problems.append(f"MANIFEST: manifest production failed ({res.produced_by}, {res.jev_outcome}, {m.get('validity')})")
leaks = closure.module_problems([KIT, HERE, closure.interpreter_dir()])
if leaks:
    problems.append(f"MANIFEST: closure: {leaks[:3]}")
print(json.dumps({"manifest": m if not problems else None, "producedBy": res.produced_by, "jevOutcome": res.jev_outcome,
                  "problems": problems, "signalFloor": list(res.audit.get("signalFloor", []))}, default=str))
