"""Materialise the V4 final validation run root <R> from git objects only, and write a draft run config.

  python.exe -B build_tree.py <release repo> <release commit> <planning repo> <planning commit> <local dir> <R> <draft.json>

- `<R>/run`: relval.py's RUN_FILES. The committed ones come from `git show <release commit>:work/v4-release/relval/`.
  The two local-only RU-3 files are copied from `<local dir>`: the protocol, which names a private project and is
  therefore never committed, and its reviewer prompt, kept beside it.
- `<R>/plan`: the top-level modules of the channel packages, from `git archive <planning commit>`, tests excluded.
- `<draft.json>`: every pin except the input pins: the 52 case workspaces, the NONE case file and case targets, the
  RU-3 case target, and the two permission case workspaces (revision 20; the permission case file's own hash is in
  the draft). `relval.py pins cases|nonewf|ru3|perm` then produces them from pin-generation bases that never run a
  model.

Nothing is read from a working tree. The draft is not a run config until it is committed with its input pins, and
relval.py re-checks every pin on every command, so this script is a convenience, not a trust anchor.
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import closure  # noqa: E402

LOCAL_ONLY = ("realuse5-protocol.json", "realuse5-r5-review-prompt.md")
ENV = dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*")


def git(repo, *args):
    p = subprocess.run(["git", "-C", repo, "--no-optional-locks", *args], capture_output=True, env=ENV)
    if p.returncode != 0:
        raise SystemExit(f"STOP: git {' '.join(args[:2])}: {p.stderr.decode('utf-8', 'replace')[:300]}")
    return p.stdout


def main(release, commit, planning, plan_commit, local_dir, root, draft_path):
    import relval  # noqa: E402  -- RUN_FILES, PLAN_PACKAGES and the config shape live there
    if os.path.lexists(root):
        raise SystemExit("STOP: the run root already exists")
    commit = git(release, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
    plan_commit = git(planning, "rev-parse", "--verify", f"{plan_commit}^{{commit}}").decode().strip()
    run, plan = os.path.join(root, "run"), os.path.join(root, "plan")
    os.makedirs(run)
    for name in relval.RUN_FILES:
        dest = os.path.join(run, name)
        if name in LOCAL_ONLY:
            shutil.copyfile(os.path.join(local_dir, name), dest)
        else:
            with open(dest, "wb") as fh:
                fh.write(git(release, "show", f"{commit}:work/v4-release/relval/{name}"))
    tar = git(planning, "archive", "--format=tar", plan_commit, "--",
              *[f"tools/{p}" for p in relval.PLAN_PACKAGES], *relval.PLAN_MODULES)
    with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
        for m in tf.getmembers():
            parts = m.name.split("/")
            if m.isfile() and (m.name in relval.PLAN_MODULES or (
                    len(parts) == 3 and parts[0] == "tools" and parts[1] in relval.PLAN_PACKAGES
                    and parts[2].endswith(".py"))):
                dest = os.path.join(plan, *parts)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as fh:
                    fh.write(tf.extractfile(m).read())

    sys.path.insert(0, plan)
    from tools.batch25_measurement import workspace  # noqa: E402
    from tools.batch5_measurement import cohort3  # noqa: E402
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.realpath(root))) as tmp:
        kit = workspace.export_kit(release, commit, os.path.join(tmp, "kit"))
    corpus_path = "tests/validation/v4-release-corpus-v6-manifest.json"
    import hashlib
    exes = relval.cli_executables()
    draft = {
        "version": relval.CONFIG_VERSION,
        "note": "V4 final validation run config (revision 22). Pins only; no local paths.",
        "productCommitAtPinning": commit,
        "kitSha256": kit["treeSha256"],
        "interpreter": {"version": sys.version,
                        "files": {k: closure.file_sha(v, binary=True)
                                  for k, v in closure.list_files(closure.interpreter_dir()).items()}},
        "tree": {"planCommit": plan_commit,
                 "run": {k: closure.file_sha(v) for k, v in closure.list_files(run).items()},
                 "plan": {k: closure.file_sha(v) for k, v in closure.list_files(plan).items()}},
        "cli": {"version": cohort3.cli_version(exes.get("which") or "claude"),
                "executables": {k: closure.file_sha(v, binary=True) for k, v in exes.items()}},
        "corpus": {"version": relval.CORPUS_VERSION, "manifest": corpus_path,
                   "sha256": hashlib.sha256(git(release, "show", f"{commit}:{corpus_path}")).hexdigest()},
        "roles": {"main": {"base": "final22", "canary": list(relval.REQUIRED_CANARY)},
                  "repeat": {"base": "repeat22", "only": list(relval.REQUIRED_REPEAT)}},
        "ru3": {"base": "realuse22",
                "protocolSha256": closure.file_sha(os.path.join(run, "realuse5-protocol.json")),
                "reviewPromptSha256": closure.file_sha(os.path.join(run, "realuse5-r5-review-prompt.md"))},
        "nonewf": {"base": "nonewf22"},
        "perm": {"base": "perm22", "cases": relval.PERM_CASES,
                 "casesSha256": hashlib.sha256(git(release, "show", f"{commit}:{relval.PERM_CASES}")).hexdigest()},
    }
    probs = relval.config_problems(draft, need_pins=False)
    if probs:
        raise SystemExit(f"STOP: draft config: {probs}")
    with open(draft_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(draft, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"root": "built", "kitSha256": draft["kitSha256"], "planCommit": plan_commit,
                      "runFiles": len(draft["tree"]["run"]), "planFiles": len(draft["tree"]["plan"])}))


if __name__ == "__main__":
    if len(sys.argv) != 8:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
