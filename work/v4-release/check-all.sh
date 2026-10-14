#!/usr/bin/env bash
# Run every V4 check in one go: the context_manifest, feedback_store and relval suites, then the repository
# consistency check compared against a recorded baseline. A local convenience, not a release gate: release steps
# still run the PowerShell 5.1 / 7 consistency checks themselves.
#
# No machine path lives here. Set the environment first (an untracked env file is the usual way):
#   PY                      an isolated Python interpreter (the embedded one; checked, exit 2 otherwise)
#   RELVAL_TEST_PLANNING    a checkout of the planning repo
#   RELVAL_TEST_PRODUCT     the product checkout (default: this repository)
#   GIT_CONFIG_*            a process-local safe.directory, when git needs one
#
# Usage: bash work/v4-release/check-all.sh [--update-baseline]
# Exit: 0 every suite passes and the consistency hits equal the baseline; 1 otherwise; 2 setup error.
#
# The baseline holds the hits without line numbers (category, file, quoted text, sorted), so an edit above a hit
# does not make every later hit look new. --update-baseline rewrites it from the current output; review that diff
# like any other change.

set -uo pipefail

[ -n "${PY:-}" ] || { echo "check-all: set PY to the Python interpreter" >&2; exit 2; }
[ -n "${RELVAL_TEST_PLANNING:-}" ] || { echo "check-all: set RELVAL_TEST_PLANNING to a planning repo checkout" >&2; exit 2; }
# Most relval classes skip on a non-isolated interpreter, and a skip must not read as a pass.
"$PY" -c 'import sys; sys.exit(0 if sys.flags.isolated and sys.flags.ignore_environment else 1)' \
    || { echo "check-all: PY must be an isolated interpreter (the embedded one)" >&2; exit 2; }
ROOT=$(git rev-parse --show-toplevel) || exit 2
cd "$ROOT" || exit 2
export RELVAL_TEST_PRODUCT="${RELVAL_TEST_PRODUCT:-$ROOT}"
BASELINE=work/v4-release/consistency-baseline.txt
fail=0

suite() {
    local name=$1 out rc
    shift
    out=$("$PY" -B -m unittest "$@" 2>&1)
    rc=$?
    echo "$name: $(printf '%s\n' "$out" | grep -E '^(Ran |OK|FAILED)' | tr '\n' ' ')"
    if [ "$rc" -ne 0 ]; then
        fail=1
        printf '%s\n' "$out" | grep -E '^(FAIL|ERROR):' || printf '%s\n' "$out" | tail -5
    fi
}

suite context_manifest discover -s tools/context_manifest/tests -t .
suite feedback_store discover -s tools/feedback_store/tests -t .
suite relval discover -s work/v4-release/relval -p "test_*.py"

cc=$(bash scripts/macos/consistency-check.sh 2>&1)
rc=$?
echo "consistency: exit $rc, $(printf '%s\n' "$cc" | tail -1)"
if [ "$rc" -eq 2 ]; then
    printf '%s\n' "$cc"
    exit 2
fi
# One line per hit: "CATEGORY | file | quoted text" (the quote is absent for some hits).
hits=$(printf '%s\n' "$cc" | tr -d '\r' | sed -n '/^Repository Consistency Check$/,/^Result:$/p' | sed '1d;$d' \
    | awk '
        /^[^ ]/ && NF { cat = $0; next }
        /^  "/        { rec = rec " | " substr($0, 3); next }
        /^  [^ ]/     { if (rec != "") print rec; p = substr($0, 3); sub(/:[0-9]+$/, "", p); rec = cat " | " p; next }
        END           { if (rec != "") print rec }' \
    | LC_ALL=C sort)

if [ "${1:-}" = "--update-baseline" ]; then
    printf '%s\n' "$hits" > "$BASELINE"
    echo "consistency: baseline rewritten ($BASELINE)"
elif [ ! -f "$BASELINE" ]; then
    echo "consistency: no baseline at $BASELINE"
    fail=1
elif diff -q <(tr -d '\r' < "$BASELINE") <(printf '%s\n' "$hits") > /dev/null; then
    echo "consistency: hits equal the baseline"
else
    echo "consistency: hits differ from the baseline (- baseline, + now):"
    diff -u <(tr -d '\r' < "$BASELINE") <(printf '%s\n' "$hits") | tail -n +3
    fail=1
fi

exit "$fail"
