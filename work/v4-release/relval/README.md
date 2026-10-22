# relval: V4 final validation (map)

External validation adapters and their tests; not part of the product tree. Rules live in
`work/v4-release/final-validation-protocol-r22.md` (it inherits revision 18's evidence rules,
`final-validation-protocol-r18.md` §1; revision 20 added the permission step; revision 21 runs every canary case after a valid FAILED; revision 22 leaves NW-2's report scope and the permission cases' content to the user's review, so a met mechanical pre-check is `PRECHECK_MET_PENDING_REVIEW`, never PASS or MET). Several files are large (`test_relval.py` ~100 KB, the adapters
35–42 KB): locate with Grep on the names below, then Read with `offset`/`limit`.

| File | Job | Start here |
|---|---|---|
| `relval.py` | Launcher (revision 22, revision 18's evidence rules): pins, closure and base checks, runs the suites, writes the summary | `main`, `static_problems`, `run_workflow_suite`, `run_cases_suite`, `run_perm_suite` |
| `closure.py` | Closure checks: tree digests, interpreter and module roots, subprocess guard | `tree_problems`, `install_subprocess_guard` |
| `build_tree.py` | Materialises the run root from git objects; writes a draft run config | `main` |
| `caseval.py` | The 52-case corpus: one isolated workspace and runner request per case, grading | `attempt`, `grade`, `grade_findings` |
| `permval.py` | Revision 22 permission cases: plan from the pinned case file, their mechanical pre-check and summary (run through `caseval.py`); the content is the user's review | `items`, `grade`, `gate_of`, `install` |
| `caseresult.py` | Case-bound result tool the runner reports through | `CaseServer`, `problems` |
| `nonewf.py` | TARGETED/NONE workflow cases (NW-1..3); also the shared transcript parser | `events`, `issued_after`, `delivered`, `gate_calls`, `grade` |
| `realuse5.py` | RU-3 real-use case; wraps `nonewf.events` (drops denied calls) | `manifest_source`, `procedure_deliveries`, `grade`, `run_review` |
| `runner_evidence.py` | Content evidence: re-computes decisive CLI outputs and checks deliveries | `check_decisive_output`, `verify_case` |
| `kitcli.py` | Trusted re-computation of a kit CLI command (hashed run tree) | — |
| `relman.py` | Builds and validates a Context Manifest with the candidate kit's producer | — |
| `extract_shapes.py` | Turns a runner transcript into a content-free shape fixture | `shape` |

Tests (`RELVAL_TEST_PLANNING`, `RELVAL_TEST_PRODUCT`, an isolated interpreter such as the embedded one, `-B`;
most classes skip otherwise;
`work/v4-release/check-all.sh` runs them with the other suites):

- `test_relval.py`: config shape, closure, subprocess guard, runner evidence (`RunnerEvidenceUnit`,
  `Revision18ContentEvidence`), plan binding, launcher as a process (`LauncherProcess`), `relman`
  (`RelmanProcess`), play delivery (`Revision17PlayDelivery`). Adapters are imported from a scratch copy by
  `_import_adapters`.
- `test_permval.py`: the permission pre-check (M2, M3; hints never decide), the review-pending gate, the case file
  and its fixtures.
- `test_nonewf_g9.py`: G9, the NONE workflow report's scope check (revision 21); revision 22 keeps it as a record
  only on NW-2 (`verdict`).
- `test_caseval_evidence.py`: the review prompt's evidence instruction and the evidence binding (revision 21).
- `test_transcript_shapes.py`: the parser's ordering assumptions on `testdata/shapes/*.jsonl` (shapes of real runner
  transcripts). Add the shape of every new runner transcript kept: `python -I extract_shapes.py testdata/shapes
  LABEL=path/to/transcript.jsonl`. Never commit a raw transcript.
