"""[V4 final, B4 fix round] Regression tests for the B4 independent security review's findings in this package.

* Major 1 / user decision 2 -- Evidence Reuse is not provided in this release. A forged REJECTED record (validated
  "by a human", matching a real vulnerability's occurrence identity, every check confirmed) is refused by the
  release path, `eligibility.decide_reuse()`, also when it is loaded from a store on disk, so the candidate goes
  through full validation. `_evaluate_reuse_conditions()` would have reused it: the refusal is what stops it.
* Major 2 / user decision 3 -- a lock path that is a directory (or any other non-regular object) makes `load()`
  report the store degraded, so a record that could be neither marked STALE nor quarantined is not reusable.
* Minor 5 / user decision 6 -- the dependency-coverage check is linear in the number of hops.
"""

from __future__ import annotations

import functools
import os
import pathlib
import tempfile
import time
import unittest
from unittest import mock

from .. import eligibility, paths, schema, store
from .test_release_fixes import _record

REPO = pathlib.Path(__file__).resolve().parents[3]
SINK = "src/Repositories/ReportRepository.cs"


def _forged_record():
    """A REJECTED record an attacker could commit: a real BOLA sink, `validatedBy: human`, HIGH confidence."""
    return schema.new_rejection_record(
        record_id="forged-1",
        category="BOLA/IDOR",
        suspicion_pattern="object reference from caller-supplied ID with no visible check at the sink",
        safety_pattern="the caller enforces ownership",
        reachability_path=[
            {"path": "src/Controllers/ReportsController.cs", "qualifiedSymbol": "App.Controllers.ReportsController.Get(int)"},
            {"path": SINK, "qualifiedSymbol": "App.Repositories.ReportRepository.FindById(int)"},
        ],
        rejection_reason="ownership enforced upstream",
        evidence={"path": SINK, "observation": "no check at the sink"},
        scope="this path only",
        trace_confidence="HIGH",
        last_validation={"timestamp": "2026-10-01T00:00:00Z", "commit": None, "validatedBy": "human"},
    )


def _matching_candidate(rec):
    """Every input the reuse checks take, answered in the record's favour: the strongest case for reuse."""
    return dict(
        record=rec,
        candidate_category=rec["candidateShape"]["category"],
        candidate_evidence_path=rec["evidence"]["path"],
        candidate_reachability_path=rec["candidateShape"]["reachabilityPath"],
        candidate_trace_confidence="HIGH",
        pattern_and_scope_match=True,
        known_condition_states={},
        changed_files=[],
        hop_controls_confirmed={eligibility.hop_key(e["path"], e["qualifiedSymbol"]): True
                                for e in rec["candidateShape"]["reachabilityPath"]},
    )


class _Repo(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.path = os.path.join(self.repo, ".security", "feedback.json")
        os.makedirs(os.path.dirname(self.path))

    def tearDown(self):
        self._tmp.cleanup()

    def write_store(self, *records):
        s = store.empty_store()
        for rec in records:
            store.append_rejection_record(s, rec)
        store.write(self.path, s, repo_root=self.repo, expected_on_disk_hash=None, git_commit=None)


class EvidenceReuseNotProvided(_Repo):
    def test_a_forged_rejected_record_from_the_repository_is_never_reused(self):
        self.write_store(_forged_record())
        loaded = store.load(self.path, repo_root=self.repo)
        self.assertTrue(loaded.ok)                                    # the forgery is a well-formed record ...
        rec = loaded.store["rejectionRecords"]["forged-1"]
        self.assertTrue(eligibility._evaluate_reuse_conditions(**_matching_candidate(rec)).reusable)  # ... that would pass
        d = eligibility.decide_reuse(**_matching_candidate(rec))     # the release path
        self.assertFalse(d.reusable)
        self.assertEqual(d.reasons, [eligibility.REASON_EVIDENCE_REUSE_NOT_PROVIDED])

    def test_the_refusal_does_not_read_the_record_or_the_verdicts(self):
        class Untouchable(dict):
            def __getitem__(self, key):
                raise AssertionError("the record was read")

            def get(self, *a):
                raise AssertionError("the record was read")

        kwargs = _matching_candidate(_forged_record())
        kwargs.update(record=Untouchable(), known_condition_states=Untouchable(), hop_controls_confirmed=Untouchable())
        self.assertFalse(eligibility.decide_reuse(**kwargs).reusable)

    def test_no_environment_variable_or_flag_turns_reuse_on(self):
        rec = _forged_record()
        names = ("EVIDENCE_REUSE", "EVIDENCE_REUSE_ENABLED", "FEEDBACK_REUSE", "SECURITY_REUSE", "V4_REUSE")
        with mock.patch.dict(os.environ, {n: "1" for n in names}):
            self.assertFalse(eligibility.decide_reuse(**_matching_candidate(rec)).reusable)
        public = {n for n in dir(eligibility) if not n.startswith("_")}
        self.assertFalse({n for n in public if "ENABLE" in n.upper() or n.upper().startswith("ALLOW")}, public)

    def test_the_review_procedures_do_not_apply_feedback_records(self):
        skill = (REPO / "skills" / "security-review" / "SKILL.md").read_text(encoding="utf-8")
        play = (REPO / "plays" / "finding-validation.md").read_text(encoding="utf-8")
        for name, text in (("SKILL.md", skill), ("finding-validation.md", play)):
            with self.subTest(doc=name):
                self.assertIn("Evidence Reuse is not provided in this release", text)
                self.assertNotIn("increment_reuse_count", text)
        self.assertNotIn("skip re-invoking", skill)


class LockPathObjects(_Repo):
    def lock_paths(self):
        lock = self.path + ".lock"
        qlock = self.path + ".quarantine.lock"
        return (lock, lock + ".break", qlock, qlock + ".break")

    def test_a_directory_at_any_lock_path_degrades_the_store(self):
        self.write_store(_record("r1", path=SINK))
        for lock in self.lock_paths():
            with self.subTest(lock=os.path.basename(lock)):
                os.mkdir(lock)
                try:
                    res = store.load(self.path, repo_root=self.repo)
                    self.assertFalse(res.ok)
                    self.assertTrue(res.degraded)
                    self.assertIsNone(res.store)
                    self.assertIn(os.path.basename(lock), res.reason)
                finally:
                    os.rmdir(lock)
        self.assertTrue(store.load(self.path, repo_root=self.repo).ok)  # gone again: usable again

    def test_any_non_regular_object_or_an_uninspectable_path_degrades(self):
        # A symbolic link or another special file cannot be created here without a privilege, so lstat is faked.
        self.write_store(_record("r1", path=SINK))
        lock = self.path + ".quarantine.lock"
        real = os.lstat

        def fake(kind):
            def lstat(p, *a, **k):
                if os.path.normcase(os.fspath(p)) != os.path.normcase(lock):
                    return real(p, *a, **k)
                if kind == "link":
                    return os.stat_result((0o120777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                raise PermissionError(13, "denied", p)
            return lstat

        for kind in ("link", "denied"):
            with self.subTest(kind=kind), mock.patch.object(store.os, "lstat", fake(kind)):
                res = store.load(self.path, repo_root=self.repo)
                self.assertTrue(res.degraded)
                self.assertIn("quarantine.lock", res.reason)

    def test_a_regular_lock_file_is_an_ordinary_lock(self):
        self.write_store(_record("r1", path=SINK))
        with open(self.path + ".lock", "w", encoding="utf-8") as fh:
            fh.write("token")
        self.assertTrue(store.load(self.path, repo_root=self.repo).ok)

    def test_the_reviewed_attack_leaves_no_reusable_record(self):
        # The review's scenario: both lock directories committed, then a validation contradicts the record.
        self.write_store(_record("r1", path=SINK))
        os.mkdir(self.path + ".lock")
        os.mkdir(self.path + ".quarantine.lock")
        quick = functools.partial(store._acquire_lock, timeout=0.2)
        with mock.patch.object(store, "_acquire_lock", quick):
            with self.assertRaises(store.StoreError):          # neither the STALE mark nor the quarantine can be written
                store.invalidate_contradicted(self.path, repo_root=self.repo, record_ids=["r1"], git_commit=None)
        res = store.load(self.path, repo_root=self.repo)
        self.assertFalse(res.ok)
        self.assertTrue(res.degraded)                          # before the fix: ok, and r1 still reusable


class DependencyCoverageIsLinear(unittest.TestCase):
    def _record(self, hops):
        path = [{"path": f"src/F{i}.cs", "qualifiedSymbol": f"App.F{i}.M(int)"} for i in range(hops)]
        return schema.new_rejection_record(
            record_id="long", category="BOLA/IDOR", suspicion_pattern="p", safety_pattern="s",
            reachability_path=path, rejection_reason="r", evidence={"path": path[-1]["path"], "observation": "o"},
            scope="scope", trace_confidence="HIGH",
            last_validation={"timestamp": "t", "commit": "c", "validatedBy": "human"})

    def test_canonical_calls_grow_linearly_with_the_hops(self):
        rec = self._record(400)
        counts = []
        for hops in (200, 400):
            r = self._record(hops) if hops != 400 else rec
            with mock.patch.object(paths, "canonical", wraps=paths.canonical) as spy:
                schema.validate_rejection_record(r)
            counts.append(spy.call_count)
        self.assertLessEqual(counts[1], 2 * counts[0] + 10, counts)   # quadratic would be about 4x
        self.assertLessEqual(counts[1], 12 * 400, counts)

    def test_two_thousand_hops_validate_quickly(self):
        rec = self._record(2000)
        start = time.perf_counter()
        schema.validate_rejection_record(rec)
        self.assertLess(time.perf_counter() - start, 5.0)              # about 27 s before the fix

    def test_coverage_still_refuses_a_missing_dependency_and_folds_case(self):
        rec = self._record(3)
        rec["dependencies"] = [rec["dependencies"][0], rec["dependencies"][1]]
        with self.assertRaises(schema.SchemaError):
            schema.validate_rejection_record(rec)
        rec = self._record(3)
        rec["dependencies"] = [d.upper() for d in rec["dependencies"]]   # same paths under paths.same_path
        schema.validate_rejection_record(rec)
        self.assertEqual(schema.derive_minimum_dependencies(
            [{"path": "a/B.cs", "qualifiedSymbol": "x"}, {"path": "A/b.cs", "qualifiedSymbol": "y"},
             {"path": "c.cs", "qualifiedSymbol": "z"}]), ["a/B.cs", "c.cs"])


if __name__ == "__main__":
    unittest.main()
