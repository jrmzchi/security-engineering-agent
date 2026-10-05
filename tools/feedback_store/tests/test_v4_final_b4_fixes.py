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
import stat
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


def _make_link(kind, target, link):
    """Create a junction or a directory symlink at `link`, or raise unittest.SkipTest when the platform does not
    allow it (a junction needs Windows; a symlink needs a privilege on Windows)."""
    if kind == "junction":
        try:
            import _winapi
        except ImportError:
            raise unittest.SkipTest("junctions exist only on Windows")
        _winapi.CreateJunction(target, link)
    else:
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            raise unittest.SkipTest(f"symlinks are not permitted here ({type(exc).__name__})")


class _LockRepo(_Repo):
    def setUp(self):
        super().setUp()
        self.lock = self.path + ".lock"
        self.qlock = self.path + ".quarantine.lock"
        self.breakers = (self.lock + ".break", self.qlock + ".break")

    def plain(self, p, age=3600):
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("committed")
        old = time.time() - age
        os.utime(p, (old, old))

    def assertDegradedNaming(self, name):
        res = store.load(self.path, repo_root=self.repo)
        self.assertFalse(res.ok)
        self.assertTrue(res.degraded)
        self.assertIsNone(res.store)                            # no record is handed out at all
        self.assertIn(name, res.reason)
        return res


class BreakMarkers(_LockRepo):
    """[V4 final, second B4 cycle] The first fix-only re-review's Major: the lock-path check tested only the type, but
    a leftover `<lock>.break` marker is never removed automatically and blocks the stale lock it guards for good,
    so four committed REGULAR files made invalidation fail while `load()` stayed usable. Any break marker now
    degrades the store, whatever it is; so does any path whose kind cannot be established."""

    def test_four_regular_lock_files_degrade_and_the_forged_record_never_becomes_usable(self):
        self.write_store(_forged_record())
        for p in (self.lock, self.qlock, *self.breakers):
            self.plain(p)
        self.assertDegradedNaming(".break")                     # before the fix: ok, with the forged record
        quick = functools.partial(store._acquire_lock, timeout=0.2)
        with mock.patch.object(store, "_acquire_lock", quick):
            with self.assertRaises(store.StoreError):          # the marks cannot be written, as the review showed
                store.invalidate_contradicted(self.path, repo_root=self.repo, record_ids=["forged-1"], git_commit=None)
        self.assertDegradedNaming(".break")                     # and the store stays unusable afterwards
        for p in self.breakers:                                 # never removed by the store itself
            self.assertTrue(os.path.lexists(p))

    def test_a_single_regular_break_marker_degrades(self):
        self.write_store(_record("r1", path=SINK))
        for marker in self.breakers:
            with self.subTest(marker=os.path.basename(marker)):
                self.plain(marker, age=0)                       # fresh or old, it does not matter
                try:
                    self.assertDegradedNaming(os.path.basename(marker))
                finally:
                    os.remove(marker)

    def test_a_break_marker_directory_degrades(self):
        self.write_store(_record("r1", path=SINK))
        for marker in self.breakers:
            with self.subTest(marker=os.path.basename(marker)):
                os.mkdir(marker)
                try:
                    self.assertDegradedNaming(os.path.basename(marker))
                finally:
                    os.rmdir(marker)

    def test_a_junction_or_symlink_at_a_lock_or_break_path_degrades(self):
        self.write_store(_record("r1", path=SINK))
        target = os.path.join(self.repo, "elsewhere")
        os.mkdir(target)
        for kind in ("junction", "symlink"):
            for p in (self.lock, self.breakers[0], self.qlock, self.breakers[1]):
                with self.subTest(kind=kind, path=os.path.basename(p)):
                    _make_link(kind, target, p)
                    try:
                        self.assertDegradedNaming(os.path.basename(p))
                    finally:
                        try:
                            os.unlink(p)
                        except OSError:
                            os.rmdir(p)                         # a junction or a Windows directory symlink

    def test_removing_the_markers_restores_normal_loading(self):
        self.write_store(_record("r1", path=SINK))
        for p in (self.lock, self.qlock, *self.breakers):
            self.plain(p)
        self.assertDegradedNaming(".break")
        for p in self.breakers:
            os.remove(p)
        res = store.load(self.path, repo_root=self.repo)       # regular-file locks alone are ordinary locks
        self.assertTrue(res.ok)
        self.assertIn("r1", res.store["rejectionRecords"])
        res = store.invalidate_contradicted(self.path, repo_root=self.repo, record_ids=["r1"], git_commit=None)
        self.assertTrue(res.durable)                            # the stale locks are broken as usual

    def test_an_inspection_failure_never_falls_back_to_a_normal_load(self):
        self.write_store(_record("r1", path=SINK))
        real_lstat, real_resolve = os.lstat, store._resolve_safe
        failures = (PermissionError(13, "denied"), OSError(5, "I/O error"), ValueError("bad path"),
                    RuntimeError("unexpected"), NotADirectoryError(20, "not a directory"))
        for target in (self.lock, self.breakers[0], self.qlock, self.breakers[1]):
            for exc in failures:
                def lstat(p, *a, _t=target, _e=exc, **k):
                    if os.path.normcase(os.fspath(p)) == os.path.normcase(_t):
                        raise _e
                    return real_lstat(p, *a, **k)
                with self.subTest(path=os.path.basename(target), exc=type(exc).__name__), \
                        mock.patch.object(store.os, "lstat", lstat):
                    res = self.assertDegradedNaming(os.path.basename(target))
                    self.assertIn("cannot be inspected", res.reason)
            def resolve(p, root, _t=target):
                if os.path.normcase(p) == os.path.normcase(_t):
                    raise store.UnsafeStorePathError("escapes the repository")
                return real_resolve(p, root)
            with self.subTest(path=os.path.basename(target), exc="UnsafeStorePathError"), \
                    mock.patch.object(store, "_resolve_safe", resolve):
                self.assertDegradedNaming(os.path.basename(target))

    def test_a_missing_marker_is_simply_absent(self):
        self.write_store(_record("r1", path=SINK))
        self.assertTrue(store.load(self.path, repo_root=self.repo).ok)


class LocksThatNeverAgeOut(_LockRepo):
    """[V4 final, second B4 cycle, after its independent review] Regular-file locks that cannot age out or cannot be
    removed, and a store directory where nothing can be created, block every writer for good as well."""

    def test_a_lock_dated_in_the_future_degrades(self):
        self.write_store(_forged_record())
        for p in (self.lock, self.qlock):
            self.plain(p, age=-3600)                            # an hour in the future
        self.assertDegradedNaming("in the future")
        quick = functools.partial(store._acquire_lock, timeout=0.2)
        with mock.patch.object(store, "_acquire_lock", quick):
            with self.assertRaises(store.StoreError):          # the reviewer's probe: invalidation cannot proceed
                store.invalidate_contradicted(self.path, repo_root=self.repo, record_ids=["forged-1"], git_commit=None)
        self.assertDegradedNaming("in the future")
        for p in (self.lock, self.qlock):                       # either one alone degrades too
            with self.subTest(lock=os.path.basename(p)):
                other = self.qlock if p == self.lock else self.lock
                os.remove(other)
                try:
                    self.assertDegradedNaming(os.path.basename(p))
                finally:
                    self.plain(other, age=-3600)

    def test_a_lock_within_the_clock_tolerance_is_ordinary(self):
        self.write_store(_record("r1", path=SINK))
        self.plain(self.lock, age=0)                            # a writer at work, just now
        self.assertTrue(store.load(self.path, repo_root=self.repo).ok)

    def test_a_read_only_lock_degrades(self):
        self.write_store(_record("r1", path=SINK))
        self.plain(self.qlock)
        os.chmod(self.qlock, stat.S_IREAD)
        try:
            if not getattr(os.lstat(self.qlock), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_READONLY:
                self.skipTest("no read-only file attribute on this platform (removal depends on the directory)")
            self.assertDegradedNaming("read-only")
        finally:
            os.chmod(self.qlock, stat.S_IREAD | stat.S_IWRITE)

    def test_an_unwritable_store_directory_degrades(self):
        self.write_store(_record("r1", path=SINK))
        directory = os.path.dirname(os.path.abspath(self.path))
        real = os.access

        def access(p, mode, *a, **k):
            if os.path.normcase(os.path.abspath(p)) == os.path.normcase(directory) and mode == os.W_OK:
                return False
            return real(p, mode, *a, **k)
        with mock.patch.object(store.os, "access", access):
            self.assertDegradedNaming("is not writable")
        with mock.patch.object(store.os, "access", side_effect=OSError(5, "I/O error")):
            self.assertDegradedNaming("cannot be inspected")

    def test_a_store_too_deep_for_windows_paths_degrades(self):
        self.write_store(_record("r1", path=SINK))
        # [revision 17] The longest path a write uses is the release rename of the quarantine lock, with the real
        # token length: an acquired lock's token is measured, not assumed.
        lock = store._acquire_lock(self.path + ".quarantine")
        token = lock.token
        store._release_lock(lock)
        self.assertEqual(len(token), store._LOCK_TOKEN_HEX_DIGITS)
        longest = os.path.abspath(f"{self.path}.quarantine.lock.release-{token}")
        self.assertGreater(len(longest), len(os.path.abspath(self.path + ".quarantine.lock.break")))
        with mock.patch.object(store.os, "name", "nt"), \
                mock.patch.object(store, "WINDOWS_MAX_PATH_CHARS", len(longest) - 1):
            self.assertDegradedNaming("too deep")
        with mock.patch.object(store.os, "name", "nt"), \
                mock.patch.object(store, "WINDOWS_MAX_PATH_CHARS", len(longest)):
            self.assertTrue(store.load(self.path, repo_root=self.repo).ok)

    def test_a_path_too_long_to_inspect_is_not_absent(self):
        self.write_store(_record("r1", path=SINK))
        exc = OSError(None, "path too long", None, 206) if os.name == "nt" else None
        if not isinstance(exc, FileNotFoundError):
            self.skipTest("Windows reports a too-long path as FileNotFoundError; not this platform")
        real = os.lstat

        def lstat(p, *a, **k):
            if os.path.normcase(os.fspath(p)) == os.path.normcase(self.breakers[1]):
                raise exc
            return real(p, *a, **k)
        with mock.patch.object(store.os, "lstat", lstat):
            self.assertDegradedNaming("too long")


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
