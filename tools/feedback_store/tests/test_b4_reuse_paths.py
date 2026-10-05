"""[V4 final, B4] Evidence Reuse, end to end through the store on disk: the fresh, stale, contradicted, undecidable and
disabled paths, and that reuse never causes a finding to be missed.

Each test writes a real `.security/feedback.json`, loads it with `store.load()` and decides with
`eligibility._evaluate_reuse_conditions()`. A contradicted record is then invalidated with
`store.invalidate_contradicted()` and the store reloaded, so the paths run as one sequence, not as isolated helpers.

[V4 final, user decision 2 on the B4 security review] Evidence Reuse is not provided in this release: the public
`eligibility.decide_reuse()` refuses every record, and no procedure calls `_evaluate_reuse_conditions()`. These tests
keep the retained checks working for a future, trusted design; test_v4_final_b4_fixes.py tests the release path.

"Never missed because of reuse" is shown in two ways:
1. A record that a later validation contradicts can no longer be reused: it is STALE on disk, or the store is
   quarantined, and the next review validates the candidate in full.
2. Reuse never removes a scanner or a candidate (the negative-control suite, test_negative_control.py). That suite
   proves it by import graph and signature. Here, as a cross-check: the scanner selection is identical with and
   without a store holding a reusable record.
"""

from __future__ import annotations

import os
import re
import tempfile
import unittest

from .. import eligibility, store
from .test_release_fixes import _record

PATH = "a/Repository.cs"


def _decide(rec, **over):
    kwargs = dict(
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
    kwargs.update(over)
    return eligibility._evaluate_reuse_conditions(**kwargs)


class ReusePaths(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.path = os.path.join(self.repo, ".security", "feedback.json")
        os.makedirs(os.path.dirname(self.path))
        s = store.empty_store()
        store.append_rejection_record(s, _record("r1", path=PATH))
        store.write(self.path, s, repo_root=self.repo, expected_on_disk_hash=None, git_commit=None)

    def tearDown(self):
        self._tmp.cleanup()

    def loaded_record(self):
        res = store.load(self.path, repo_root=self.repo)
        return res, (res.store["rejectionRecords"]["r1"] if res.ok else None)

    def test_fresh_record_is_reused_only_when_every_check_passes(self):
        res, rec = self.loaded_record()
        self.assertTrue(res.ok)
        self.assertTrue(_decide(rec).reusable)
        hop = rec["candidateShape"]["reachabilityPath"][0]
        for over, reason in (
                (dict(pattern_and_scope_match=False), eligibility.REASON_PATTERN_OR_SCOPE_NOT_CONFIRMED),
                (dict(changed_files=[PATH]), eligibility.REASON_DEPENDENCY_CHANGED),
                (dict(hop_controls_confirmed={eligibility.hop_key(hop["path"], hop["qualifiedSymbol"]): False}),
                 eligibility.REASON_HOP_CONTROL_NOT_CONFIRMED)):
            with self.subTest(reason=reason):
                d = _decide(rec, **over)
                self.assertFalse(d.reusable)
                self.assertIn(reason, d.reasons)

    def test_undecidable_inputs_mean_full_validation(self):
        _, rec = self.loaded_record()
        d = _decide(rec, pattern_and_scope_match=None)               # not re-inspected: unknown
        self.assertFalse(d.reusable)
        hop = rec["candidateShape"]["reachabilityPath"][0]
        d = _decide(rec, hop_controls_confirmed={eligibility.hop_key(hop["path"], hop["qualifiedSymbol"]): None})
        self.assertFalse(d.reusable)
        d = _decide(rec, hop_controls_confirmed={})                   # a hop nobody re-confirmed
        self.assertFalse(d.reusable)

    def test_a_contradicted_record_is_stale_on_disk_and_never_reused_again(self):
        _, rec = self.loaded_record()
        self.assertTrue(_decide(rec).reusable)                        # before: reusable
        res = store.invalidate_contradicted(self.path, repo_root=self.repo, record_ids=["r1"], git_commit=None)
        self.assertTrue(res.durable)
        loaded, rec = self.loaded_record()                            # the next review reloads from disk
        self.assertTrue(loaded.ok)
        d = _decide(rec)
        self.assertFalse(d.reusable)
        self.assertEqual(d.reasons, [eligibility.REASON_RECORD_STALE])

    def test_conflicting_store_content_disables_reuse_for_the_run(self):
        raw = open(self.path, encoding="utf-8").read()
        dup, n = re.subn(r'("rejectionRecords"\s*:\s*\{)', r'\1"r1": {"recordId": "r1"}, ', raw, count=1)
        self.assertEqual(n, 1)
        with open(self.path, "w", encoding="utf-8") as fh:            # the same id twice: two conflicting entries
            fh.write(dup)
        res = store.load(self.path, repo_root=self.repo)
        self.assertFalse(res.ok)
        self.assertTrue(res.degraded)
        self.assertIsNone(res.store)

    def test_a_missing_store_reuses_nothing_and_a_corrupt_one_degrades_and_is_kept(self):
        os.remove(self.path)
        res = store.load(self.path, repo_root=self.repo)
        self.assertTrue(res.ok)                                       # nothing recorded ...
        self.assertEqual(res.store["rejectionRecords"], {})           # ... so nothing can be reused
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        res = store.load(self.path, repo_root=self.repo)
        self.assertFalse(res.ok)
        self.assertTrue(res.degraded)
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), b"{not json")               # a corrupt store is never overwritten

    def test_a_quarantined_store_reuses_nothing(self):
        store._write_quarantine(self.path, repo_root=self.repo, record_ids=["r1"], detail="test")
        res = store.load(self.path, repo_root=self.repo)
        self.assertFalse(res.ok)
        self.assertTrue(res.degraded)
        self.assertTrue(res.quarantined)


class ReuseNeverRemovesScannersOrCandidates(unittest.TestCase):
    def test_scanner_selection_is_identical_with_and_without_a_reusable_record(self):
        from tools.context_manifest import producer
        from tools.context_manifest.validator import Classification
        cls = Classification(sensitivity=None, implicated_domains=frozenset({"authorization", "code-review"}))
        without = producer.build_manifest(review_mode="STANDARD", target_change_files=[PATH], classification=cls)
        with tempfile.TemporaryDirectory() as repo:
            p = os.path.join(repo, ".security", "feedback.json")
            os.makedirs(os.path.dirname(p))
            s = store.empty_store()
            store.append_rejection_record(s, _record("r1", path=PATH))
            store.write(p, s, repo_root=repo, expected_on_disk_hash=None, git_commit=None)
            with_store = producer.build_manifest(review_mode="STANDARD", target_change_files=[PATH], classification=cls)
        for key in ("domains", "scannersSelected", "scannersSkipped", "reviewBudget"):
            self.assertEqual(without.get(key), with_store.get(key), key)


if __name__ == "__main__":
    unittest.main()
