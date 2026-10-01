"""[V4 final] Evidence-store integrity fixes, each pinned so that the previous code fails.

1. **Lock ownership.** A lock carries a random token, and release removes only a lock that holds the releaser's
   token. Release first checks the lock in place and leaves another writer's lock untouched. Only its own lock,
   young enough, is renamed aside and checked again before it is deleted.
   A writer re-checks ownership and the lock's age right before it writes. The paused-owner interleaving that the
   old release allowed is reproduced: owner A's lock is broken as stale, B acquires, and A releases. B's lock must
   survive, and A's write must be refused.
2. **Duplicate JSON keys** fail closed. The store degrades on load; a quarantine marker cannot be read.
3. **append_rejection_record refuses an id that is already a miss record**, the direction not tested before.
4. **qualifiedSymbol support boundary.** Go receiver forms and C++ anonymous-namespace forms are refused
   consistently, including the import-path form the old check accepted. The supported forms stay accepted.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
import unittest.mock

from .. import schema, store
from .test_release_fixes import _miss, _record


def _age(path, seconds):
    old = time.time() - seconds
    os.utime(path, (old, old))


class LockOwnershipTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.path = os.path.join(self.repo, "feedback.json")
        self.lock = store._lock_path_for(self.path)

    def tearDown(self):
        self._tmp.cleanup()

    def leftovers(self):
        return sorted(f for f in os.listdir(self.repo) if ".release-" in f or f.endswith(".break"))

    def test_a_lock_carries_its_token_and_release_removes_only_that_lock(self):
        held = store._acquire_lock(self.path, timeout=1.0)
        self.assertIsInstance(held, store.HeldLock)
        self.assertEqual(len(held.token), 32)
        with open(self.lock, encoding="ascii") as fh:
            self.assertEqual(fh.read(), held.token)
        store._release_lock(held)
        self.assertFalse(os.path.exists(self.lock))
        self.assertEqual(self.leftovers(), [])

    def test_release_never_deletes_another_writers_lock(self):
        held = store._acquire_lock(self.path, timeout=1.0)
        with open(self.lock, "w", encoding="ascii") as fh:
            fh.write("b" * 32)                         # the lock is now another writer's
        store._release_lock(held)
        with open(self.lock, encoding="ascii") as fh:
            self.assertEqual(fh.read(), "b" * 32)
        self.assertEqual(self.leftovers(), [])

    def test_the_paused_owner_interleaving_keeps_b_and_refuses_a(self):
        a = store._acquire_lock(self.path, timeout=1.0)
        _age(self.lock, store.LOCK_STALE_SECONDS + 5)   # A paused past the stale threshold
        b = store._acquire_lock(self.path, timeout=2.0)  # B breaks A's stale lock and acquires
        self.assertNotEqual(a.token, b.token)
        with self.assertRaises(store.LockOwnershipLostError):
            store._assert_lock_owned(a)                  # A, resumed, must not write
        store._release_lock(a)                           # the old code deleted B's lock here
        with open(self.lock, encoding="ascii") as fh:
            self.assertEqual(fh.read(), b.token)
        store._assert_lock_owned(b)                      # B still owns it
        store._release_lock(b)
        self.assertFalse(os.path.exists(self.lock))
        self.assertEqual(self.leftovers(), [])

    def test_reproduction_with_the_old_interface_only(self):
        # Uses only _acquire_lock/_release_lock as they existed before: the old release deleted B's lock here.
        a = store._acquire_lock(self.path, timeout=1.0)
        _age(self.lock, store.LOCK_STALE_SECONDS + 5)
        b = store._acquire_lock(self.path, timeout=2.0)
        store._release_lock(a)
        self.assertTrue(os.path.exists(self.lock), "A's release deleted the lock B now holds")
        store._release_lock(b)

    def test_a_lost_lock_release_never_moves_the_holders_lock(self):
        # B review #1, V1: A's lock was broken and B holds the lock. A's release must not even move B's lock, or
        # a third writer could acquire in the instant the name is free.
        a = store._acquire_lock(self.path, timeout=1.0)
        _age(self.lock, store.LOCK_STALE_SECONDS + 5)
        b = store._acquire_lock(self.path, timeout=2.0)
        with unittest.mock.patch.object(store.os, "rename", wraps=os.rename) as rename, \
                unittest.mock.patch.object(store.os, "link", wraps=os.link) as link, \
                unittest.mock.patch.object(store.os, "remove", wraps=os.remove) as remove:
            store._release_lock(a)
        self.assertEqual((rename.call_count, link.call_count, remove.call_count), (0, 0, 0))
        with open(self.lock, encoding="ascii") as fh:
            self.assertEqual(fh.read(), b.token)
        store._assert_lock_owned(b)
        with self.assertRaises(FileExistsError):          # C still cannot acquire while B holds it
            os.close(os.open(self.lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
        store._release_lock(b)
        self.assertFalse(os.path.exists(self.lock))
        self.assertEqual(self.leftovers(), [])

    def test_an_own_lock_too_close_to_the_stale_threshold_is_left_to_age_out(self):
        held = store._acquire_lock(self.path, timeout=1.0)
        _age(self.lock, store.LOCK_STALE_SECONDS - store.LOCK_OWNERSHIP_MARGIN_SECONDS + 1)
        with unittest.mock.patch.object(store.os, "rename", wraps=os.rename) as rename:
            store._release_lock(held)
        self.assertEqual(rename.call_count, 0)
        with open(self.lock, encoding="ascii") as fh:
            self.assertEqual(fh.read(), held.token)     # left in place ...
        _age(self.lock, store.LOCK_STALE_SECONDS + 5)
        b = store._acquire_lock(self.path, timeout=2.0)   # ... and a later writer breaks it as stale
        store._assert_lock_owned(b)
        store._release_lock(b)
        self.assertFalse(os.path.exists(self.lock))
        self.assertEqual(self.leftovers(), [])

    def test_restoring_a_foreign_lock_never_overwrites_a_newer_one(self):
        # Reachable only when this writer pauses past the margin between the in-place check and the move:
        # simulated by replacing the lock right before the rename.
        held = store._acquire_lock(self.path, timeout=1.0)
        real_rename = os.rename
        real_read = store._read_lock_token
        swapped = []

        def b_replaces_then_rename(src, dst):
            if src == self.lock and not swapped:
                swapped.append(1)
                with open(self.lock, "w", encoding="ascii") as fh:
                    fh.write("b" * 32)                   # B's lock, which A's release then moves aside
            return real_rename(src, dst)

        def read_then_c_acquires(p):
            token = real_read(p)
            if ".release-" in p:
                with open(self.lock, "x", encoding="ascii") as fh:
                    fh.write("c" * 32)                   # C acquires in the instant the name is free
            return token
        with unittest.mock.patch.object(store.os, "rename", side_effect=b_replaces_then_rename), \
                unittest.mock.patch.object(store, "_read_lock_token", side_effect=read_then_c_acquires):
            store._release_lock(held)
        with open(self.lock, encoding="ascii") as fh:
            self.assertEqual(fh.read(), "c" * 32)        # C's lock is untouched
        self.assertEqual(self.leftovers(), [])            # B's moved lock is dropped; B's own check refuses B's write

    def test_there_is_no_compare_then_delete_window(self):
        # Whatever replaces the lock after release has begun is moved aside first and checked afterwards, so a
        # concurrent replacement can never be the file that release deletes.
        held = store._acquire_lock(self.path, timeout=1.0)
        real_rename = os.rename
        renamed = []

        def swap_then_rename(src, dst):
            if src == self.lock and not renamed:
                with open(self.lock, "w", encoding="ascii") as fh:
                    fh.write("d" * 32)                   # D's lock replaces ours right before the move
            renamed.append((src, dst))
            return real_rename(src, dst)
        with unittest.mock.patch.object(store.os, "rename", side_effect=swap_then_rename):
            store._release_lock(held)
        with open(self.lock, encoding="ascii") as fh:
            self.assertEqual(fh.read(), "d" * 32)

    def test_write_refuses_when_the_lock_was_taken_over_and_leaves_the_file_unchanged(self):
        h = store.write(self.path, store.empty_store(), repo_root=self.repo, expected_on_disk_hash=None, git_commit=None)
        with open(self.path, "rb") as fh:
            before = fh.read()
        real_acquire = store._acquire_lock

        def acquire_then_lose(path, **kw):
            held = real_acquire(path, **kw)
            with open(held, "w", encoding="ascii") as fh:
                fh.write("e" * 32)
            return held
        s = store.empty_store()
        store.append_rejection_record(s, _record("r1"))
        with unittest.mock.patch.object(store, "_acquire_lock", side_effect=acquire_then_lose):
            with self.assertRaises(store.LockOwnershipLostError):
                store.write(self.path, s, repo_root=self.repo, expected_on_disk_hash=h, git_commit=None)
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), before)

    def test_write_refuses_a_lock_held_too_close_to_the_stale_threshold(self):
        h = store.write(self.path, store.empty_store(), repo_root=self.repo, expected_on_disk_hash=None, git_commit=None)
        real_acquire = store._acquire_lock

        def acquire_then_age(path, **kw):
            held = real_acquire(path, **kw)
            _age(held, store.LOCK_STALE_SECONDS - store.LOCK_OWNERSHIP_MARGIN_SECONDS + 1)
            return held
        with unittest.mock.patch.object(store, "_acquire_lock", side_effect=acquire_then_age):
            with self.assertRaises(store.LockOwnershipLostError):
                store.write(self.path, store.empty_store(), repo_root=self.repo, expected_on_disk_hash=h, git_commit=None)

    def test_ownership_lost_is_a_concurrent_modification(self):
        self.assertTrue(issubclass(store.LockOwnershipLostError, store.ConcurrentModificationError))


class DuplicateJsonKeyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.path = os.path.join(self.repo, ".security", "feedback.json")
        os.makedirs(os.path.dirname(self.path))

    def tearDown(self):
        self._tmp.cleanup()

    def _write_raw(self, text):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_a_record_id_twice_in_one_collection_degrades_the_store(self):
        s = store.empty_store()
        store.append_rejection_record(s, _record("r1"))
        store.append_rejection_record(s, _record("r2", path="b/Other.cs"))
        text = json.dumps(s)
        r2 = json.dumps(s["rejectionRecords"]["r2"])
        dup = text.replace('"r2": ' + r2, '"r1": ' + r2)       # the same key twice; json would keep the last one
        self.assertEqual(dup.count('"r1": {'), 2)
        self._write_raw(dup)
        result = store.load(self.path, repo_root=self.repo)
        self.assertFalse(result.ok)
        self.assertTrue(result.degraded)
        self.assertIn("duplicate JSON key 'r1'", result.reason)

    def test_duplicate_keys_at_the_top_level_and_inside_a_record_degrade(self):
        s = store.empty_store()
        top = json.dumps(s)[:-1] + ', "schemaVersion": 1}'
        self._write_raw(top)
        self.assertTrue(store.load(self.path, repo_root=self.repo).degraded)
        store.append_rejection_record(s, _record("r1"))
        inner = json.dumps(s).replace('"category": "BOLA/IDOR"', '"category": "BOLA/IDOR", "category": "other"')
        self._write_raw(inner)
        self.assertTrue(store.load(self.path, repo_root=self.repo).degraded)

    def test_a_quarantine_marker_with_a_duplicate_key_cannot_be_read(self):
        marker = os.path.join(self.repo, "m.quarantine")
        with open(marker, "w", encoding="utf-8") as fh:
            fh.write('{"schemaVersion": 1, "recordIds": ["a"], "recordIds": []}')
        with self.assertRaises(store.StoreError):
            store._read_quarantine_ids(marker)


class AppendRejectionAfterMissTests(unittest.TestCase):
    def test_an_id_already_used_by_a_miss_record_is_refused(self):
        s = store.empty_store()
        store.append_miss_record(s, _miss("same"))
        with self.assertRaises(store.DuplicateRecordIdError):
            store.append_rejection_record(s, _record("same"))


class QualifiedSymbolSupportTests(unittest.TestCase):
    REFUSED = (
        "(*T).Method", "pkg.(*T).Method", "pkg.(*T).Method(int)", "main.(*Server).ServeHTTP", "(*pkg.T).Method",
        "(T).Method", "pkg.(T).Method", "pkg.(*T).Method-fm", "github.com/x/y.(*T).M", "github.com/x/y.(T).M",
        "(anonymous namespace)::f", "(anonymous namespace)::C::f", "ns::(anonymous namespace)::f", "(anonymous)::f",
        "ns::`anonymous-namespace'::f", "`anonymous namespace'::f", "{anonymous}::f", "::f",
        "クラス.メソッド", "Get", "GetReport(int)", "get(a::b)", ".a", "a.",
    )
    ACCEPTED = (
        "ReportService.GetReport", "ReportService.GetReport(int)", "Namespace::Class::Method", "Handler#call",
        "pkg.T.Method", "pkg.Func", "pkg.Func(*int)", "*T.Method", "::ns::f", "ns::C::f(int)", "std::vector<int>::push_back",
        "crate::m::<impl Foo>::bar", "obj->m", "Outer$Inner.m", "AnonymousUser.login",
    )

    def test_the_unsupported_forms_are_refused(self):
        for symbol in self.REFUSED:
            with self.subTest(symbol=symbol):
                self.assertTrue(schema._looks_unqualified(symbol))

    def test_the_supported_forms_are_accepted(self):
        for symbol in self.ACCEPTED:
            with self.subTest(symbol=symbol):
                self.assertFalse(schema._looks_unqualified(symbol))

    def test_a_record_with_an_unsupported_form_cannot_be_created(self):
        with self.assertRaises(schema.SchemaError):
            schema.new_rejection_record(
                record_id="g1", category="BOLA/IDOR", suspicion_pattern="p", safety_pattern="s",
                reachability_path=[{"path": "a/handler.go", "qualifiedSymbol": "github.com/x/y.(*T).M"}],
                rejection_reason="r", evidence={"path": "a/handler.go", "observation": "o"}, scope="s",
                trace_confidence="HIGH", last_validation={"timestamp": "t", "commit": "c", "validatedBy": "human"})


if __name__ == "__main__":
    unittest.main()
