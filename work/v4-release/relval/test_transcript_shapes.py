"""Ordering assumptions of the transcript parser, checked against the shapes of real runner transcripts. No model call.

`testdata/shapes/*.jsonl` come from retained runner transcripts through `extract_shapes.py` (content dropped). They
include the order Claude Code 2.1.282 really writes: the calls of one assistant message may be recorded interleaved
with their results (use A, result A, use B, same `message.id`). Hand-written fixtures did not have that order, so the
mutation check could not catch revision 18's Major. Add the shape of every new runner transcript kept.

The parser under test is the adapters' `events` (`nonewf.events` as wrapped by realuse5, which drops denied calls;
shapes carry no result content, so nothing is dropped there) and `nonewf.issued_after`. Checked on every shape:
- I1: a call is never "issued after" the output of a call from the same assistant message. The shapes that break it
  under revision 18's rule are pinned in R18_VIOLATIONS (see `work/v4-release/v4-final-r18-stop.md`); when the fix
  lands the set becomes empty and this test fails until R18_VIOLATIONS is emptied. Any other error is reported as one.
- I2: tool_use ids are unique in the shape, and `events` returns one distinct entry per tool_use.
- I3: every tool_result follows a tool_use with its id in the shape, and `events` records each result after its call.
Needs the embedded interpreter and RELVAL_TEST_PLANNING / RELVAL_TEST_PRODUCT, like test_relval.py.
"""
import glob
import json
import os
import unittest

from test_relval import ISOLATED, _import_adapters, rmtree

HERE = os.path.dirname(os.path.realpath(__file__))
SHAPES = sorted(glob.glob(os.path.join(HERE, "testdata", "shapes", "*.jsonl")))
SESSION = "shape"

# Revision 18's Major: shapes where issued_after counts a same-message call as "after". Empty once it is fixed.
R18_VIOLATIONS = {
    "rel10-canary.jsonl", "rel10-nonewf-NW-1.1.jsonl", "rel11-nonewf-NW-1.1.jsonl", "rel11-realuse-RU-1.1.jsonl",
    "rel11-realuse2-RU-1.1.jsonl", "rel11-realuse2-RU-3.1.jsonl", "rv17-nonewf16-NW-1.1.jsonl",
    "rv17-nonewf16-NW-2.1.jsonl", "rv17-realuse16-RU-3.1.jsonl",
}


def _blocks(path):
    """[(position among tool blocks, block, assistant message.id)] straight from the shape file."""
    out, pos = [], 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            o = json.loads(line)
            for b in o["message"]["content"]:
                pos += 1
                out.append((pos, b, o["message"].get("id")))
    return out


def _uses(path):
    return [(pos, b["id"], mid) for pos, b, mid in _blocks(path) if b["type"] == "tool_use"]


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT") and os.environ.get("RELVAL_TEST_PLANNING"),
                     "needs the embedded interpreter, RELVAL_TEST_PRODUCT and RELVAL_TEST_PLANNING")
class TranscriptShapes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.N, _, cls.adapter_dir = _import_adapters("0" * 64)

    @classmethod
    def tearDownClass(cls):
        rmtree(cls.adapter_dir)

    def test_shapes_present(self):
        self.assertGreaterEqual(len(SHAPES), 17)

    def test_I1_same_message_is_never_after(self):
        violating = set()
        for path in SHAPES:
            evs = self.N.events(path, SESSION)
            index = {e["id"]: k for k, e in enumerate(evs)}
            uses = _uses(path)
            for _, a, ma in uses:
                for _, b, mb in uses:
                    if a != b and ma is not None and ma == mb and self.N.issued_after(evs, index[b], index[a]):
                        violating.add(os.path.basename(path))
        self.assertEqual(violating, R18_VIOLATIONS)

    def test_I2_one_event_per_tool_use(self):
        for path in SHAPES:
            ids = [u for _, u, _ in _uses(path)]
            evs = self.N.events(path, SESSION)
            with self.subTest(shape=os.path.basename(path)):
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(len({id(e) for e in evs}), len(ids))

    def test_I3_result_after_call(self):
        for path in SHAPES:
            seen = set()
            for _, b, _ in _blocks(path):
                if b["type"] == "tool_use":
                    seen.add(b["id"])
                else:
                    with self.subTest(shape=os.path.basename(path), result=b["tool_use_id"]):
                        self.assertIn(b["tool_use_id"], seen)
            for e in self.N.events(path, SESSION):
                if e["resultPos"] is not None:
                    with self.subTest(shape=os.path.basename(path), call=e["id"]):
                        self.assertGreater(e["resultPos"], e["usePos"])


if __name__ == "__main__":
    unittest.main()
