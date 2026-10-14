"""Ordering assumptions of the transcript parser, checked against the shapes of real runner transcripts. No model call.

`testdata/shapes/*.jsonl` come from retained runner transcripts through `extract_shapes.py` (content dropped). They
include the order Claude Code 2.1.282 really writes: the calls of one assistant message may be recorded interleaved
with their results (use A, result A, use B, same `message.id`). Hand-written fixtures did not have that order, so the
mutation check could not catch revision 18's Major. Add the shape of every new runner transcript kept.

Checked on every shape, through the pinned `nonewf.events` and `nonewf.issued_after`:
- I1: a call is never "issued after" the output of a call from the same assistant message (expected to fail until the
  revision-18 Major is fixed; see `work/v4-release/v4-final-r18-stop.md`);
- I2: `events` returns one entry per tool_use (a repeated id is not merged away);
- I3: every result is recorded after its call.
Needs the embedded interpreter and RELVAL_TEST_PLANNING / RELVAL_TEST_PRODUCT, like test_relval.py.
"""
import glob
import json
import os
import unittest

from test_relval import ISOLATED, _import_adapters

HERE = os.path.dirname(os.path.realpath(__file__))
SHAPES = sorted(glob.glob(os.path.join(HERE, "testdata", "shapes", "*.jsonl")))
SESSION = "shape"


def _uses(path):
    """[(position among tool blocks, tool_use id, assistant message.id)] straight from the shape file."""
    out, pos = [], 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            o = json.loads(line)
            for b in o["message"]["content"]:
                pos += 1
                if b["type"] == "tool_use":
                    out.append((pos, b["id"], o["message"].get("id")))
    return out


@unittest.skipUnless(ISOLATED and os.environ.get("RELVAL_TEST_PRODUCT") and os.environ.get("RELVAL_TEST_PLANNING"),
                     "needs the embedded interpreter, RELVAL_TEST_PRODUCT and RELVAL_TEST_PLANNING")
class TranscriptShapes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.N = _import_adapters("0" * 64)[0]

    def test_shapes_present(self):
        self.assertGreaterEqual(len(SHAPES), 17)

    # Revision 18's Major (v4-final-r18-stop.md): `issued_after` compares transcript positions only. Remove this
    # marker when the fix lands; the test then passes and an unexpected success flags the stale marker.
    @unittest.expectedFailure
    def test_I1_same_message_is_never_after(self):
        for path in SHAPES:
            evs = self.N.events(path, SESSION)
            index = {e["id"]: k for k, e in enumerate(evs)}
            uses = _uses(path)
            for _, a, ma in uses:
                for _, b, mb in uses:
                    if a != b and ma is not None and ma == mb:
                        with self.subTest(shape=os.path.basename(path), earlier=a, later=b):
                            self.assertFalse(self.N.issued_after(evs, index[b], index[a]))

    def test_I2_one_event_per_tool_use(self):
        for path in SHAPES:
            with self.subTest(shape=os.path.basename(path)):
                self.assertEqual(len(self.N.events(path, SESSION)), len(_uses(path)))

    def test_I3_result_after_call(self):
        for path in SHAPES:
            for e in self.N.events(path, SESSION):
                if e["resultPos"] is not None:
                    with self.subTest(shape=os.path.basename(path), call=e["id"]):
                        self.assertGreater(e["resultPos"], e["usePos"])


if __name__ == "__main__":
    unittest.main()
