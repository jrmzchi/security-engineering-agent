"""Extract the shape of a runner transcript, for test_transcript_shapes.py. No content leaves the transcript.

Usage: python -I extract_shapes.py OUT_DIR LABEL=TRANSCRIPT.jsonl [LABEL=TRANSCRIPT.jsonl ...]

Each output line keeps, in order, only the tool blocks of one transcript line:
- the line's `type` and the sha256 prefix of its assistant `message.id` (calls of one message share it);
- for a `tool_use`: a sequential id and the tool name (input dropped);
- for a `tool_result`: the sequential id of its call and `is_error` (content dropped).
The session id is replaced by "shape". Result content is dropped, so realuse5's denied-call filter keeps every call of
a shape (ordering relations between the calls it keeps are unchanged). Raw transcripts hold private paths and must never be committed; the shapes
are what the validator's ordering assumptions are tested against (Claude Code may record the calls of one assistant
message interleaved with their results: use A, result A, use B).
"""
import hashlib
import json
import os
import sys

SESSION = "shape"


def shape(path):
    ids, out = {}, []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            o = json.loads(line)
            m = o.get("message") if isinstance(o.get("message"), dict) else None
            content = m.get("content") if m else None
            blocks = []
            for b in content if isinstance(content, list) else []:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "tool_use":
                    new = ids.setdefault(b.get("id"), "t%d" % (len(ids) + 1))
                    blocks.append({"type": "tool_use", "id": new, "name": b.get("name"), "input": {}})
                elif b.get("type") == "tool_result":
                    new = ids.setdefault(b.get("tool_use_id"), "t%d" % (len(ids) + 1))
                    blocks.append({"type": "tool_result", "tool_use_id": new, "is_error": bool(b.get("is_error")),
                                   "content": ""})
            if not blocks:
                continue
            msg = {"content": blocks}
            if m.get("id"):
                msg["id"] = hashlib.sha256(m["id"].encode("utf-8")).hexdigest()[:12]
            out.append({"type": o.get("type"), "sessionId": SESSION, "message": msg})
    return out


def main(argv):
    if len(argv) < 3 or any("=" not in a for a in argv[2:]):
        sys.exit(__doc__)
    out_dir = argv[1]
    os.makedirs(out_dir, exist_ok=True)
    for arg in argv[2:]:
        label, path = arg.split("=", 1)
        lines = shape(path)
        with open(os.path.join(out_dir, label + ".jsonl"), "w", encoding="utf-8", newline="\n") as fh:
            for o in lines:
                fh.write(json.dumps(o, sort_keys=True, separators=(",", ":")) + "\n")
        print("%s: %d lines" % (label, len(lines)))


if __name__ == "__main__":
    main(sys.argv)
