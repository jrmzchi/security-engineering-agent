"""[V4 final, revision 18] The `input:` line of the decisive CLI outputs.

`cli none-gate` (STOP_NONE, TARGETED_EXCEPTION) and `cli manifest` (MANIFEST_OK) print what they were computed from:
the options as parsed and each given file with the sha256 of the bytes read. A validator can then re-compute the
whole output from that line and the pinned inputs, whatever shell command produced it. The line is a description,
not evidence that the command ran; these tests pin only what it says and where it is.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, REPO)
from tools.context_manifest import cli, none_gate  # noqa: E402

AMBIENT = 'services.ConfigureApplicationCookie(o => { o.Cookie.Name = "app"; });\n'
STATE = '[HttpPost("transfer")]\npublic IActionResult Transfer() => Ok();\n'


def _run(*argv):
    env = {k: v for k, v in os.environ.items() if k != "TYPESAFE_API_KEY"}
    out = io.StringIO()
    with redirect_stdout(out), mock.patch.dict(os.environ, env, clear=True), \
            mock.patch("tools.context_manifest.jev_client.JevClient", side_effect=AssertionError("Jev client built")):
        code = cli.main(list(argv))
    return code, out.getvalue()


def _input(out):
    lines = [ln for ln in out.splitlines() if ln.startswith("input: ")]
    return lines, (json.loads(lines[0][len("input: "):]) if len(lines) == 1 else None)


class _Scope:
    def __init__(self, files):
        self.files = files

    def __enter__(self):
        self.root = tempfile.mkdtemp(prefix="r18-input-")
        for name, body in self.files.items():
            path = os.path.join(self.root, *name.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(body if isinstance(body, bytes) else body.encode("utf-8"))
        return self.root

    def __exit__(self, *exc):
        shutil.rmtree(self.root, ignore_errors=True)


def _sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


class NoneGateInputLine(unittest.TestCase):
    def test_stop_none_names_each_file_and_the_sha256_of_its_bytes(self):
        body = b"a { color: red; }\r\n"                      # CRLF kept: the digest is of the bytes, not the text
        with _Scope({"wwwroot/css/site.css": body}) as root:
            code, out = _run("none-gate", "--root", root, "wwwroot/css/site.css")
        lines, desc = _input(out)
        self.assertEqual((code, out.splitlines()[:2]), (0, ["NONE_GATE", "STOP_NONE"]))
        self.assertEqual(desc, {"files": [{"path": "wwwroot/css/site.css", "sha256": _sha(body)}]})
        self.assertEqual(out.splitlines()[-1], lines[0], "on STOP_NONE the input line is the last line")

    def test_the_exception_prints_it_after_unread_and_before_the_plays_and_the_manifest(self):
        with _Scope({"a.cs": AMBIENT, "b.cs": STATE, "w.cs": b"\xff\xfe" + "x".encode("utf-16-le")}) as root:
            code, out = _run("none-gate", "--root", root, "b.cs", "a.cs", "w.cs")
        rows = out.splitlines()
        lines, desc = _input(out)
        self.assertEqual((code, rows[1]), (1, "TARGETED_EXCEPTION web-security"))
        at = rows.index(lines[0])
        self.assertTrue(all(not r.startswith("unread: ") for r in rows[at + 1:]))
        self.assertTrue(any(r.startswith("unread: w.cs") for r in rows[:at]))
        self.assertTrue(rows[at + 1].startswith("play: plays/web-security.md "))
        self.assertTrue(rows[-1].startswith("manifest: "))
        self.assertEqual([f["path"] for f in desc["files"]], ["b.cs", "a.cs", "w.cs"], "given order, given paths")
        self.assertEqual(desc["files"][1]["sha256"], _sha(AMBIENT))
        self.assertEqual(desc["files"][2]["sha256"], _sha(b"\xff\xfe" + "x".encode("utf-16-le")),
                         "a file read but not decodable still has the digest of its bytes")

    def test_manual_check_prints_no_input_line(self):
        with _Scope({"plain.css": "a { }\n"}) as root:
            code, out = _run("none-gate", "--root", root, "plain.css", "missing.css")
        self.assertEqual((code, out.splitlines()[1], _input(out)[0]), (2, "MANUAL_CHECK", []))

    def test_a_file_that_cannot_be_read_has_a_null_digest(self):
        d = none_gate.decide(["missing.css"], root=tempfile.gettempdir())
        self.assertEqual(json.loads(none_gate.input_line(["missing.css"], d.digests)),
                         {"files": [{"path": "missing.css", "sha256": None}]})

    def test_the_line_is_ascii_whatever_the_path(self):
        with _Scope({"café.css": "a { }\n"}) as root:
            code, out = _run("none-gate", "--root", root, "café.css")
        lines, desc = _input(out)
        self.assertEqual(code, 0)
        self.assertTrue(lines[0].isascii())
        self.assertEqual(desc["files"][0]["path"], "café.css")


class ManifestInputLine(unittest.TestCase):
    ARGS = ["--mode", "TARGETED", "--sensitivity", "HIGH", "--domains", "authentication, api-security",
            "--factor-adjustment", "1", "--evidence", "public endpoint", "--evidence", "token in URL"]

    def test_the_options_as_parsed_and_the_files_right_before_the_manifest(self):
        with _Scope({"app.py": "print('hi')\n"}) as root:
            code, out = _run("manifest", *self.ARGS, "--root", root, "app.py")
        rows = out.splitlines()
        lines, desc = _input(out)
        self.assertEqual((code, rows[0]), (0, "MANIFEST_OK"))
        self.assertEqual(rows[-2], lines[0])
        self.assertTrue(rows[-1].startswith("manifest: "))
        self.assertEqual(desc, {"mode": "TARGETED", "sensitivity": "HIGH",
                                "domains": ["authentication", "api-security"], "factorAdjustment": 1,
                                "evidence": ["public endpoint", "token in URL"],
                                "files": [{"path": "app.py", "sha256": _sha("print('hi')\n")}]})

    def test_the_defaults_are_written_out(self):
        with _Scope({"app.py": "x = 1\n"}) as root:
            _code, out = _run("manifest", "--mode", "STANDARD", "--sensitivity", "LOW", "--root", root, "app.py")
        _lines, desc = _input(out)
        self.assertEqual((desc["domains"], desc["factorAdjustment"], desc["evidence"]), ([], 0, []))

    def test_an_error_prints_no_input_line(self):
        with _Scope({"app.py": "x = 1\n"}) as root:
            code, out = _run("manifest", "--mode", "TARGETED", "--sensitivity", "HIGH", "--root", root, "missing.py")
        self.assertEqual((code, out.splitlines()[0], _input(out)[0]), (2, "MANIFEST_ERROR", []))

    def test_the_whole_output_is_recomputed_from_the_line_alone(self):
        """What a validator does: rebuild the argument list from the input line and the pinned root, run again,
        and get the same output, character for character."""
        with _Scope({"app.py": "token = request.args.get('token')\n"}) as root:
            code, out = _run("manifest", *self.ARGS, "--root", root, "app.py")
            _lines, d = _input(out)
            argv = ["manifest", "--mode", d["mode"], "--sensitivity", d["sensitivity"],
                    "--factor-adjustment", str(d["factorAdjustment"])]
            argv += ["--domains", ",".join(d["domains"])] if d["domains"] else []
            for e in d["evidence"]:
                argv += ["--evidence", e]
            argv += ["--root", root, *[f["path"] for f in d["files"]]]
            self.assertEqual(_run(*argv), (code, out))
            with open(os.path.join(root, "app.py"), "a", encoding="utf-8") as fh:
                fh.write("# changed\n")
            self.assertNotEqual(_run(*argv)[1], out, "another file content gives another output")


if __name__ == "__main__":
    unittest.main()
