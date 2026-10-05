"""[V4 final, B4 fix round] Regression tests for the B4 independent security review's findings in this package.

* Minor 3 / user decision 5 -- the Jev client never follows a redirect: the one request goes to the fixed address
  and a 3xx is a failed call (built-in fallback). Checked against two real loopback HTTP servers.
* Open point B / user decision 5 -- the secret heuristic recognizes GitHub, Slack, JWT, Azure `AccountKey` and PGP
  private-key shapes; a hit means no request is sent. Every value below is built at run time from fragments and is
  not a real credential.
* Minor 4 / user decision 6 -- the signal floor's two head-then-tail rules match exactly what their regexes match,
  in linear time.

The caller-adjusted budget gate (user decision 4) is tested in test_batch2_review_fixes.py and the other budget
suites; Evidence Reuse being off is tested there (EvidenceReuseNotProvidedTests) and in the feedback store's suite.
"""

from __future__ import annotations

import http.server
import json
import random
import re
import threading
import time
import unittest
import urllib.error
import urllib.request

from ... import secret_heuristic
from .. import budget, jev_client, orchestrator, signal_floor
from ..validator import Classification
from .jev_fakes import CountingFactory, FakeJevClient, answer_payload, ok
from .. import jev_adapter

FAKE_TOKEN = "fake-test-token-not-a-real-credential"
FLOOR = Classification(sensitivity="HIGH", implicated_domains=frozenset({"authorization"}))


# ------------------------------------------------------------------ redirects


class _Recorder(http.server.BaseHTTPRequestHandler):
    """Answers every POST with `self.server.status` and a Location; records each request it sees."""

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.server.seen.append((self.path, self.headers.get("Authorization")))
        self.send_response(self.server.status)
        if self.server.location:
            self.send_header("Location", self.server.location)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


def _server(status, location=None):
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Recorder)
    srv.status, srv.location, srv.seen = status, location, []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class RedirectsAreRefused(unittest.TestCase):
    def setUp(self):
        self.target = _server(200)
        self.addCleanup(self.target.server_close)
        self.addCleanup(self.target.shutdown)

    def _redirector(self, status):
        srv = _server(status, location=f"http://127.0.0.1:{self.target.server_port}/stolen")
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def test_no_redirect_is_followed_and_the_token_goes_nowhere_else(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                first = self._redirector(status)
                url = f"http://127.0.0.1:{first.server_port}/v1/systemone"
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    jev_client._urllib_transport(url, {"Authorization": "Bearer " + FAKE_TOKEN,
                                                       "Content-Type": "application/json"}, b"{}", 5)
                self.assertEqual(caught.exception.code, status)
                self.assertEqual(len(first.seen), 1)
                self.assertEqual(self.target.seen, [])            # the redirect target never got a request

    def test_the_opener_has_only_the_refusing_redirect_handler(self):
        handlers = [h for h in jev_client._OPENER.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertEqual([type(h) for h in handlers], [jev_client._RefuseRedirects])

    def test_a_3xx_is_a_failed_call_and_the_built_in_manifest_is_used(self):
        def redirected(url, headers, body, timeout):
            raise urllib.error.HTTPError(url, 302, "Found", {"Location": "http://elsewhere.example/"}, None)

        client = jev_client.JevClient(token=FAKE_TOKEN, transport=redirected)
        res = client.system_one({}, {})
        self.assertEqual((res.outcome, res.status), (jev_client.HTTP_ERROR, 302))
        result = orchestrator.produce_manifest(
            review_mode="TARGETED", target_change_files=["a/R.cs"], classification=FLOOR,
            token_provider=lambda: FAKE_TOKEN, client_factory=lambda t: jev_client.JevClient(token=t, transport=redirected))
        self.assertEqual((result.produced_by, result.jev_outcome), ("built_in", "incomplete_output"))
        self.assertIn("HTTP 302", result.manifest["degradation"]["fallbackReason"])
        self.assertNotIn(FAKE_TOKEN, json.dumps(result.manifest) + json.dumps(result.audit, default=str))


# ------------------------------------------------------------------ secret shapes


def _shapes():
    """Each new secret shape, assembled from fragments (no real credential is stored in this file)."""
    a36 = "aB3" * 12
    return {
        "github_classic": "gh" + "p_" + a36,
        "github_server": "gh" + "s_" + a36,
        "github_fine_grained": "github" + "_pat_" + "11ABCDEFG" + "0" * 13 + "_" + "x" * 20,
        "slack_bot": "xox" + "b-" + "1234567890-" + "abcdefghij",
        "jwt": "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "ey" + "J" + "zdWIiOiIxIn0" + "." + "c2lnbmF0dXJl",
        "azure_account_key": "DefaultEndpointsProtocol=https;Account" + "Key=" + "Q" * 86 + "==",
        "azure_shared_access_key": "Endpoint=sb://x/;SharedAccess" + "Key = " + "Z" * 44,
        "pgp_private_key": "-----BEGIN PGP PRIVATE" + " KEY BLOCK-----",
        "openssh_private_key": "-----BEGIN OPENSSH PRIVATE" + " KEY-----",
    }


class SecretShapes(unittest.TestCase):
    def test_each_new_shape_is_recognized_alone_and_inside_text(self):
        for name, value in _shapes().items():
            with self.subTest(shape=name):
                self.assertTrue(secret_heuristic.looks_like_secret(value))
                self.assertTrue(secret_heuristic.looks_like_secret(f"the config sets {value} for the job"))
                self.assertTrue(secret_heuristic.looks_like_secret(f"url?a=b%20{value}"))   # glued to a letter or digit

    def test_near_misses_are_not_flagged(self):
        for text in ("ghp_short", "gh_p_" + "a" * 40, "xoxb", "xoxb-short", "eyJhbGci.short.x",
                     "AccountKey=short", "-----BEGIN PUBLIC KEY-----", "the github_pat_ prefix", "a JWT header eyJ"):
            with self.subTest(text=text):
                self.assertFalse(secret_heuristic.looks_like_secret(text))

    def test_a_hit_in_any_outbound_field_means_no_request(self):
        for name, value in _shapes().items():
            for field in ("diff_summary", "change_summary"):
                with self.subTest(shape=name, field=field):
                    client = FakeJevClient(responder=lambda s, q: ok(answer_payload(
                        jev_adapter.JevRequest(s, q), yes_domains={"authorization"}, review_budget="ELEVATED",
                        sensitivity="HIGH")))
                    factory = CountingFactory(client)
                    result = orchestrator.produce_manifest(
                        review_mode="TARGETED", target_change_files=["a/R.cs"], classification=FLOOR,
                        token_provider=lambda: FAKE_TOKEN, client_factory=factory, **{field: f"sets {value}"})
                    self.assertEqual(client.calls, [])
                    self.assertEqual(factory.built, 0)
                    self.assertEqual((result.produced_by, result.jev_outcome), ("built_in", "incomplete_output"))
                    self.assertIn("request_redaction_refused", result.manifest["degradation"]["fallbackReason"])
                    blob = json.dumps(result.manifest) + json.dumps(result.audit, default=str)
                    self.assertFalse(value in blob, "the secret reached the manifest or the audit")

    def test_the_scan_is_linear_on_crafted_input(self):
        # "eyJ" * 96000 took about 27 s with an unbounded JWT header.
        crafted = ("token=" * 24000, "eyJ" * 96000, "eyJa." * 28800, "xoxb-" * 28800, "ghp_" * 36000,
                   "-----BEGIN " + "A " * 72000, "AccountKey=" * 13000, "github_pat_" * 13000)
        start = time.perf_counter()
        for text in crafted:
            secret_heuristic.looks_like_secret(text)
        self.assertLess(time.perf_counter() - start, 5.0)


# ------------------------------------------------------------------ budget question


class BudgetQuestionMatchesTheGate(unittest.TestCase):
    """[V4 final, second B4 cycle; re-review Nit 3] The gate compares against the caller-adjusted budget for the
    sensitivity Jev declares. The request now tells Jev that minimum for every sensitivity it may declare, and the
    gate itself is unchanged: an answer at the stated minimum passes, one level below is refused."""

    def _answers(self, req, sensitivity, budget):
        return answer_payload(req, yes_domains={"authorization"}, review_budget=budget, sensitivity=sensitivity)

    def test_the_stated_minimum_is_exactly_the_gate(self):
        levels = ("MINIMAL", "FOCUSED", "ELEVATED", "AUDIT")
        for floor in ("NONE", "LOW", "MODERATE", "HIGH"):
            for adj in (-3, -1, 0, 1, 3):                       # +/-3: the movement cap clamps them
                inp = jev_adapter.AllowedInput(review_mode="TARGETED", target_files=("a/R.cs",),
                                               domain_floor=frozenset({"authorization"}), sensitivity_floor=floor,
                                               factor_adjustment=adj,
                                               factors_evidence=("Reversibility",) if adj < 0 else ())
                req = jev_adapter.build_request(inp)
                table = req.state["deterministic_floor"]["review_budget_caller_adjusted_by_sensitivity"]
                self.assertEqual(list(table), [s for s in ("NONE", "LOW", "MODERATE", "HIGH")
                                               if ("NONE", "LOW", "MODERATE", "HIGH").index(s) >= ("NONE", "LOW", "MODERATE", "HIGH").index(floor)])
                self.assertEqual(table[floor], req.state["deterministic_floor"]["review_budget_caller_adjusted"])
                ranges = req.state["deterministic_floor"]["review_budget_legal_range_by_sensitivity"]
                self.assertEqual(ranges, {s: list(budget.legal_range("TARGETED", s)) for s in table})
                self.assertEqual(ranges[floor], req.state["deterministic_floor"]["review_budget_legal_range"])
                for declared, minimum in table.items():
                    lo, hi = ranges[declared]
                    self.assertTrue(levels.index(lo) <= levels.index(minimum) <= levels.index(hi))
                    with self.subTest(floor=floor, adj=adj, declared=declared):
                        parsed = jev_adapter.parse_response(self._answers(req, declared, minimum), inp, req)
                        self.assertEqual(parsed.manifest["reviewBudget"], minimum)
                        i = levels.index(minimum)
                        if i > 0:
                            with self.assertRaises(jev_adapter.PolicyFloorError):
                                jev_adapter.parse_response(self._answers(req, declared, levels[i - 1]), inp, req)

    def test_both_stated_bounds_hold_through_the_validator(self):
        # An answer at the stated minimum and one at the top of the stated range, for each declarable sensitivity,
        # are accepted end to end (adapter gate and validator item 7); one above the stated range is refused.
        levels = ("MINIMAL", "FOCUSED", "ELEVATED", "AUDIT")
        for floor in ("LOW", "MODERATE", "HIGH"):
            for adj in (-1, 0, 1):
                cls = Classification(sensitivity=floor, implicated_domains=frozenset({"authorization"}))
                req = jev_adapter.build_request(jev_adapter.AllowedInput(
                    review_mode="TARGETED", target_files=("a/R.cs",), domain_floor=frozenset({"authorization"}),
                    sensitivity_floor=floor, factor_adjustment=adj, factors_evidence=("Reversibility",)))
                minima = req.state["deterministic_floor"]["review_budget_caller_adjusted_by_sensitivity"]
                ranges = req.state["deterministic_floor"]["review_budget_legal_range_by_sensitivity"]
                for declared in minima:
                    lo, hi = ranges[declared]
                    cases = [(minima[declared], "success"), (hi, "success")]
                    if levels.index(hi) < len(levels) - 1:
                        cases.append((levels[levels.index(hi) + 1], "below_floor"))
                    for answer, want in cases:
                        with self.subTest(floor=floor, adj=adj, declared=declared, answer=answer):
                            client = FakeJevClient(responder=lambda s, q, d=declared, a=answer: ok(answer_payload(
                                jev_adapter.JevRequest(s, q), yes_domains={"authorization"}, review_budget=a,
                                sensitivity=d)))
                            r = orchestrator.produce_manifest(
                                review_mode="TARGETED", target_change_files=["a/R.cs"], classification=cls,
                                factor_adjustment=adj, factors_evidence=("Reversibility",),
                                token_provider=lambda: FAKE_TOKEN, client_factory=lambda t, c=client: c)
                            self.assertEqual(r.jev_outcome, want, r.manifest["degradation"])

    def test_the_question_says_the_minimum_rises_with_the_declared_sensitivity(self):
        req = jev_adapter.build_request(jev_adapter.AllowedInput(
            review_mode="TARGETED", target_files=("a/R.cs",), domain_floor=frozenset({"authorization"}),
            sensitivity_floor="MODERATE"))
        text = req.questions["review_budget"]["instructions"]
        self.assertIn("review_budget_caller_adjusted_by_sensitivity", text)
        self.assertIn("the minimum rises with it", text)
        self.assertEqual(req.state["deterministic_floor"]["review_budget_caller_adjusted_by_sensitivity"],
                         {"MODERATE": "FOCUSED", "HIGH": "ELEVATED"})
        req = jev_adapter.build_request(jev_adapter.AllowedInput(
            review_mode="DEEP", target_files=("a/R.cs",), domain_floor=frozenset({"authorization"})))
        self.assertNotIn("review_budget_caller_adjusted_by_sensitivity", req.state["deterministic_floor"])
        self.assertNotIn("rises", req.questions["review_budget"]["instructions"])


# ------------------------------------------------------------------ signal floor


def _head_then_tail_rules():
    rules = [p for p in signal_floor.AMBIENT_CREDENTIAL + signal_floor.STATE_CHANGING_ENDPOINT
             if isinstance(p, signal_floor._HeadThenTail)]
    assert len(rules) == 2, rules
    return rules


class SignalFloorHeadThenTail(unittest.TestCase):
    FRAGMENTS = ("from", "flask", "import", "session", "sessions", " ", "  ", "\n", "x", "_", "methods", "=", "[",
                 "]", "(", ")", "'", '"', "POST", "GET", "DELETE", "post", ",", "importer")

    def test_matches_exactly_what_the_regex_matches(self):
        rng = random.Random(20261005)
        for rule in _head_then_tail_rules():
            regex = re.compile(rule.pattern)
            for _ in range(4000):
                text = "".join(rng.choice(self.FRAGMENTS) for _ in range(rng.randint(0, 30)))
                self.assertEqual(bool(rule.search(text)), bool(regex.search(text)), (rule.pattern, text))

    def test_boundary_cases(self):
        flask, methods = sorted(_head_then_tail_rules(), key=lambda r: r.pattern)
        cases = {
            flask: (("from flask import session", True), ("from flask import x, session", True),
                    ("from flask import x\nsession", False), ("from flask import", False),
                    ("from flask import sessions", False), ("from flask import x\nfrom flask import session", True),
                    ("from flask importsession", False), ("from  flask\nimport y, session", True)),
            methods: (("methods=['POST']", True), ("methods = ( 'GET', \"DELETE\" )", True),
                      ("methods=['GET'] 'POST'", False), ("methods=[", False), ("methods=[]'POST'", False),
                      ("methods=[ methods=[ 'PUT'", True), ("methods=('GET') methods=['PATCH']", True)),
        }
        for rule, rows in cases.items():
            regex = re.compile(rule.pattern)
            for text, expected in rows:
                with self.subTest(pattern=rule.pattern, text=text):
                    self.assertEqual(bool(regex.search(text)), expected)      # the cases mean what they say
                    self.assertEqual(bool(rule.search(text)), expected)

    def test_crafted_scope_is_linear(self):
        scope = {"a.py": "from flask import x " * 7200, "b.py": "methods=[ 'GET', " * 8500}
        start = time.perf_counter()
        result = signal_floor.required_domains(scope)
        self.assertLess(time.perf_counter() - start, 2.0)                     # about 20 s before the fix
        self.assertEqual(result.domains, frozenset())

    def test_the_rule_still_fires(self):
        scope = {"app.py": "from flask import Flask, session\n@app.route('/a', methods=['POST'])\n"}
        self.assertEqual(signal_floor.required_domains(scope).domains, frozenset({"web-security"}))


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------------ revision 17: the gate delivers the play


import contextlib
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
from unittest import mock

from .. import cli, none_gate

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
_CSRF = "builder.Services.AddAuthentication().AddCookie();\napp.MapPost(\"/account/delete\", () => Results.Ok());\n"


class GatePlayDelivery(unittest.TestCase):
    """[V4 final, revision 17] On TARGETED_EXCEPTION the NONE gate prints the whole text of each play its manifest
    selects, from its own kit, between boundary lines, before the manifest line. STOP_NONE and MANUAL_CHECK print
    none, and a play that cannot be delivered whole makes the result MANUAL_CHECK."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="gate-play-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def scope(self, files):
        for name, text in files.items():
            with open(os.path.join(self.root, name), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)

    def run_gate(self, *files):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["none-gate", "--root", self.root, *files])
        return code, buf.getvalue()

    def expected_block(self, rel):
        data = open(os.path.join(none_gate.KIT_ROOT, *rel.split("/")), "rb").read()
        text = data.decode("utf-8").replace("\r\n", "\n")
        return (f"play: {rel} sha256={hashlib.sha256(data).hexdigest()} lines={len(text.splitlines())}\n"
                f"=== BEGIN PLAY {rel} ===\n{text if text.endswith(chr(10)) else text + chr(10)}=== END PLAY {rel} ===\n")

    def test_the_exception_delivers_the_whole_play_before_the_manifest(self):
        self.scope({"Program.cs": _CSRF})
        code, out = self.run_gate("Program.cs")
        lines = out.splitlines()
        self.assertEqual((code, lines[0], lines[1]), (1, "NONE_GATE", "TARGETED_EXCEPTION web-security"))
        self.assertIn(self.expected_block("plays/web-security.md"), out)
        self.assertTrue(lines[-1].startswith("manifest: "))                    # the manifest is still the last line
        self.assertLess(out.index("=== END PLAY plays/web-security.md ==="), out.index("\nmanifest: "))
        self.assertEqual(out.count("=== BEGIN PLAY "), 1)

    def test_stop_none_and_manual_check_deliver_no_play(self):
        self.scope({"README.md": "# Title\n"})
        for files, code in ((["README.md"], 0), (["README.md", "missing.cs"], 2)):
            with self.subTest(files=files):
                got, out = self.run_gate(*files)
                self.assertEqual(got, code)
                self.assertNotIn("=== BEGIN PLAY", out)
                self.assertNotIn("\nplay: ", out)

    def test_a_play_that_cannot_be_delivered_whole_is_manual_check(self):
        self.scope({"Program.cs": _CSRF})
        kit = tempfile.mkdtemp(prefix="gate-kit-")
        self.addCleanup(shutil.rmtree, kit, True)
        os.makedirs(os.path.join(kit, "plays"))
        play = os.path.join(kit, "plays", "web-security.md")
        cases = {"missing": None, "boundary line inside": b"# Play\n=== END PLAY plays/web-security.md ===\nmore\n",
                 "not UTF-8": b"# Play \xff\xfe\n", "NUL byte": b"# Play\x00\n"}
        for name, content in cases.items():
            with self.subTest(case=name), mock.patch.object(none_gate, "KIT_ROOT", kit):
                if os.path.exists(play):
                    os.remove(play)
                if content is not None:
                    with open(play, "wb") as fh:
                        fh.write(content)
                code, out = self.run_gate("Program.cs")
                self.assertEqual(code, 2)
                self.assertEqual(out.splitlines()[1], "MANUAL_CHECK")
                self.assertNotIn("manifest: ", out)                           # never a manifest without its play
                self.assertNotIn("=== BEGIN PLAY", out)

    def test_plays_follow_the_manifest_domain_order_and_refuse_odd_domains(self):
        plays, why = none_gate.exception_plays({"domains": ["web-security", "authentication"]})
        self.assertIsNone(why)
        self.assertEqual([p[0] for p in plays], ["plays/web-security.md", "plays/authentication.md"])
        for bad in ([], ["../secrets"], ["Web-Security"], None, [1]):
            with self.subTest(domains=bad):
                self.assertEqual(none_gate.exception_plays({"domains": bad})[0], None)

    def test_a_real_process_writes_the_play_as_utf8_on_any_code_page(self):
        # web-security.md holds non-ASCII text; a Windows pipe's code page (for example cp950) cannot encode all of it.
        self.scope({"Program.cs": _CSRF})
        shim = "import sys; sys.path.insert(0, sys.argv.pop(1)); from tools.context_manifest import cli; sys.exit(cli.main(sys.argv[1:]))"
        proc = subprocess.run([sys.executable, "-B", "-c", shim, _REPO, "none-gate", "--root", self.root, "Program.cs"],
                              capture_output=True, timeout=120, env=dict(os.environ, PYTHONIOENCODING="cp950"))
        self.assertEqual(proc.returncode, 1, proc.stderr[-400:])
        out = proc.stdout.decode("utf-8").replace("\r\n", "\n")
        self.assertIn(self.expected_block("plays/web-security.md"), out)
        self.assertTrue(any(ord(c) > 127 for c in out))


class GateKeepsTheStreamErrorHandler(unittest.TestCase):
    """[revision 17 review Minor 1] Switching to UTF-8 keeps the stream's own error handler: under surrogateescape
    (POSIX UTF-8 mode, the C locale) an `unread:` line naming a file with undecodable bytes is still printed, and the
    exception's output stays whole (action, play, manifest last, exit 1)."""

    def test_surrogate_file_names_do_not_break_the_exception_output(self):
        root = tempfile.mkdtemp(prefix="gate-esc-")
        self.addCleanup(shutil.rmtree, root, True)
        with open(os.path.join(root, "Program.cs"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(_CSRF)
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="ascii", errors="surrogateescape", newline="\n")
        with mock.patch.object(sys, "stdout", stream):
            code = cli.main(["none-gate", "--root", root, "Program.cs", "missing\udc80.cs"])
            stream.flush()
        self.assertEqual(stream.encoding.lower().replace("_", "-"), "utf-8")
        self.assertEqual(stream.errors, "surrogateescape")
        out = raw.getvalue().decode("utf-8", errors="surrogateescape")
        lines = out.splitlines()
        self.assertEqual((code, lines[1]), (1, "TARGETED_EXCEPTION web-security"))
        self.assertTrue(any(ln.startswith("unread: missing") for ln in lines))
        self.assertIn("=== END PLAY plays/web-security.md ===", out)
        self.assertTrue(lines[-1].startswith("manifest: "))
