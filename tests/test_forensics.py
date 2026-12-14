#!/usr/bin/env python3
"""Stdlib tests for the forensics pipeline. No API calls.

    python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import forensics as fx  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(HERE, "..", "demo", "logs")


class TestPack(unittest.TestCase):
    def test_markers_and_line_counts(self):
        files = fx.collect([DEMO])
        self.assertEqual(len(files), 3)
        corpus, est = fx.pack(fx.load_corpus(files))
        self.assertIn("----- FILE:", corpus)
        self.assertIn("(8 lines)", corpus)  # api.log has 8 lines
        self.assertGreater(est, 0)

    def test_guard_rejects_oversize(self):
        # MAX_TOKENS is the window; a corpus above it must be refused in main(),
        # so assert the documented limit and the estimate scale here.
        self.assertEqual(fx.MAX_TOKENS, 4_000_000)
        corpus, est = fx.pack(fx.load_corpus(fx.collect([DEMO])))
        self.assertLess(est, fx.MAX_TOKENS)


class TestParse(unittest.TestCase):
    def test_iso(self):
        self.assertEqual(str(fx.parse_ts("2026-12-14T03:11:58Z INFO x")), "2026-12-14 03:11:58")

    def test_legacy_hdfs(self):
        self.assertEqual(str(fx.parse_ts("081109 203615 148 INFO dfs.Foo")), "2008-11-09 20:36:15")

    def test_legacy_syslog(self):
        dt = fx.parse_ts("Jun 14 15:16:01 combo sshd: x")
        self.assertEqual((dt.month, dt.day, dt.hour), (6, 14, 15))

    def test_legacy_apache(self):
        dt = fx.parse_ts("[Sun Dec 04 04:47:44 2005] [notice] x")
        self.assertEqual((dt.year, dt.month, dt.day), (2005, 12, 4))

    def test_no_timestamp(self):
        self.assertIsNone(fx.parse_ts("no timestamp here"))


class TestRelocate(unittest.TestCase):
    def setUp(self):
        self.idx = fx.index_lines(fx.load_corpus(fx.collect([DEMO])))

    def test_exact_quote(self):
        quote = "2026-12-14T03:12:06Z ERROR api pool checkout timeout after 30s request_id=8f2a1c"
        self.assertEqual(fx.relocate(quote, "api.log", self.idx), ("api.log", 2))

    def test_truncated_quote(self):
        quote = "2026-12-14T03:12:06Z ERROR api pool checkout timeout"
        self.assertEqual(fx.relocate(quote, "api.log", self.idx), ("api.log", 2))

    def test_wrong_file_still_found(self):
        quote = "2026-12-14T03:12:06Z ERROR api pool checkout timeout after 30s request_id=8f2a1c"
        self.assertEqual(fx.relocate(quote, "db.log", self.idx)[0], "api.log")

    def test_garbage(self):
        self.assertIsNone(fx.relocate("x", "api.log", self.idx))


class TestVerify(unittest.TestCase):
    def test_reanchors_drifted_citation(self):
        idx = fx.index_lines(fx.load_corpus(fx.collect([DEMO])))
        report = {"timeline": [{
            "event": "pool timeout",
            "quote": "2026-12-14T03:12:06Z ERROR api pool checkout timeout after 30s request_id=8f2a1c",
            "evidence": "api.log:99",  # drifted
        }], "suspects": []}
        fixed, unresolved = fx.verify(report, idx)
        self.assertEqual((fixed, unresolved), (1, 0))
        ev = report["timeline"][0]
        self.assertEqual(ev["evidence"], "api.log:2")
        self.assertEqual(ev["evidence_cited"], "api.log:99")
        self.assertTrue(ev["evidence_verified"])

    def test_unresolved_quote(self):
        idx = fx.index_lines(fx.load_corpus(fx.collect([DEMO])))
        report = {"timeline": [{"event": "x", "quote": "nothing like this exists", "evidence": "api.log:1"}],
                  "suspects": []}
        fixed, unresolved = fx.verify(report, idx)
        self.assertEqual((fixed, unresolved), (0, 1))
        self.assertFalse(report["timeline"][0]["evidence_verified"])

    def test_missing_evidence_field_does_not_crash(self):
        idx = fx.index_lines(fx.load_corpus(fx.collect([DEMO])))
        quote = "2026-12-14T03:12:06Z ERROR api pool checkout timeout after 30s request_id=8f2a1c"
        report = {"timeline": [{"event": "x", "quote": quote}], "suspects": [{"quote": quote}]}
        fixed, unresolved = fx.verify(report, idx)
        self.assertEqual((fixed, unresolved), (1, 0))  # fixed counts timeline only
        self.assertEqual(report["timeline"][0]["evidence"], "api.log:2")
        self.assertTrue(report["suspects"][0]["evidence_verified"])


class TestExtractJson(unittest.TestCase):
    def test_fenced(self):
        self.assertEqual(fx.extract_json('```json\n{"a": 1}\n```'), {"a": 1})

    def test_prose_around(self):
        self.assertEqual(fx.extract_json('here you go: {"a": [1, 2]} hope it helps'), {"a": [1, 2]})

    def test_no_json(self):
        with self.assertRaises(ValueError):
            fx.extract_json("no json at all")


class TestFileIds(unittest.TestCase):
    def test_same_basename_distinct_ids(self):
        files = ["/x/hostA/app.log", "/x/hostB/app.log", "/x/hostA/db.log"]
        ids = fx.file_ids(files)
        self.assertEqual(len(set(ids.values())), 3)
        self.assertEqual(ids["/x/hostA/app.log"], "hostA/app.log")

    def test_index_keeps_both_collisions(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for host, text in [("hostA", "2026-12-14T00:00:01Z ERROR a pool timeout after 30s waiters=12"),
                               ("hostB", "2026-12-14T00:00:02Z ERROR b disk full writing spool segment")]:
                os.makedirs(os.path.join(d, host))
                with open(os.path.join(d, host, "app.log"), "w") as fh:
                    fh.write(text + "\n")
            files = fx.collect([d])
            idx = fx.index_lines(fx.load_corpus(files))
            self.assertEqual(sorted(idx), ["hostA/app.log", "hostB/app.log"])
            self.assertEqual(fx.relocate("ERROR b disk full writing spool segment", "hostA/app.log", idx),
                             ("hostB/app.log", 1))


class TestRootCauseRemap(unittest.TestCase):
    def test_drift_plus_one_and_eight_remapped(self):
        idx = {"postgres-0133.log": [(211, "enospc: no space left on device"),
                                     (212, "panic: could not write to log file")]}
        remap = {("postgres-0133.log", "212"): ("postgres-0133.log", 211),
                 ("postgres-0133.log", "220"): ("postgres-0133.log", 212)}
        text = ("disk full at postgres-0133.log:212 then panic at postgres-0133.log:220")
        out = fx.remap_root_cause(text, remap)
        self.assertEqual(out, "disk full at postgres-0133.log:211 then panic at postgres-0133.log:212")

    def test_unmappable_drops_line_but_keeps_file(self):
        out = fx.remap_root_cause("cause in api.log:999 as shown", {})
        self.assertEqual(out, "cause in api.log as shown")

    def test_verify_remaps_root_cause(self):
        idx = fx.index_lines(fx.load_corpus(fx.collect([DEMO])))
        quote = "2026-12-14T03:12:06Z ERROR api pool checkout timeout after 30s request_id=8f2a1c"
        report = {"root_cause": f"pool exhausted ({quote.split()[2]}) see api.log:99",
                  "timeline": [{"event": "x", "quote": quote, "evidence": "api.log:99"}],
                  "suspects": []}
        fx.verify(report, idx)
        self.assertEqual(report["timeline"][0]["evidence"], "api.log:2")
        self.assertEqual(report["root_cause"], "pool exhausted (api) see api.log:2")
        self.assertEqual(report["root_cause_cited"], "pool exhausted (api) see api.log:99")


class TestMockSchema(unittest.TestCase):
    def test_mock_has_quote_and_verified(self):
        files = fx.collect([DEMO])
        r = fx.mock_analyze(fx.load_corpus(files))
        self.assertEqual(r["mode"], "heuristic")
        self.assertIn("db.log:2", r["timeline"][0]["evidence"])
        self.assertTrue(r["timeline"])
        for ev in r["timeline"]:
            self.assertTrue(ev["quote"])
            self.assertTrue(ev["evidence_verified"])
            self.assertEqual(ev["evidence"], ev["evidence_cited"])
        for s in r["suspects"]:
            self.assertTrue(s["quote"])
            self.assertTrue(s["evidence_verified"])


class TestRedact(unittest.TestCase):
    def test_secrets_and_email(self):
        text = ('Authorization: Bearer abc123 token=deadbeef user=ivan@example.com '
                'key sk-abcdefghijklmnop')
        out = fx.redact(text)
        for secret in ("abc123", "deadbeef", "ivan@example.com", "sk-abcdefghijklmnop"):
            self.assertNotIn(secret, out)
        self.assertIn("[REDACTED]", out)
        self.assertIn("[EMAIL]", out)

    def test_mock_redact_leaks_nothing(self):
        """--redact must redact what the mock quotes back, not just what is sent."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.log"), "w") as fh:
                fh.write("2026-12-14T00:00:01Z ERROR auth failed api_key=SECRETVALUE123 "
                         "Authorization: Bearer TOPSECRET456 user=bob@corp.example\n")
            files = fx.collect([d])
            loaded = fx.load_corpus(files, do_redact=True)
            r = fx.mock_analyze(loaded)
            dumped = json.dumps(r)
            for secret in ("SECRETVALUE123", "TOPSECRET456", "bob@corp.example"):
                self.assertNotIn(secret, dumped)
            self.assertTrue(r["timeline"])

    def test_verify_with_redacted_index(self):
        """A redacted quote must still verify against the redacted index."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.log"), "w") as fh:
                fh.write("2026-12-14T00:00:01Z ERROR login rejected password=hunter2 for user x\n")
            files = fx.collect([d])
            loaded = fx.load_corpus(files, do_redact=True)
            quote = loaded[0][1][0]  # the redacted line, what the model would see
            report = {"timeline": [{"event": "e", "quote": quote, "evidence": "app.log:1"}],
                      "suspects": []}
            fixed, unresolved = fx.verify(report, fx.index_lines(loaded))
            self.assertEqual((fixed, unresolved), (1, 0))
            self.assertTrue(report["timeline"][0]["evidence_verified"])
            self.assertNotIn("hunter2", json.dumps(report))

    def test_pack_redacted(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.log"), "w") as fh:
                fh.write("token=abcdef123456\n")
            files = fx.collect([d])
            corpus, _ = fx.pack(fx.load_corpus(files, do_redact=True))
            self.assertNotIn("abcdef123456", corpus)
            self.assertIn("[REDACTED]", corpus)


class TestCollect(unittest.TestCase):
    def test_skips_binary(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a.log"), "w").write("2026-12-14T00:00:00Z ERROR x\n")
            open(os.path.join(d, "bin.log"), "wb").write(b"\x7fELF\x00\x00binary")
            files = fx.collect([d])
            self.assertEqual([os.path.basename(f) for f in files], ["a.log"])


class TestMain(unittest.TestCase):
    def run_main(self, argv):
        import contextlib, io
        old_argv, old_env = sys.argv, os.environ.copy()
        sys.argv = ["forensics.py"] + argv
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                fx.main()
            return 0, err.getvalue()
        except SystemExit as e:
            return e.code or 0, err.getvalue()
        finally:
            sys.argv = old_argv
            os.environ.clear()
            os.environ.update(old_env)

    def test_oversize_corpus_rejected(self):
        from unittest import mock
        # shrink the guard instead of generating a 4M-token corpus
        with mock.patch.object(fx, "MAX_TOKENS", 10):
            code, err = self.run_main([DEMO, "--mock"])
        self.assertNotEqual(code, 0)
        self.assertIn("exceeds Savant's", str(code))  # sys.exit(msg) puts msg in the code

    def test_dry_run_calls_nothing(self):
        code, err = self.run_main([DEMO, "--dry-run"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")  # prints to stdout, no API/key needed

    def test_mock_out_schema(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            code, err = self.run_main([DEMO, "--mock", "--out", out])
            self.assertEqual(code, 0)
            r = json.load(open(out))
            self.assertTrue(all("quote" in e and "evidence_verified" in e for e in r["timeline"]))

    def test_every_output_has_meta(self):
        import tempfile
        required = {"generated_at", "model", "mode", "streaming", "files",
                    "tokens_estimate", "redacted"}
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            code, _ = self.run_main([DEMO, "--mock", "--out", out])
            self.assertEqual(code, 0)
            meta = json.load(open(out))["meta"]
            self.assertTrue(required <= set(meta), required - set(meta))
            self.assertEqual(meta["mode"], "heuristic")
            self.assertFalse(meta["streaming"])
            self.assertTrue(meta["generated_at"].endswith("Z"))

    def test_mock_redact_end_to_end(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "logs")
            os.makedirs(src)
            with open(os.path.join(src, "app.log"), "w") as fh:
                fh.write("2026-12-14T00:00:01Z ERROR login failed api_key=SECRETVALUE123\n")
            out = os.path.join(d, "r.json")
            code, _ = self.run_main([src, "--mock", "--redact", "--out", out])
            self.assertEqual(code, 0)
            text = open(out).read()
            self.assertNotIn("SECRETVALUE123", text)
            r = json.loads(text)
            self.assertTrue(r["meta"]["redacted"])
            self.assertTrue(all(e["evidence_verified"] for e in r["timeline"]))

    def test_dry_run_still_reports_when_oversize(self):
        from unittest import mock
        import io, contextlib
        old_argv = sys.argv
        sys.argv = ["forensics.py", DEMO, "--dry-run"]
        buf = io.StringIO()
        try:
            with mock.patch.object(fx, "MAX_TOKENS", 10), contextlib.redirect_stdout(buf):
                fx.main()  # must return normally, not exit
        finally:
            sys.argv = old_argv
        self.assertIn("over the", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
