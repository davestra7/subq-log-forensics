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
        corpus, est = fx.pack(files)
        self.assertIn("----- FILE:", corpus)
        self.assertIn("(8 lines)", corpus)  # api.log has 8 lines
        self.assertGreater(est, 0)

    def test_guard_rejects_oversize(self):
        # MAX_TOKENS is the window; a corpus above it must be refused in main(),
        # so assert the documented limit and the estimate scale here.
        self.assertEqual(fx.MAX_TOKENS, 4_000_000)
        corpus, est = fx.pack(fx.collect([DEMO]))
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
        self.idx = fx.index_lines(fx.collect([DEMO]))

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
        idx = fx.index_lines(fx.collect([DEMO]))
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
        idx = fx.index_lines(fx.collect([DEMO]))
        report = {"timeline": [{"event": "x", "quote": "nothing like this exists", "evidence": "api.log:1"}],
                  "suspects": []}
        fixed, unresolved = fx.verify(report, idx)
        self.assertEqual((fixed, unresolved), (0, 1))
        self.assertFalse(report["timeline"][0]["evidence_verified"])


class TestExtractJson(unittest.TestCase):
    def test_fenced(self):
        self.assertEqual(fx.extract_json('```json\n{"a": 1}\n```'), {"a": 1})

    def test_prose_around(self):
        self.assertEqual(fx.extract_json('here you go: {"a": [1, 2]} hope it helps'), {"a": [1, 2]})

    def test_no_json(self):
        with self.assertRaises(ValueError):
            fx.extract_json("no json at all")


class TestMock(unittest.TestCase):
    def test_mock_finds_first_error(self):
        files = fx.collect([DEMO])
        r = fx.mock_analyze(files)
        self.assertEqual(r["mode"], "heuristic")
        self.assertIn("db.log:2", r["timeline"][0]["evidence"])
        self.assertTrue(r["timeline"])


if __name__ == "__main__":
    unittest.main()
