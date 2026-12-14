#!/usr/bin/env python3
"""Stdlib tests for score_bench. No API calls.

    python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import score_bench as sb  # noqa: E402


def rows(*lines):
    return [(f, i, t) for f, i, t in lines]


class TestFileIdentity(unittest.TestCase):
    def test_same_basename_does_not_merge(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for host, text in [("hostA", "2026-12-14T00:00:01Z ERROR a no space left"),
                               ("hostB", "2026-12-14T00:00:02Z ERROR b no space left")]:
                os.makedirs(os.path.join(d, host))
                with open(os.path.join(d, host, "app.log"), "w") as fh:
                    fh.write(text + "\n")
            got = sb.load_corpus(d)
            self.assertEqual({f for f, _, _ in got}, {"hostA/app.log", "hostB/app.log"})

    def test_scoring_uses_relative_id(self):
        gt = {"m": {("hostB/app.log", 1)}}
        self.assertEqual(sb.covered({("hostB/app.log", 1)}, gt), {"m"})
        self.assertEqual(sb.covered({("hostA/app.log", 1)}, gt), set())


class TestNear(unittest.TestCase):
    def test_off_by_one_is_same_event(self):
        hits = {("a.log", 10)}
        self.assertTrue(sb.near(("a.log", 9), hits))
        self.assertTrue(sb.near(("a.log", 11), hits))
        self.assertFalse(sb.near(("a.log", 12), hits))
        self.assertFalse(sb.near(("b.log", 10), hits))


class TestBm25(unittest.TestCase):
    def test_query_tokenized_like_documents(self):
        # "no space left" must match as three terms, not as one phrase token
        self.assertEqual(sb.tokens(sb.QUERY)[:4], ["error", "failed", "timeout", "no"])
        r = rows(("a.log", 1, "2026-12-14T00:00:00Z ERROR write failed: no space left on device"),
                 ("a.log", 2, "2026-12-14T00:00:01Z INFO all good"))
        top = sb.bm25_baseline(r, 1)
        self.assertEqual(top, {("a.log", 1)})

    def test_budget_is_respected(self):
        r = rows(*[("a.log", i, f"2026-12-14T00:00:0{i}Z ERROR timeout {i}") for i in range(1, 6)])
        self.assertEqual(len(sb.bm25_baseline(r, 3)), 3)


class TestEarliest(unittest.TestCase):
    def test_ordered_by_timestamp_across_files(self):
        r = rows(("b.log", 1, "2026-12-14T03:00:00Z ERROR later"),
                 ("a.log", 1, "2026-12-14T01:00:00Z ERROR earlier"),
                 ("c.log", 1, "2026-12-14T02:00:00Z ERROR middle"))
        self.assertEqual(sb.earliest_baseline(r, 1), {("a.log", 1)})
        self.assertEqual(sb.earliest_baseline(r, 3), {("a.log", 1), ("c.log", 1), ("b.log", 1)})

    def test_unparseable_timestamp_skipped(self):
        r = rows(("a.log", 1, "ERROR no timestamp"),
                 ("a.log", 2, "2026-12-14T01:00:00Z ERROR real"))
        self.assertEqual(sb.earliest_baseline(r, 5), {("a.log", 2)})


class TestFalsePositives(unittest.TestCase):
    def test_counts(self):
        gt = {"m": {("a.log", 10)}}
        report = {"timeline": [{"evidence": "a.log:10"}, {"evidence": "a.log:50"},
                               {"evidence": "z.log:1"}],
                  "suspects": [{"file": "a.log", "line": 10}, {"file": "q.log", "line": 3},
                               {"file": "q.log", "line": 4}]}
        self.assertEqual(sb.timeline_false_positives(report, gt), 2)
        self.assertEqual(sb.decoy_suspects(report, gt), 2)


if __name__ == "__main__":
    unittest.main()
