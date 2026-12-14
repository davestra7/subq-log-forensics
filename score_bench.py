#!/usr/bin/env python3
"""Score a forensics report against the planted ground truth, with baselines.

Each corpus plants one incident: a known list of markers (regexes).
Ground truth = every corpus line matching a marker. A marker counts as found
when a cited line is the marker line or its immediate neighbour (a citation of
"the line right after" is still the same event, off by one).

Same rule for everyone: every method returns a set of (file, line) and is
scored with the same neighbour tolerance.

  savant    : the report's timeline citations (quote re-anchored)
  savant-dx : markers named in the root_cause paragraph (diagnosis recall,
              ignoring line numbers entirely)
  bm25      : top-k lines by BM25 over the log lines, k = len(timeline)
  earliest  : the first k timestamped error lines (grep-first)

The baselines are simple, deliberately: they stand for what a short-context
pipeline surfaces, not for every modern RAG system.

    python3 score_bench.py corpus bench/report-1m.json 1
"""
import glob
import json
import math
import os
import re
import sys
from collections import Counter

SCENARIOS = {
    1: [
        ("cert expiry warning", r"mTLS client cert .* expires in 60s"),
        ("x509 expired", r"certificate has expired"),
        ("handshake failure", r"tls handshake failed peer=acquirer"),
        ("charge retries", r"charge failed id=ch_8812"),
        ("api upstream error", r"upstream payments connect error"),
        ("pool timeout", r"pool checkout timeout .* upstream=payments"),
        ("circuit breaker", r"circuit breaker OPEN"),
        ("retry budget", r"retry budget exhausted"),
    ],
    2: [
        ("inode pressure", r"inodesFree"),
        ("disk pressure", r"disk pressure observed"),
        ("unbounded spool", r"rotation=none"),
        ("ENOSPC write", r"ENOSPC"),
        ("wal write fatal", r"pg_wal/.*No space left"),
        ("postgres panic", r"PANIC: could not write to log file"),
        ("batch flush failed", r"batch flush failed"),
        ("upstream connect error", r"connect error: no space left"),
        ("pool timeout", r"waiters=187"),
        ("pod evicted", r"evicted reason=DiskPressure"),
    ],
}

LEVEL3 = re.compile(r"\b(FATAL|PANIC|CRITICAL)\b", re.I)
LEVEL2 = re.compile(r"\bERROR\b", re.I)
LEVEL1 = re.compile(r"\bWARN(?:ING)?\b", re.I)
TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
WORD = re.compile(r"[a-z0-9_./:-]+")


def load_corpus(corpus_dir):
    """[(file, lineno, text)] for every line of the corpus."""
    rows = []
    for f in sorted(glob.glob(os.path.join(corpus_dir, "*.log"))):
        with open(f, errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                rows.append((os.path.basename(f), i, line.rstrip("\n")))
    return rows


def ground_truth(rows, scenario):
    gt = {}
    for name, pat in SCENARIOS[scenario]:
        rx = re.compile(pat)
        gt[name] = {(f, i) for f, i, t in rows if rx.search(t)}
    return gt


def near(loc, hits):
    """Same event: same file, line off by at most one."""
    return loc is not None and any(loc[0] == f and abs(loc[1] - i) <= 1 for f, i in hits)


def savant_found(report, gt):
    """Markers covered by the timeline's citations."""
    found = set()
    for ev in report.get("timeline", []):
        fname, _, ln = ev.get("evidence", "").rpartition(":")
        try:
            loc = (os.path.basename(fname), int(ln))
        except ValueError:
            loc = None
        for name, hits in gt.items():
            if near(loc, hits):
                found.add(name)
    return found


def savant_quoted(report, gt, scenario):
    """Markers named by the evidence text itself (quotes + root_cause prose).

    This is content recall, independent of line numbers: "did it say the right
    thing", where the citations row is "did it point at the right line".
    """
    text = "\n".join([ev.get("quote") or "" for ev in report.get("timeline", [])]
                     + [s.get("quote") or "" for s in report.get("suspects", [])]
                     + [report.get("root_cause", "")])
    return {name for name, pat in SCENARIOS[scenario] if re.search(pat, text)}


def bm25_baseline(rows, k):
    """Okapi BM25 over log lines, query = failure vocabulary."""
    query = ["error", "failed", "timeout", "no space left", "panic", "fatal", "evicted", "exhausted"]
    docs = [WORD.findall(t.lower()) for _, _, t in rows]
    n = len(docs)
    avgdl = sum(len(d) for d in docs) / max(1, n)
    df = Counter(w for d in docs for w in set(d))
    scored = []
    for (f, i, _), d in zip(rows, docs):
        tf = Counter(d)
        score = 0.0
        for q in query:
            if q not in tf:
                continue
            idf = math.log(1 + (n - df[q] + 0.5) / (df[q] + 0.5))
            score += idf * tf[q] * 2.2 / (tf[q] + 1.2 * (0.25 + 0.75 * len(d) / avgdl))
        if score:
            scored.append((score, f, i))
    scored.sort(key=lambda x: (-x[0], x[1], x[2]))
    return {(f, i) for _, f, i in scored[:k]}


def earliest_baseline(rows, k):
    """Grep-first baseline: the first k timestamped error lines."""
    errs = [(f, i) for f, i, t in rows
            if TS.search(t) and (LEVEL3.search(t) or LEVEL2.search(t) or LEVEL1.search(t))]
    return set(errs[:k])


def covered(lines, gt):
    return {name for name, hits in gt.items() if any(near(loc, hits) for loc in lines)}


def main():
    corpus_dir, report_path, scenario = sys.argv[1], sys.argv[2], int(sys.argv[3])
    rows = load_corpus(corpus_dir)
    gt = ground_truth(rows, scenario)
    report = json.load(open(report_path))
    k = len(report.get("timeline", [])) or 1

    sav_locs = set()
    for ev in report.get("timeline", []):
        fname, _, ln = ev.get("evidence", "").rpartition(":")
        try:
            sav_locs.add((os.path.basename(fname), int(ln)))
        except ValueError:
            pass

    total = sum(1 for hits in gt.values() if hits)
    results = [
        ("savant (citations)", covered(sav_locs, gt)),
        ("savant (quoted content)", savant_quoted(report, gt, scenario)),
        ("bm25 baseline", covered(bm25_baseline(rows, k), gt)),
        ("earliest-errors", covered(earliest_baseline(rows, k), gt)),
    ]
    print(f"{corpus_dir}  ({len(rows)} lines, {total} planted markers, k={k})")
    for name, hit in results:
        print(f"  {name:<26}: {len(hit)}/{total}")
    print("  missed by citations        :", sorted(set(gt) - results[0][1]) or "-")


if __name__ == "__main__":
    main()
