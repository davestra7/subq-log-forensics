#!/usr/bin/env python3
"""Score a forensics report against the planted ground truth, with baselines.

Each corpus plants one incident: a known list of markers (regexes), so recall
can be scored instead of judged by eye.

Fairness rules, applied to every method:
- identical file identity: ids are paths relative to the corpus dir, never
  basenames, so two app.log from different hosts never merge;
- identical hit rule: a marker counts when a returned (file, line) is the
  marker line or its immediate neighbour (off-by-one is the same event);
- identical budget k = number of timeline events in the report;
- identical denominator: every marker of the scenario; a marker that does not
  occur in the corpus is reported, not silently dropped.

Methods:
  savant    : the report's re-anchored timeline citations
  bm25      : Okapi BM25 over log lines, query tokenized like the documents
  earliest  : the first k timestamped error lines, in real timestamp order

    python3 score_bench.py corpus bench/ff-1M-s1.json 1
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
WORD = re.compile(r"[a-z0-9_./:-]+")
QUERY = "error failed timeout no space left panic fatal evicted exhausted"


def tokens(text):
    return WORD.findall(text.lower())


def load_corpus(corpus_dir):
    """[(file_id, lineno, text)] for every line, file_id = path relative to dir.

    Recursive, so nested per-host/per-service layouts keep distinct ids.
    """
    rows = []
    for f in sorted(glob.glob(os.path.join(corpus_dir, "**", "*.log"), recursive=True)):
        fid = os.path.relpath(f, corpus_dir)
        with open(f, errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                rows.append((fid, i, line.rstrip("\n")))
    return rows


def ground_truth(rows, scenario):
    gt = {}
    for name, pat in SCENARIOS[scenario]:
        rx = re.compile(pat)
        gt[name] = {(f, i) for f, i, t in rows if rx.search(t)}
    return gt


def near(loc, hits):
    """Same event: same file, line off by at most one."""
    return any(loc[0] == f and abs(loc[1] - i) <= 1 for f, i in hits)


def covered(locs, gt):
    return {name for name, hits in gt.items() if any(near(loc, hits) for loc in locs)}


def savant_locations(report):
    locs = set()
    for ev in report.get("timeline", []):
        fname, _, ln = (ev.get("evidence") or "").rpartition(":")
        try:
            locs.add((fname, int(ln)))
        except ValueError:
            pass
    return locs


def bm25_baseline(rows, k):
    """Okapi BM25; the query goes through the same tokenizer as the documents."""
    q = tokens(QUERY)
    docs = [tokens(t) for _, _, t in rows]
    n = len(docs)
    avgdl = sum(len(d) for d in docs) / max(1, n)
    df = Counter(w for d in docs for w in set(d))
    scored = []
    for (f, i, _), d in zip(rows, docs):
        tf = Counter(d)
        score = sum(math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                    * tf[t] * 2.2 / (tf[t] + 1.2 * (0.25 + 0.75 * len(d) / avgdl))
                    for t in q if t in tf)
        if score:
            scored.append((score, f, i))
    scored.sort(key=lambda x: (-x[0], x[1], x[2]))
    return {(f, i) for _, f, i in scored[:k]}


def earliest_baseline(rows, k):
    """Grep-first: first k error lines by real timestamp, not file order.

    Lines without a parseable timestamp are skipped (documented): they cannot
    be ordered, and a grep-first pipeline would show them in file order anyway.
    """
    errs = []
    for f, i, t in rows:
        m = re.search(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})", t)
        if not m or not (LEVEL3.search(t) or LEVEL2.search(t) or LEVEL1.search(t)):
            continue
        errs.append((m.group(1).replace(" ", "T"), f, i))
    errs.sort()
    return {(f, i) for _, f, i in errs[:k]}


def timeline_false_positives(report, gt):
    """Timeline events that match no marker."""
    return sum(1 for loc in savant_locations(report) if not any(near(loc, h) for h in gt.values()))


def decoy_suspects(report, gt):
    """Suspects that match no marker: flagged but not part of the incident."""
    return sum(1 for s in report.get("suspects", [])
               if not any(near((s.get("file", ""), s.get("line")), h) for h in gt.values()))


def main():
    corpus_dir, report_path, scenario = sys.argv[1], sys.argv[2], int(sys.argv[3])
    rows = load_corpus(corpus_dir)
    gt = ground_truth(rows, scenario)
    report = json.load(open(report_path))
    k = len(report.get("timeline", [])) or 1

    absent = [name for name, hits in gt.items() if not hits]
    if absent:
        print(f"WARNING: markers not present in corpus: {absent}")

    methods = [
        ("savant", covered(savant_locations(report), gt)),
        ("bm25", covered(bm25_baseline(rows, k), gt)),
        ("earliest", covered(earliest_baseline(rows, k), gt)),
    ]
    total = len(gt)
    print(f"{corpus_dir}  ({len(rows)} lines, {total} planted markers, k={k})")
    for name, hit in methods:
        print(f"  {name:<10}: {len(hit)}/{total}")
    print(f"  false-positive timeline events (savant): {timeline_false_positives(report, gt)}")
    print(f"  decoy suspects (savant): {decoy_suspects(report, gt)}")
    print("  missed by savant:", sorted(set(gt) - methods[0][1]) or "-")


if __name__ == "__main__":
    main()
