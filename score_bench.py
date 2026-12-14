#!/usr/bin/env python3
"""Score a forensics report against the planted ground truth, with baselines.

For each corpus the planted incident is a known list of markers (regexes).
Ground truth = every corpus line matching a marker. We then compare:

  savant    : markers covered by the report's (re-anchored) timeline citations
  retrieval : markers covered by the top-k keyword-ranked lines, k = len(timeline)
  earliest  : markers covered by the first k timestamped error lines

The two baselines are what a short-context / grep-first approach would surface.

    python3 score_bench.py corpus bench/report-1m.json 1
"""
import glob
import json
import os
import re
import sys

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
SUSPECT = re.compile(
    r"timeout|refused|no space|exhaust|ENOSPC|evict|panic|deadlock|x509|expired|circuit|reset by peer|502|503",
    re.I,
)
TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")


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
        hits = {(f, i) for f, i, t in rows if rx.search(t)}
        gt[name] = hits
    return gt


def savant_found(report, gt, scenario):
    """Markers whose ground-truth line is cited by a timeline event (or whose
    quote matches the marker)."""
    found = set()
    for ev in report.get("timeline", []):
        fname, _, ln = ev.get("evidence", "").rpartition(":")
        try:
            loc = (os.path.basename(fname), int(ln))
        except ValueError:
            loc = None
        quote = ev.get("quote") or ""
        for name, hits in gt.items():
            if loc and any(loc[0] == f and abs(loc[1] - i) <= 1 for f, i in hits):
                found.add(name)
            elif any(re.search(pat, quote) for nm, pat in SCENARIOS[scenario] if nm == name):
                found.add(name)
    return found


def ranked_baseline(rows, k):
    """Retrieval-style baseline: top-k lines by level+keyword score."""
    scored = []
    for f, i, t in rows:
        score = 0
        if LEVEL3.search(t): score += 3
        elif LEVEL2.search(t): score += 2
        elif LEVEL1.search(t): score += 1
        if SUSPECT.search(t): score += 2
        if score:
            scored.append((score, f, i))
    scored.sort(key=lambda x: (-x[0], x[1], x[2]))
    return {(f, i) for _, f, i in scored[:k]}


def earliest_baseline(rows, k):
    """Grep-first baseline: the first k timestamped error lines."""
    errs = [(f, i, t) for f, i, t in rows if TS.search(t) and (LEVEL3.search(t) or LEVEL2.search(t) or LEVEL1.search(t))]
    return {(f, i) for f, i, _ in errs[:k]}


def main():
    corpus_dir, report_path, scenario = sys.argv[1], sys.argv[2], int(sys.argv[3])
    s = scenario
    rows = load_corpus(corpus_dir)
    gt = ground_truth(rows, scenario)
    report = json.load(open(report_path))
    k = len(report.get("timeline", [])) or 1

    sav = savant_found(report, gt, scenario)
    ret = ranked_baseline(rows, k)
    ear = earliest_baseline(rows, k)

    def covered(lines):
        return {name for name, hits in gt.items() if lines & hits}

    total = sum(1 for hits in gt.values() if hits)
    print(f"{corpus_dir}  ({len(rows)} lines, {total} planted markers, k={k})")
    print(f"  savant    : {len(sav)}/{total}")
    print(f"  retrieval : {len(covered(ret))}/{total}")
    print(f"  earliest  : {len(covered(ear))}/{total}")
    print("  missed by savant:", sorted(set(gt) - sav) or "-")


if __name__ == "__main__":
    main()
