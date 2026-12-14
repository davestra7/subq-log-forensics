#!/usr/bin/env python3
"""Verify a Savant forensics report's file:line citations against the corpus.

For each timeline event, read the cited line back and measure how many of the
event's distinctive words appear there. Reports per-citation hits and exits
non-zero when any citation falls below the threshold.

    python3 check_citations.py bench/report-2m-scenario2.json corpus2
"""
import json
import re
import sys

STOP = {"error", "timeout", "after", "while", "reading", "response", "header",
        "upstream", "with", "from", "that", "this", "into", "then", "when", "only"}
VERB = re.compile(r"\b(?:reports|observes|logs|returns|evicts|gets|begins|surfaces|confirms)\b")


def words(text):
    text = VERB.sub(" ", text.lower())
    text = re.sub(r"[^a-z0-9./_-]+", " ", text)
    return {w for w in text.split() if len(w) >= 3 and w not in STOP}


def check(report_path, corpus_dir, threshold=0.5):
    report = json.load(open(report_path))
    ok = bad = 0
    for ev in report.get("timeline", []):
        fname, _, lineno = ev["evidence"].rpartition(":")
        path = f"{corpus_dir}/{fname.split('/')[-1]}"
        try:
            line = open(path, errors="replace").read().splitlines()[int(lineno) - 1].lower()
        except (FileNotFoundError, IndexError, ValueError):
            bad += 1
            print(f"MISSING  {ev['evidence']}")
            continue
        # a verbatim `quote` is the checkable claim; `event` is a paraphrase
        claim = ev.get("quote") or ev["event"]
        w = words(claim)
        hit = sum(x in line for x in w) / max(1, len(w))
        if hit >= threshold:
            ok += 1
        else:
            bad += 1
            print(f"MISMATCH {ev['evidence']} hit={hit:.2f} claim={ev['event'][:70]!r}")
    print(f"{report_path}: citations ok={ok} bad={bad}")
    return bad == 0


if __name__ == "__main__":
    report, corpus = sys.argv[1], sys.argv[2]
    sys.exit(0 if check(report, corpus) else 1)
