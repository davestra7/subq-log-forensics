#!/usr/bin/env python3
"""Backfill `meta` on old bench reports from verifiable facts only.

Never invents numbers: it records the scenario/corpus implied by the file name,
the report mode, and an explicit provenance note saying latency and token
counts were not recorded in the original run. Run once, idempotent.

    python3 backfill_meta.py bench/*.json
"""
import glob
import json
import sys

NOTE = "meta stripped from original run; latency/token not recorded"

# file name -> (corpus label, scenario) -- the only claims a name can support
BY_NAME = {
    "report-1m": ("corpus (old generation)", 1),
    "report-1m-scenario2": ("corpus2-1m (old generation)", 2),
    "report-2m-scenario2": ("corpus2 (old generation)", 2),
    "report-2m-scenario2-v2": ("corpus2 (old generation)", 2),
    "ff-1M-s1": ("corpus", 1),
    "ff-1M-s2": ("corpus2-1m", 2),
    "ff-2M-s2": ("corpus2", 2),
    "var-1M-s2-seed4242-decoy": ("corpus-var, seed 4242, 3 decoys", 2),
}
REAL = {"real-HDFS", "real-Linux", "real-Apache", "real-Zookeeper", "real-OpenSSH"}


def backfill(path):
    r = json.load(open(path))
    m = r.setdefault("meta", {})
    if m.get("provenance_note") or m.get("generated_at"):
        return False  # already annotated, or a real run recorded its own meta
    stem = path.rsplit("/", 1)[-1][:-5]
    if stem in REAL:
        m.update({"mode": r.get("mode"), "dataset": stem[5:]})
    elif stem in BY_NAME:
        corpus, scenario = BY_NAME[stem]
        m.update({"mode": r.get("mode"), "corpus": corpus, "scenario": scenario})
    else:
        return False
    m.setdefault("model", "subq-savant-1.4")
    m["provenance_note"] = NOTE
    with open(path, "w") as fh:
        json.dump(r, fh, indent=2)
        fh.write("\n")
    return True


if __name__ == "__main__":
    paths = sys.argv[1:] or glob.glob("bench/*.json")
    n = sum(backfill(p) for p in paths)
    print(f"backfilled {n} report(s)")
