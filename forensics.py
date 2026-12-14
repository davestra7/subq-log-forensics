#!/usr/bin/env python3
"""Log forensics: pack an entire incident corpus into ONE SubQ Savant request.

No chunking, no RAG -- the whole point is that Savant sees every log line at once.
Without an API key, --mock runs a deterministic local heuristic so the pipeline
and output schema stay testable offline.
"""
import argparse
import glob
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timedelta

DEFAULT_BASE = os.environ.get("SUBQ_BASE_URL", "https://api.subq.ai/v1")
DEFAULT_MODEL = os.environ.get("SUBQ_MODEL", "subq-savant-1.4")
MAX_TOKENS = 4_000_000  # Savant window

TS_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    # legacy formats used by real-world logs (LogHub etc.)
    r"|(\d{6} \d{6})"                        # HHDFS: 081109 203615
    r"|([A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})"  # syslog: Jun 14 15:16:01
    r"|(\[[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}\])"  # apache: [Sun Dec 04 ... 2005]
)
LEGACY_FORMATS = ["%y%m%d %H%M%S", "%b %d %H:%M:%S", "[%a %b %d %H:%M:%S %Y]"]
REF_YEAR = datetime.now().year
LEVEL_RE = re.compile(r"\b(FATAL|ERROR|CRITICAL|PANIC|WARN(?:ING)?)\b", re.I)
SUSPECT_RE = re.compile(
    r"timeout|refused|deadlock|exhaust|max_connections|OOM|panic|slots|reset by peer|502|503",
    re.I,
)

PROMPT = """You are a senior SRE doing incident forensics. Below is the COMPLETE log corpus of one incident, every file, unabridged. Read all of it before answering: the root cause may be in a different file from where the symptoms surface.

Return STRICT JSON, no prose, with this schema:
{{
  "root_cause": "one paragraph, the actual failure chain",
  "timeline": [{{"ts": "ISO-8601", "event": "...", "quote": "the exact log line text, verbatim, one line", "evidence": "file:line"}}],
  "suspects": [{{"file": "...", "line": 0, "quote": "exact line text", "why": "..."}}],
  "confidence": "high|medium|low"
}}

Rules:
- Every claim must cite file:line from the corpus.
- `quote` must be copied verbatim from the cited line: no paraphrase, no
  truncation in the middle of a word, no merging of two lines.
- Order the timeline chronologically across ALL files.
- Do not propose fixes; diagnose only.

===== LOG CORPUS =====
{corpus}
"""


def collect(paths):
    """Expand globs/dirs into a sorted list of regular files."""
    files = []
    for p in paths:
        matches = glob.glob(p, recursive=True) if any(c in p for c in "*?[") else [p]
        for m in matches:
            if os.path.isdir(m):
                for root, _, names in os.walk(m):
                    files.extend(os.path.join(root, n) for n in names)
            elif os.path.isfile(m):
                files.append(m)
    return sorted(set(files))


def pack(files):
    """Build one corpus string with file markers. Returns (corpus, est_tokens)."""
    parts = []
    for f in files:
        with open(f, errors="replace") as fh:
            text = fh.read()
        parts.append(f"----- FILE: {f} ({text.count(chr(10)) + 1} lines) -----\n{text}")
    corpus = "\n".join(parts)
    return corpus, len(corpus) // 4


def parse_ts(line):
    m = TS_RE.search(line)
    if not m:
        return None
    if m.group(1):
        raw = m.group(1).replace(",", ".").replace(" ", "T")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(raw).replace(tzinfo=None)
        except ValueError:
            return None
    for fmt in LEGACY_FORMATS:
        for grp in m.groups()[1:]:
            if grp:
                try:
                    dt = datetime.strptime(grp.strip(), fmt)
                except ValueError:
                    continue
                # yearless formats: assume a reference year
                return dt.replace(year=REF_YEAR) if dt.year == 1900 else dt


def mock_analyze(files):
    """Deterministic offline heuristic: earliest error cluster wins."""
    events = []  # (ts, file, lineno, level, msg)
    for f in files:
        with open(f, errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                ts, lvl = parse_ts(line), LEVEL_RE.search(line)
                if ts and lvl:
                    events.append((ts, f, i, lvl.group(1).upper(), line.strip()))
    events.sort(key=lambda e: e[0])
    if not events:
        return {"mode": "heuristic", "root_cause": "no timestamped error lines found",
                "timeline": [], "suspects": [], "confidence": "low"}

    first = events[0]
    window = first[0] + timedelta(minutes=10)
    cluster = [e for e in events if e[0] <= window]

    timeline = [{"ts": e[0].isoformat(), "event": f"{e[3]}: {e[4][:160]}",
                 "evidence": f"{e[1]}:{e[2]}"} for e in cluster]
    suspects = [{"file": e[1], "line": e[2], "why": e[4][:200]}
                for e in cluster if SUSPECT_RE.search(e[4])]
    root = (f"Earliest error burst starts at {first[0].isoformat()} in {first[1]}:{first[2]} "
            f"({first[3]}): {first[4][:200]}. {len(cluster)} error lines within 10 minutes "
            f"across {len({e[1] for e in cluster})} file(s).")
    return {"mode": "heuristic", "root_cause": root, "timeline": timeline,
            "suspects": suspects, "confidence": "medium"}


def call_savant(prompt, base, model, key):
    """One streaming request. Streaming keeps bytes flowing so a slow
    multi-minute generation is not killed by an idle-response timeout."""
    req = urllib.request.Request(
        base.rstrip("/") + "/chat/completions",
        data=json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 1,  # Savant rejects any other value
            "stream": True,
        }).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    parts = []
    with urllib.request.urlopen(req, timeout=900) as r:
        for raw in r:  # SSE: "data: {...}" lines
            line = raw.decode(errors="replace").strip()
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                break
            try:
                delta = json.loads(payload)["choices"][0].get("delta", {})
            except (json.JSONDecodeError, KeyError, IndexError):
                continue
            parts.append(delta.get("content") or "")
    return "".join(parts)


def extract_json(text):
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < 0:
        raise ValueError("model returned no JSON object")
    return json.loads(text[start:end + 1])


def index_lines(files):
    """Map basename -> [(lineno, normalized line)], so a quote is locatable fast."""
    idx = {}
    for f in files:
        with open(f, errors="replace") as fh:
            idx[os.path.basename(f)] = [
                (i, re.sub(r"\s+", " ", line).strip().lower())
                for i, line in enumerate(fh, 1)
            ]
    return idx


def _norm(s):
    return re.sub(r"\s+", " ", s).strip().lower()


def relocate(quote, fname, idx):
    """Find the line matching a verbatim quote. Returns (file, lineno) or None.

    Searches the cited file first, then all files. A quote may be truncated by
    the model, so containment either way counts; the longest shared text wins.
    """
    q = _norm(quote or "")
    if len(q) < 10:
        return None
    order = ([fname] if fname in idx else []) + [f for f in idx if f != fname]
    best = None
    for f in order:
        for i, n in idx[f]:
            if q in n or n in q:
                score = min(len(q), len(n))
                if score >= 20 and (best is None or score > best[2]):
                    best = (f, i, score)
        if best and best[0] == fname and best[2] >= len(q) * 0.9:
            break  # confident hit in the cited file, no need to scan the rest
    return (best[0], best[1]) if best else None


def verify(report, idx):
    """Re-anchor every citation by quote. Returns (fixed, unresolved) counts."""
    fixed = unresolved = 0
    for ev in report.get("timeline", []):
        fname, _, lineno = ev.get("evidence", "").rpartition(":")
        loc = relocate(ev.get("quote"), fname, idx)
        if not loc:
            unresolved += 1
            ev["evidence_verified"] = False
            continue
        f, i = loc
        ev["evidence_cited"] = ev["evidence"]
        ev["evidence"] = f"{f}:{i}"
        ev["evidence_verified"] = True
        fixed += 1
    for s in report.get("suspects", []):
        loc = relocate(s.get("quote"), s.get("file", ""), idx)
        if loc:
            s["line_cited"] = s.get("line")
            s["file"], s["line"] = loc
            s["evidence_verified"] = True
        else:
            s["evidence_verified"] = False
            unresolved += 1
    return fixed, unresolved


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("paths", nargs="+", help="log files, dirs or globs")
    ap.add_argument("--mock", action="store_true", help="offline heuristic, no API call")
    ap.add_argument("--out", help="write report JSON here")
    ap.add_argument("--base-url", default=DEFAULT_BASE)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    args = ap.parse_args()

    files = collect(args.paths)
    if not files:
        sys.exit("no files matched")
    corpus, est = pack(files)
    if est > MAX_TOKENS:
        sys.exit(f"corpus ~{est:,} tokens exceeds Savant's {MAX_TOKENS:,} window; "
                 "prune logs rather than chunking (chunking defeats the long-context point)")
    print(f"{len(files)} file(s), ~{est:,} tokens", file=sys.stderr)

    if args.mock:
        report = mock_analyze(files)
    else:
        key = os.environ.get("SUBQ_API_KEY")
        if not key:
            sys.exit("SUBQ_API_KEY not set (use --mock for offline mode)")
        raw = call_savant(PROMPT.format(corpus=corpus), args.base_url, args.model, key)
        report = extract_json(raw)
        report["mode"] = "savant"
        fixed, unresolved = verify(report, index_lines(files))
        print(f"citations: {fixed} re-anchored, {unresolved} unresolved", file=sys.stderr)

    out = json.dumps(report, indent=2)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as fh:
            fh.write(out + "\n")
        print(f"report -> {args.out}", file=sys.stderr)
    else:
        print(out)


if __name__ == "__main__":
    main()
