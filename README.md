# Log Forensics on SubQ Savant

Entry for [The Contextmaxxing Competition](https://subq.ai/contextmax).

Whole-incident log forensics in **one** Savant request: every log file of an incident (app, DB, proxy, k8s, whatever) is packed into a single 4M-token prompt, and the model returns a root-cause chain with a cross-file chronological timeline and `file:line` evidence. No chunking, no RAG, no embedding index.

Why it needs long context: the root cause usually lives in a different service from where the symptoms surface. A short-context model with retrieval sees one file at a time and guesses; Savant sees the whole incident at once and can correlate (expired mTLS cert in `payments-worker` → circuit breaker open → API pool starvation → nginx 502s).

## Run

```bash
# offline (no key): deterministic heuristic, same output schema
python3 forensics.py demo/logs --mock

# real: whole corpus in one Savant request
export SUBQ_API_KEY=...
python3 forensics.py /var/log/myapp /var/log/postgresql --out report.json
```

Env: `SUBQ_API_KEY` (required for real mode), `SUBQ_BASE_URL` (default `https://api.subq.ai/v1`), `SUBQ_MODEL` (default `subq-savant-1.4`).

## Output

```json
{
  "root_cause": "...",
  "timeline": [{"ts": "...", "event": "...", "quote": "...", "evidence": "file:line",
                "evidence_cited": "file:line from the model", "evidence_verified": true}],
  "suspects": [{"file": "...", "line": 0, "quote": "...", "why": "..."}],
  "confidence": "high|medium|low"
}
```

## How Savant is used

One streaming request, entire corpus in the prompt with per-file markers and line counts. The prompt demands strict JSON, a verbatim `quote` and a citation on every claim. If the corpus exceeds the 4M window the tool refuses and asks you to prune, because chunking defeats the point.

Two defenses against the model's weak spot, line numbers:

1. It must copy the cited line verbatim as `quote`.
2. After the response, `verify()` locates each quote in the corpus and rewrites `evidence` with the real line, keeping the model's original in `evidence_cited`.

Streaming (`stream: true`) is not an optimization: a non-streamed 2M request was killed twice at exactly 5m40s with `RemoteDisconnected`, while the same request streamed finishes in 2m30s.

## Bench: synthetic incidents

`gen_bench.py` builds deterministic corpora with one planted root cause buried
mid-stream (not near the top), surrounded by noise from 7 services.
`TARGET_TOKENS`, `SCENARIO` and `OUT_DIR` env vars pick the size and incident.

| Corpus | Incident | Tokens | Time | Verdict | Citations |
| --- | --- | --- | --- | --- | --- |
| corpus | 1: expired mTLS cert | ~1.0M | 84s | found full chain, high | 11/11 exact |
| corpus2-1m | 2: disk exhaustion | ~1.0M | 119s | found full chain, high | 12/12 exact |
| corpus2 (raw) | 2: disk exhaustion | ~2.0M | 271s | found full chain, high | 0/12 exact |
| corpus2 (quote re-anchor) | 2: disk exhaustion | ~2.0M | 150s | found full chain, high | 12/12 exact |

Scenario 1: cert 60s warning -> x509 expired -> handshake failure -> retries -> circuit breaker open -> API pool starvation -> nginx 502s.
Scenario 2: unbounded spool dir -> node disk/inode pressure -> ENOSPC -> postgres WAL write FATAL/PANIC -> API pool timeouts -> nginx 502s -> pod evicted.

Without quote re-anchoring the diagnosis was right but every line number at 2M
was shifted by exactly +8; with it, all citations resolve. Verify with
`check_citations.py <report.json> <corpus-dir>`.

## How much does long context actually buy? (`score_bench.py`)

The planted incident is a known list of markers, so recall can be scored
instead of judged by eye. Baselines get the same budget `k` = number of
timeline events the Savant report produced.

| Corpus | Savant | top-k retrieval | earliest errors |
| --- | --- | --- | --- |
| 1M, scenario 1 | **8/8** | 5/8 | 0/8 |
| 2M, scenario 2 (re-anchored) | **10/10** | 2/10 | 0/10 |
| 2M, scenario 2 (raw citations) | 4/10 | 2/10 | 0/10 |

- Retrieval ranks lines by level + failure keywords; "earliest errors" is the
  grep-first approach. Both surface symptoms, not the chain: at 2M they never
  reach the spool/disk lines that actually explain the incident.
- The raw row is the honest one: without re-anchoring, scored by position,
  only 4/10 markers are cited. The diagnosis was right; the line numbers were not.

## Tests

`python3 -m unittest discover -s tests -v` - 17 stdlib tests, no API calls:
packing, 4M guard, legacy timestamp parsing, quote relocation (exact,
truncated, wrong file), re-anchoring a drifted citation, JSON extraction,
mock mode.

## Real-world logs (LogHub)

`real/` holds 2k-line samples from LogHub (HDFS, Linux, Apache, Zookeeper, OpenSSH), each with a legacy timestamp format the packer now parses (`081109 203615`, syslog `Jun 14 15:16:01`, Apache `[Sun Dec 04 ... 2005]`, ISO with millis).

| Dataset | Tokens | Time | Confidence | Citations |
| --- | --- | --- | --- | --- |
| HDFS | ~71k | 87s | low | 4/4 |
| Linux | ~54k | 7m9s | low | 10/10 |
| Apache | ~42k | 638s | medium | 11/11 |
| Zookeeper | ~69k | 102s | medium | 5/5 |
| OpenSSH | ~56k | 311s | medium | 6/6 |

All 36 citations re-anchored, 0 unresolved. Behaviour worth noting:

- Confidence tracks reality: HDFS/Linux are mixed logs with no single incident, and the model says so instead of inventing one. Apache (mod_jk worker never healthy), Zookeeper (quorum send path lost), OpenSSH (sustained credential guessing, one successful login `fztu`) get medium.
- OpenSSH shows why re-anchoring matters: the model wrote `evidence_cited: OpenSSH_2k.log:0` for two events ("exact line ordinal not available in the unnumbered dump") while quoting the line correctly; the quote pass recovered `:956` and `:965`.
- Latency is not a function of size: 42k tokens took 638s while 2M tokens took 150s. Do not size a timeout from the token count.

## Status

- [x] corpus packing, 4M guard, mock mode, JSON extraction, demo incident
- [x] live Savant runs (demo + 1M/2M benches)
- [x] citation verifier (`check_citations.py`)
- [x] line drift at 2M fixed by quote re-anchoring
- [x] scored recall vs baselines (`score_bench.py`)
- [x] stdlib test suite (`tests/`)
- [x] submission: public repo + X post + entry form

