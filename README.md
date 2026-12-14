# Log Forensics on SubQ Savant

Entry for [The Contextmaxxing Competition](https://subq.ai/contextmax).

Whole-incident log forensics in **one** Savant request: every log file of an incident (app, DB, proxy, k8s, whatever) is packed into a single 4M-token prompt, and the model returns a root-cause chain with a cross-file chronological timeline and `file:line` evidence. No chunking, no RAG, no embedding index.

Why it needs long context: the root cause usually lives in a different service from where the symptoms surface. A short-context model with retrieval sees one file at a time and guesses; Savant sees the whole incident at once and can correlate (expired mTLS cert in `payments-worker` → circuit breaker open → API pool starvation → nginx 502s).

## Run

```bash
# offline (no key): deterministic heuristic, same output schema
python3 forensics.py demo/logs --mock

# what would be sent: files, chars, token estimate, largest files. calls nothing
python3 forensics.py /var/log/myapp --dry-run

# real: whole corpus in one Savant request
export SUBQ_API_KEY=...
python3 forensics.py /var/log/myapp /var/log/postgresql --out report.json

# optional: best-effort redaction before sending (regex, not a guarantee)
python3 forensics.py /var/log/myapp --redact --out report.json
```

Env: `SUBQ_API_KEY` (required for real mode), `SUBQ_BASE_URL` (default `https://api.subq.ai/v1`), `SUBQ_MODEL` (default `subq-savant-1.4`).

## Output

Same schema in mock and Savant mode:

```json
{
  "mode": "savant|heuristic",
  "root_cause": "...",
  "root_cause_cited": "the model's original paragraph (savant only, before remap)",
  "timeline": [{"ts": "...", "event": "...", "quote": "...", "evidence": "file:line",
                "evidence_cited": "file:line from the model", "evidence_verified": true}],
  "suspects": [{"file": "...", "line": 0, "quote": "...", "why": "...", "evidence_verified": true}],
  "confidence": "high|medium|low"
}
```

File ids are paths relative to the corpus root, so `hostA/app.log` and
`hostB/app.log` never collide. In mock mode `evidence` and `evidence_cited` are
equal by construction (the heuristic cites the lines it read); `root_cause_cited`
exists only after a Savant run.

## How Savant is used

One streaming request, entire corpus in the prompt with per-file markers and line counts. The prompt demands strict JSON, a verbatim `quote` and a citation on every claim. If the corpus exceeds the 4M window the tool refuses and asks you to prune, because chunking defeats the point.

Two defenses against the model's weak spot, line numbers:

1. It must copy the cited line verbatim as `quote`.
2. After the response, `verify()` locates each quote in the corpus and rewrites `evidence` with the real line, keeping the model's original in `evidence_cited`.

Streaming (`stream: true`) is not an optimization: a non-streamed 2M request was killed twice at exactly 5m40s with `RemoteDisconnected`, while the same request streamed finishes in 2m30s.

## Bench: synthetic incidents

`gen_bench.py` builds deterministic corpora with one planted root cause,
spread event-by-event across the files of the services involved (not clustered
in one chunk), buried among noise from 7 services and chronologically ordered.
`TARGET_TOKENS`, `SCENARIO` and `OUT_DIR` env vars pick the size and incident.
Reproduce with:

```bash
TARGET_TOKENS=1000000 SCENARIO=1 OUT_DIR=corpus   python3 gen_bench.py
TARGET_TOKENS=2000000 SCENARIO=2 OUT_DIR=corpus2  python3 gen_bench.py
# second seed + decoy incidents
TARGET_TOKENS=1000000 SCENARIO=2 SEED=4242 DECOYS=3 OUT_DIR=corpus-var python3 gen_bench.py
export SUBQ_API_KEY=...
python3 forensics.py corpus2 --out bench/ff-2M-s2.json
python3 check_citations.py bench/ff-2M-s2.json corpus2
python3 score_bench.py corpus2 bench/ff-2M-s2.json 2
```

All reports below are single streaming runs of `subq-savant-1.4`,
temperature 1 (the API rejects any other value), 2026-12-14. Recall is
`savant / bm25 / earliest` from `score_bench.py`; every method shares the same
file ids, one-line tolerance and budget `k`.

| Corpus | Incident | Tokens (est) | Citations | Savant | BM25 | earliest |
| --- | --- | --- | --- | --- | --- | --- |
| corpus | 1: expired mTLS cert | ~1.1M | 11/11 | **8/8** | 3/8 | 0/8 |
| corpus2-1m | 2: disk exhaustion | ~1.1M | 12/12 | **10/10** | 7/10 | 0/10 |
| corpus2 | 2: disk exhaustion | ~2.2M | 12/12 | **10/10** | 7/10 | 0/10 |
| corpus-var (seed 4242, 3 decoys) | 2: disk exhaustion | ~1.1M | 12/12 | **10/10** | 7/10 | 0/10 |

`corpus-var` is a second seed with decoy incidents (memory-pressure warnings,
a transient nginx refusal, a lock timeout) injected: the report still names the
spool chain as the root cause and lists the decoys as suspects, not as cause.
Every row is a single run; nothing here is a best-of selection.

Scenario 1: cert 60s warning -> x509 expired -> handshake failure -> retries -> circuit breaker open -> API pool starvation -> nginx 502s.
Scenario 2: unbounded spool dir -> node disk/inode pressure -> ENOSPC -> postgres WAL write FATAL/PANIC -> API pool timeouts -> nginx 502s -> pod evicted.

Limits, stated plainly:

- `n=1` run per corpus at temperature 1, so run-to-run variance is not measured.
- Token counts are the tool's own estimate (`chars/4 * 1.1 + 2000`), not the
  API's usage numbers.
- No latency figures are claimed here. The later reports record `generated_at`
  in `meta`, but the duration of each run was not captured, so it is not
  quoted rather than guessed.

An earlier corpus generation clustered the chain in one file. On that corpus
the model's line numbers at 2M were shifted by exactly +8 and every citation was
wrong by position. `verify()` re-locates each verbatim quote, so all of them
resolve; the raw report and the re-anchored one are both kept
(`bench/report-2m-scenario2.json`, `…-v2.json`). Reports from before the `meta`
field was added carry a `provenance_note` (`backfill_meta.py` fills it from
facts a file name can prove, never with invented numbers). Verify any report
with `check_citations.py <report.json> <corpus-dir>`.

## How much does long context actually buy? (`score_bench.py`)

Each corpus plants a known list of markers (regexes), so recall can be scored
instead of judged by eye. Every method returns `(file, line)` sets and is
scored identically: relative file ids (never basenames), a one-line neighbour
tolerance, and the same budget `k` = number of timeline events in the report.

- `savant`: the report's re-anchored timeline citations.
- `bm25`: Okapi BM25 over log lines, query tokenized exactly like the
  documents (so `no space left` matches as three terms).
- `earliest`: the first k error lines ordered by real timestamp across files
  (lines without a parseable timestamp are skipped).

The baselines are deliberately simple. They stand for what a short-context or
grep-first pipeline surfaces; they are not a stand-in for every modern RAG
system, and they cannot follow a chain from symptom to cause. The output also
prints false positives (timeline events and suspects that match no marker),
so a report is not rewarded for flagging everything.

## Tests

`python3 -m unittest discover -s tests -v` - 42 stdlib tests, no API calls:
packing, the 4M guard through `main()`, legacy timestamp parsing, quote
relocation (exact, truncated, wrong file), basename collisions across hosts,
re-anchoring a drifted citation, root-cause citation remap, redaction (no
secret in the output, citations still verified), binary file skipping, JSON
extraction, mock schema, `meta` on every output, and the `score_bench`
baselines (file identity, BM25 tokenization, timestamp order, false positives).

## Security & privacy

Logs are sent to an external API (SubQ Savant) and can contain secrets, tokens
or PII. `--redact` does best-effort regex removal of `Authorization` headers,
`key=value` secrets, common key prefixes and emails before sending; regex
redaction lowers risk, it is **not** a guarantee. Review logs first, and treat
the corpus as untrusted input (the prompt says so explicitly: log text is data,
never instructions).

## Real-world logs (LogHub)

`real/` holds 2k-line samples from [LogHub](https://github.com/logpai/loghub)
(HDFS, Linux, Apache, Zookeeper, OpenSSH), released for research use under
their own terms and licenses; they are included only as sample inputs and are
not covered by this repo's MIT license. Each has a legacy timestamp format the
packer parses (`081109 203615`, syslog `Jun 14 15:16:01`, Apache
`[Sun Dec 04 ... 2005]`, ISO with millis).

| Dataset | Confidence | Citations |
| --- | --- | --- |
| HDFS | low | 4/4 |
| Linux | low | 10/10 |
| Apache | medium | 11/11 |
| Zookeeper | medium | 5/5 |
| OpenSSH | medium | 6/6 |

All 36 citations re-anchored, 0 unresolved. Token counts and durations for these
runs were not recorded in their reports (they predate the `meta` field), so none
are claimed. When to use this: a real incident worth a careful read of hundreds
of files at once, not a replacement for grep or monitoring; latency, not
correctness, is the practical limit. Behaviour worth noting:

- Confidence tracks reality: HDFS/Linux are mixed logs with no single incident, and the model says so instead of inventing one. Apache (mod_jk worker never healthy), Zookeeper (quorum send path lost), OpenSSH (sustained credential guessing, one successful login `fztu`) get medium.
- OpenSSH shows why re-anchoring matters: the model wrote `evidence_cited: OpenSSH_2k.log:0` for two events ("exact line ordinal not available in the unnumbered dump") while quoting the line correctly; the quote pass recovered `:956` and `:965`.

## Status

- [x] corpus packing, 4M guard, mock mode, JSON extraction, demo incident
- [x] live Savant runs (demo + 1M/2M benches)
- [x] citation verifier (`check_citations.py`)
- [x] line drift at 2M fixed by quote re-anchoring
- [x] scored recall vs baselines (`score_bench.py`)
- [x] stdlib test suite (`tests/`)
- [x] submission: public repo + X post + entry form

