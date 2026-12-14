#!/usr/bin/env python3
"""Generate a ~1M-token synthetic incident corpus with one planted root cause.

Deterministic (fixed seed): same corpus every run, so the bench is comparable.
The planted failure chain is an expired mTLS client certificate on the
payments-worker, which cascades into API pool exhaustion and nginx 502s.
Filler noise is spread across many services so the signal is not near the top.
"""
import os
import random
import re
from datetime import datetime, timedelta

OUT = os.path.join(os.path.dirname(__file__), os.environ.get("OUT_DIR", "corpus"))
TARGET_TOKENS = int(os.environ.get("TARGET_TOKENS", 1_000_000))
SCENARIO = int(os.environ.get("SCENARIO", 1))
SEED = int(os.environ.get("SEED", 1337))
DECOYS = int(os.environ.get("DECOYS", 0))  # plausibly-bad noise incidents, not the root cause
CHARS_PER_TOKEN = 4
START = datetime(2026, 12, 14, 0, 0, 0)

rnd = random.Random(SEED + SCENARIO)

SERVICES = {
    "api-gateway": (["GET /v1/orders 200 {ms}ms", "POST /v1/checkout 200 {ms}ms",
                     "GET /v1/users/{{id}} 200 {ms}ms", "cache hit ratio 0.{p2}",
                     "worker {n} finished batch in {ms}ms"],
                    ["WARN  slow query 12{p2}ms on orders_pkey", "WARN  retrying upstream payments attempt {n}"]),
    "auth-service": (["token validated for sub={id}", "session refreshed ttl={n}s",
                       "login ok user={id} ip=10.0.{p2}.{p2}"],
                      ["WARN  rate limit near for ip=10.0.{p2}.{p2}", "ERROR jwks fetch retry {n}"]),
    "payments-worker": (["charge succeeded id=ch_{id} amount={n}.{p2}",
                          "idempotency key hit {id}", "queue depth {n}"],
                         ["WARN  retry {n} upstream=acquirer", "ERROR tls handshake failed peer=acquirer"]),
    "kubelet": (["Node status updated, {n} pods running", "Image pull completed for app-{id}",
                  "Probe succeeded for pod {id}-{p2}"],
                 ["WARN  eviction threshold memory.available near", "ERROR failed to sync pod {id}: context deadline"]),
    "redis": (["keyspace hit rate 0.{p2}", "bgsave completed in {ms}ms", "client connected id={n}"],
               ["WARN  used_memory approaching maxmemory", "WARN  slowlog entry {n}ms"]),
    "nginx": (["10.0.{p2}.{p2} GET /v1/orders 200 0.0{ms}", "10.0.{p2}.{p2} POST /v1/checkout 200 0.0{ms}"],
               ["ERROR upstream timed out (110) while reading response header",
                "ERROR connect() failed (111: Connection refused)"]),
    "postgres": (["checkpoint complete: wrote {n} buffers", "autovacuum: table orders_{n}",
                   "connection received: host=10.0.{p2}.{p2}"],
                  ["WARN  long transaction pid={n}", "ERROR  duplicate key value violates unique constraint"]),
}
LEVELS_INFO = ["INFO", "INFO", "INFO", "DEBUG", "DEBUG"]


def line(ts, svc, msg, level=None):
    lvl = level or rnd.choice(LEVELS_INFO)
    return f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')} {lvl:<5} {svc} {msg}"


def noise_chunk(svc, t0, n):
    good, bad = SERVICES[svc]
    out = []
    t = t0
    for _ in range(n):
        t += timedelta(milliseconds=rnd.randint(50, 3000))
        if rnd.random() < 0.04:
            msg = rnd.choice(bad).format(ms=rnd.randint(10, 900), n=rnd.randint(1, 999),
                                        id=rnd.randint(1000, 9999), p2=rnd.randint(10, 99))
        else:
            msg = rnd.choice(good).format(ms=rnd.randint(1, 400), n=rnd.randint(1, 9999),
                                          id=rnd.randint(1000, 9999), p2=rnd.randint(10, 99))
        out.append(line(t, svc, msg))
    return out, t


def planted_chain(t0):
    """The real incident, spread across three services, buried mid-stream.

    Scenario 1: expired mTLS cert on payments-worker.
    Scenario 2: disk exhaustion from an unbounded log rotation on the
    orders-ingest worker, surfacing as postgres write failures.
    """
    ev = []
    t = t0
    def add(svc, msg, level, dt=0):
        nonlocal t
        t += timedelta(seconds=dt)
        ev.append((svc, line(t, svc, msg, level)))
    if SCENARIO == 2:
        add("kubelet", "Node fs.inodesFree 3% on /var/lib/containers threshold 5%", "WARN", 5)
        add("kubelet", "Eviction manager: disk pressure observed, imageFS /var/lib/containers available 1.2Gi", "WARN", 40)
        add("orders-ingest", "spool dir /var/spool/orders size 41Gi entries=893102 rotation=none", "WARN", 3)
        add("orders-ingest", "ENOSPC: no space left on device writing /var/spool/orders/seg-0089.ndjson", "ERROR", 2)
        add("postgres", "could not write to file pg_wal/000000010000000A00000042: No space left on device", "FATAL", 2)
        add("postgres", "PANIC: could not write to log file: No space left on device", "PANIC", 1)
        add("orders-ingest", "batch flush failed retry=1/5 err=no space left on device", "ERROR", 4)
        add("api-gateway", "upstream orders-ingest connect error: no space left on device", "ERROR", 2)
        add("api-gateway", "pool checkout timeout after 30s upstream=orders waiters=187", "ERROR", 30)
        add("nginx", "10.0.4.51 POST /v1/orders 502 0.030", "INFO", 1)
        add("nginx", "upstream timed out (110: Connection timed out) while reading response header from upstream", "ERROR", 2)
        add("kubelet", "Eviction: pod orders-ingest-7f9c2 evicted reason=DiskPressure", "ERROR", 8)
        return ev
    add("payments-worker", "mTLS client cert CN=payments-worker expires in 60s serial=5f3a9c", "WARN", 5)
    add("payments-worker", "tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time is after 2026-12-14T02:41:07Z", "ERROR", 61)
    add("payments-worker", "tls handshake failed peer=acquirer addr=10.0.7.21:443", "ERROR", 2)
    add("payments-worker", "charge failed id=ch_8812 err=handshake timeout retry=1/5", "ERROR", 3)
    add("payments-worker", "charge failed id=ch_8812 err=handshake timeout retry=2/5", "ERROR", 9)
    add("api-gateway", "upstream payments connect error: x509: certificate expired", "ERROR", 4)
    add("api-gateway", "pool checkout timeout after 30s upstream=payments waiters=214", "ERROR", 30)
    add("nginx", "10.0.4.51 POST /v1/checkout 502 0.031", "INFO", 1)
    add("nginx", "upstream timed out (110: Connection timed out) while reading response header from upstream", "ERROR", 2)
    add("payments-worker", "circuit breaker OPEN state=open failures=12 threshold=10", "ERROR", 5)
    add("api-gateway", "retry budget exhausted for upstream=payments", "WARN", 12)
    return ev


def main():
    if os.path.isdir(OUT):
        stale = [n for n in os.listdir(OUT) if n.endswith(".log")]
        for n in stale:
            os.remove(os.path.join(OUT, n))
        if stale:
            print(f"cleared {len(stale)} stale file(s) from {OUT}")
    os.makedirs(OUT, exist_ok=True)
    target_chars = TARGET_TOKENS * CHARS_PER_TOKEN
    written = 0
    idx = 0
    bodies = {}  # path -> list of lines
    while written < target_chars:
        svc = list(SERVICES)[idx % len(SERVICES)]
        idx += 1
        t0 = START + timedelta(minutes=(idx * 7) % 600)
        lines, _ = noise_chunk(svc, t0, 400)
        path = os.path.join(OUT, f"{svc}-{idx:04d}.log")
        bodies[path] = lines
        written += len("\n".join(lines)) + 1

    # Inject the planted chain into the files of the matching service, one
    # event per file where possible, in chronological position -- so the chain
    # is genuinely spread across files instead of clustered in one chunk.
    # Decoys ride along: plausible incidents that are not the root cause.
    planned = planted_chain(START + timedelta(hours=2, minutes=41))
    rr = {}
    next_idx = idx
    all_events = planned + make_decoys(DECOYS, START + timedelta(hours=1, minutes=5))
    per_svc = {}
    for psvc, pline in all_events:
        per_svc.setdefault(psvc, []).append(pline)
    for svc, plines in per_svc.items():
        candidates = sorted(p for p in bodies if os.path.basename(p).startswith(svc + "-"))
        for pline in plines:
            n = rr.get(svc, 0)
            rr[svc] = n + 1
            if candidates:
                path = candidates[n % len(candidates)]
            else:
                # a service with no noise stream of its own (e.g. orders-ingest)
                # gets its own file per event instead of piling into one chunk
                next_idx += 1
                path = os.path.join(OUT, f"{svc}-{next_idx:04d}.log")
                bodies[path] = []
            insert_chronological(bodies[path], pline)

    for path, lines in bodies.items():
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
    print(f"wrote {len(bodies)} files, {written} chars (~{written // CHARS_PER_TOKEN} tokens), "
          f"seed={SEED} scenario={SCENARIO} decoys={DECOYS}")


def insert_chronological(lines, new_line):
    """Insert new_line where its timestamp fits, so the chain is ordered."""
    ts = parse_ts_simple(new_line)
    if ts is None:
        lines.append(new_line)
        return
    pos = len(lines)
    for i, line in enumerate(lines):
        other = parse_ts_simple(line)
        if other is not None and other > ts:
            pos = i
            break
    lines.insert(pos, new_line)


DECOY_CHAINS = [
    # a memory leak that looks alarming but is NOT the root cause
    [("redis", "used_memory above maxmemory, evicting keys policy=allkeys-lru", "WARN", 0),
     ("api-gateway", "cache hit ratio dropped to 0.41 after evictions", "WARN", 5),
     ("redis", "slowlog entry 820ms command=KEYS", "WARN", 9)],
    # a transient network blip
    [("nginx", "connect() failed (111: Connection refused) while connecting to upstream", "ERROR", 0),
     ("nginx", "upstream server temporarily disabled while connecting", "WARN", 2),
     ("nginx", "upstream server re-enabled, 1 of 2 peers healthy", "WARN", 30)],
    # a noisy cron/batch job
    [("postgres", "long transaction pid=8811 duration=112s idle in transaction", "WARN", 0),
     ("postgres", "canceling statement due to lock timeout on orders", "ERROR", 40)],
]


def make_decoys(n, t0):
    """Decoy incidents: plausible failures that are not the root cause.

    Each instance gets its own pid/worker id and start time, so a large DECOYS
    count does not stack identical text at identical timestamps.
    """
    out = []
    for k in range(n):
        chain = DECOY_CHAINS[k % len(DECOY_CHAINS)]
        t = t0 + timedelta(minutes=13 * (k + 1))
        for svc, msg, level, dt in chain:
            t += timedelta(seconds=dt)
            out.append((svc, line(t, svc, f"{msg} worker={k + 1}", level)))
    return out


TS_SIMPLE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z")


def parse_ts_simple(line):
    m = TS_SIMPLE.match(line)
    return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S") if m else None


if __name__ == "__main__":
    main()
