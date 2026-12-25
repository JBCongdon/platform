# Policy graph under load, against per-request projection and in-process

Measured 2026-12-25 on an 18-core, 48 GiB Mac, with TestFederatedLoad and TestFederatedSoak in
service/internal/access/v2 (the same federation, scale and oracle as
2026-12-24-concurrent-load-and-corpus.md): 50,000 programs, 10,000 users, 1,000,000 objects,
30 s per cell, a 300 s soak with a policy change every 60 s. Every decision in every cell was
compared with the oracle; no run saw a wrong answer. Raw output: one run, 33 minutes.

Three engines, one run, one machine:

- in-process: the Go engine, no Plot.
- plot: Plot projected per request (ADR-0002). Sidecar at Rutter 03c86552, default retention.
- plot-graph: the maintained policy graph (ADR-0006). The graph is loaded once, decisions read
  the snapshot's revision, and nothing syncs per request. Sidecar started with --retain 16.

The plot-graph engine has no interactive/jit row: its PDP is already built, so jit is the same
workload as interactive/cached. The load fixture calls the PDP directly, so it excludes gRPC,
entity resolution and the database. It measures the decision engine, not the service.

## Load, requests/s (decisions/s for sweeps), p99 in parentheses

| Workload | in-process | plot | plot-graph |
|---|---|---|---|
| cached x1 | 64,283 | 1,064 | 5,929 |
| cached x16 | 266,947 | 4,249 (9.6 ms) | 6,598 (5.4 ms) |
| cached x64 | 242,452 | 4,126 (28 ms) | 6,307 (23 ms) |
| jit x16 | 136,214 | 4,383 (9.6 ms) | - |
| jit x64 | 115,025 | 4,338 (28 ms) | - |
| sweep x16, decisions/s | 632,283 | 48,482 | 117,052 |
| sweep x64, decisions/s | 533,971 | 49,559 | 145,355 |
| entitlements x16 | 125 | 89 | 117 |
| entitlements x64 | 116 | 81 | 123 |

- Loading the whole policy into the graph (50,020 scopes) took 1.4 s. The sidecar then held 436 MiB.
- Against per-request projection the graph is 1.5x to 5.6x faster on interactive reads (6x at one
  worker, where each request used to sync), 2.4x to 2.9x on sweeps and 1.3x to 1.5x on entitlement
  listings. It is still 40x slower than in-process on interactive reads and 3.7x to 5.4x on sweeps.
- Plot's throughput is flat from 16 to 64 workers. The sidecar is one process serving one request
  at a time over a pipe, so it is the limit. Parallelism would need a sidecar pool, which is not
  built.

## Soak, 32 workers, 300 s, a policy change every 60 s

| | in-process | plot | plot-graph |
|---|---|---|---|
| requests/s | 2,038 | 828 | 1,595 |
| decisions/s | 62,877 | 25,545 | 49,227 |
| p50 | 60 us | 7.5 ms | 7.5 ms |
| p99 | 412 ms | 279 ms | 134 ms |
| p99.9 | 672 ms | 374 ms | 189 ms |
| sidecar memory | - | 2.1 to 9.9 GiB | 0.8 to 1.4 GiB |
| revisions per 10 s window | - | 574 to 1,251 | 1 to 2 |

- Each of the five policy changes cost the graph one revision, from 234 to 328 ms to read policy,
  diff it and commit 495 to 958 changed scopes (the first load sent all 50,020). Per-request
  projection produced hundreds of revisions per window.
- A quarter of the workers kept deciding on the previous snapshot for 15 s after each change
  (115,000 to 131,000 decisions per window). They read the previous revision from the sidecar and
  matched the oracle.
- Sidecar memory in the graph run peaked at 1.4 GiB while loading and stayed near 1 GiB. The
  per-request run peaked at 9.9 GiB.

## Caveats

- Compare within a run only. The 2026-12-24 tables came from a run on the earlier sidecar pin
  (e054bbe2) and the in-process baseline was about a third lower then (cached x1 42,703 against 64,283
  now). The plot cold-start and warm-up times also differ widely (213 req/s against 5,233) and
  I have not explained why.
- The graph is as old as the last refresh. These runs refresh by hand at each change, so they
  measure the cost of a refresh but not the staleness a refresh interval allows (ADR-0006).
- Policy reads, entity resolution and gRPC are not in these numbers. The service-level load test
  is still to be built.
