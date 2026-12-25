# Load, soak and corpus analytics at production scale (2026-12-24)

Questions this benchmark answers:

1. Does Plot hold up at production scale: large policy, many users,
   concurrent callers, sustained traffic, and policy changes?
2. Can an inspector with no key answer the brief's analytic questions
   (inventory, triage, validation) across a million objects?

Machine: Apple silicon laptop, 18 cores, 48 GiB, local SSD; one
plot-relations sidecar; Go 1.26.11. Every decision and every analytic answer
was checked against the generator's own model; one wrong answer fails a run.
None did.

## Authorization load

Test: service/internal/access/v2/load_test.go, run only with FEDERATION_LOAD
set:

    FEDERATION_LOAD=1 PLOT_RELATIONS_BIN=<sidecar> go test -timeout 0 -run 'TestFederated(Load|Soak)' -v ./internal/access/v2/

Scale (defaults; each overridable by environment):

- Policy: 10 nations with classification hierarchies, a coalition rel-to, and
  50,000 special access programs, each with its own subject mapping.
- 10,000 users, each with a nationality, clearance and up to 40 program
  read-ins.
- 1,000,000 objects that requests are drawn from; about half of the sampled
  requests are permits.
- 30 s per cell; 1, 16 and 64 concurrent callers.

Workloads:

- interactive/cached: one object per request; long-lived PDP holding all
  policy.
- interactive/jit: one object per request; PDP built per request from a
  targeted policy read, as the authorization service does.
- analyst-sweep: 200 objects per request (SOC triage, inventory).
- entitlements: a full entitlement listing for one user (audit).
- cold-start: interactive/jit at 32 callers against a sidecar that has seen
  no policy.

### Results (requests/s; p99 latency)

| Workload | Callers | In-process | Plot |
|---|---|---|---|
| interactive/cached | 1 | 42,703 (70 µs) | 958 (3.6 ms) |
| interactive/cached | 16 | 120,467 (2.1 ms) | 3,949 (10.6 ms) |
| interactive/cached | 64 | 110,799 (4.4 ms) | 3,377 (48 ms) |
| interactive/jit | 1 | 15,050 (290 µs) | 3,601 (0.8 ms) |
| interactive/jit | 16 | 46,411 (6.2 ms) | 4,855 (5.9 ms) |
| interactive/jit | 64 | 48,941 (15 ms) | 4,098 (38 ms) |
| analyst-sweep, decisions/s | 16 | 339,698 (38 ms) | 44,688 (189 ms) |
| analyst-sweep, decisions/s | 64 | 172,009 (816 ms) | 42,009 (705 ms) |
| entitlements | 16 | 100 (553 ms) | 51 (777 ms) |
| entitlements | 64 | 114 (1.7 s) | 51 (2.5 s) |
| cold-start/jit | 32 | 67,666 (5.6 ms) | 213 (553 ms) |

Warming Plot with all 50,000 programs (36,882 objects in 200-object
requests) took 31 s.

### Soak: 5 minutes of mixed traffic with policy changes

TestFederatedSoak, 32 callers, per engine: 80% interactive (PDP per
request), 15% analyst sweeps (PDP per request), 5% entitlement listings from a
full PDP rebuilt at each policy change. Policy changed every 60 s: one
agreement withdrawn, one added, 1% of programs closed and half of the closed
ones reopened. After each change a quarter of the callers kept the old policy
for 15 s, as lagging replicas would.

| | In-process | Plot |
|---|---|---|
| Requests/s, whole run | 1,475 | 808 |
| Decisions/s, whole run | 45,512 | 24,947 |
| p50 / p99 | 70 µs / 553 ms | 7.5 ms / 279 ms |
| Decisions on the old policy after each change | 143,000 to 172,000 | 82,000 to 92,000 |
| Process heap (Go) | 0.8 to 1.4 GiB | 0.4 to 1.1 GiB |
| Sidecar resident memory | none | 9.7 GiB peak, 4.7 GiB at the end |

Throughput did not degrade over the run or after the five changes. Per
10 s window, in-process ranged from 66% to 134% of its mean. Plot ranged
from 87% to 119% after its first 20 s of warm-up, when it ran at 48% to 72%. With Plot, each change shows up as a burst of 500 to 900
distinct revisions in the following 20 s, then settles to one or two.
In-process p99 is high because the 5% entitlement listings over 50,000
programs take hundreds of milliseconds each; p50 is unaffected.

### What the numbers say

- At this policy size Plot serves about 4,000 to 5,000 interactive decisions
  per second per sidecar, 1/10 to 1/30 of in-process. Interactive latency
  through Plot stays under 40 ms p99 at 64 callers.
- Cold start is the weakest point: 213 req/s until the sidecar has seen the
  policy. A fresh sidecar needs about 30 s of warm-up at 50,000 programs.
- The sidecar's memory is the biggest cost: 5 to 10 GiB at 50,000 programs
  under policy change, because it keeps revision history. Memory fell from
  its peak over the run, so history is being released, but the footprint is
  large.
- In mixed traffic the gap closes to under 2x, because Go-side work (PDP
  construction, entitlement listings) dominates.

### Fixed during this work

Before this change Plot got slower as callers were added (2,566 req/s with
one caller, 203 with 32, at 5,200 programs). A decision is several sidecar
queries: the first syncs policy, the rest read that revision. Concurrent
decisions committed new revisions in between, so later queries read a past
revision, which Plot rebuilds in full. The client now holds the sidecar for
all of one decision's queries (Pinner in service/internal/plotrelations).
The sidecar is serial anyway, so this costs nothing.

### Remaining work

- Plot commits and past-revision reads cost O(graph), which drives cold
  start, the bursts after policy changes, and memory. Incremental indexes, an
  incremental digest, and bounded history belong in the Plot library, which
  this fork pins (ADR-0005).
- One sidecar is the throughput ceiling. A pool needs revision-aware routing
  or a shared store.
- These tests call the PDP directly. They do not include gRPC, entity
  resolution, or the policy database; a test through the running service
  would.

## Corpus analytics at a million objects

Test: sdk/tdf_corpus_scale_test.go (Test_CorpusAtScale), run only with
TDF_CORPUS_DIR set:

    TDF_CORPUS_DIR=/tmp/tdf-corpus go test -timeout 0 -run '^Test_CorpusAtScale$' -v ./sdk/

Corpus per container: 1,000,000 TDFs on local disk (33 GiB), payloads 4 to
60 KiB, in 1,000 directories. Each object has a classification from one of
ten nations, a release list, up to three of 5,000 programs, and a key ID from
one of two KAS keys. Every tenth object has one payload byte flipped on
disk. What each object holds is regenerated from its index, so every answer
is checked.

| Measure | ZIP | Keep |
|---|---|---|
| Generate 1,000,000 TDFs, 18 workers | 1 m 45 s | 1 m 40 s |
| Inventory, 1 worker | 3,749 objects/s | 2,969 objects/s |
| Inventory, 8 workers | 24,312 objects/s | 25,286 objects/s |
| Inventory, 32 workers | 41,707 objects/s (24 s) | 48,039 objects/s (21 s) |
| Bytes read for inventory | 7.1% of stored | 7.4% of stored |
| Read runs per object | 7 | 5 |
| Corrupted objects detected without a key | 0 of 100,000 | 100,000 of 100,000 |
| False alarms | 0 | 0 |
| Keyless validation, 18 workers | no check (1,767 MiB/s read) | 46,871 objects/s, 1,586 MiB/s |

Triage over the million-entry inventory, each answer checked:

| Query | Objects | Time |
|---|---|---|
| Wrapped with compromised key kas-a-2025 | 499,888 | 39 to 42 ms |
| Carrying program p0042 | 309 | 45 to 48 ms |
| Top secret and released to deu | 92,473 | 89 to 100 ms |

Reading the results:

- A million-object inventory takes 21 to 24 s with 32 workers on local disk.
  After that, triage questions are answered in under 0.1 s.
- Inventory reads manifests only, about 7% of stored bytes here because
  payloads are small. The bytes read per object do not grow with payload
  size (inspection cost benchmark).
- Keep needs two fewer read runs per object than ZIP. On local disk that is
  roughly even. On object storage, where each run is a request, it is 29%
  fewer requests.
- Keep found every corrupted object without a key, at about the speed of
  reading the bytes. ZIP cannot: its integrity checks are keyed and run only
  at decrypt. Keep's hash is unkeyed BLAKE3, so this is corruption detection,
  not tamper resistance.
- Much of the corpus was in the page cache after generation, and the
  numbers are for local files. Object storage latency is not measured.
