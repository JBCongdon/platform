# Concurrent decisions and corpus analytics (2026-12-24)

Two questions from the federated policy work and the inspection outcomes
brief:

1. Does Plot hold up when many callers decide at once, including analysts
   sweeping many objects and while policy changes?
2. Can an inspector with no key answer the brief's analytic questions
   (inventory, triage, validation) across a corpus, and what does it cost?

Machine: Apple silicon laptop, one plot-relations sidecar, Go 1.26.11.

## Concurrent decisions

Test: service/internal/access/v2/load_test.go (TestFederatedLoad,
TestFederatedLoadUnderPolicyChange). Runs only with FEDERATION_LOAD set:

    FEDERATION_LOAD=1 PLOT_RELATIONS_BIN=<sidecar> go test -run TestFederatedLoad -v ./internal/access/v2/

Policy: the federated generator (10 nations, 5,200 programs), 120 users, 2,000
objects. Every decision is checked against the generator's oracle; a wrong
answer fails the run. 2 s per cell.

Workloads:

- interactive/cached: one object per request through a long-lived PDP.
- interactive/jit: one object per request through a PDP built for the request,
  as the authorization service does.
- analyst-sweep: 200 objects per request, for SOC triage and inventory.
- entitlements: a full entitlement listing for one user, for audit.
- cold-start: interactive/cached against a sidecar that has seen no policy.
- under policy change: 16 workers, batches of ten objects. Policy changes at
  the midpoint, and a quarter of the workers keep the old policy for a further
  quarter of the run, as lagging replicas would.

### Finding and fix

The first run showed Plot getting slower as callers were added: 2,566 req/s
with one worker, 203 with 32. A decision is several sidecar queries: the first
syncs policy, the rest read that revision. With concurrent callers another
decision's sync often committed in between, so the later queries read a past
revision. Plot rebuilds a past revision's indexes and serializes the whole
graph to compute its digest, so each such read cost a full rebuild. Revisions
move whenever the sidecar first sees a value (after start, and across 5,200
programs that continues for a while) and whenever policy changes.

The client now holds the sidecar for all of one decision's queries (Pinner in
service/internal/plotrelations). The sidecar answers one request at a time
anyway, so this costs no throughput, and the pinned reads always hit the
current revision.

### Results after the fix (req/s, 32 workers unless noted)

| Workload | In-process | Plot before | Plot after |
|---|---|---|---|
| interactive/cached | 197,871 | 203 | 5,777 |
| interactive/jit | 75,685 | 347 | 6,330 |
| interactive/cached, 1 worker | 81,142 | 2,566 | 2,630 |
| analyst-sweep (decisions/s) | 363,634 | 99,509 | 83,717 |
| entitlements | 708 | 873 | 763 |
| cold-start | 191,464 | not measured | 710 |
| under policy change, 16 workers | 12,521 | 215 | 891 |

Every decision matched the oracle in every cell. Under policy change both
engines produced old-policy and new-policy answers, each correct for the policy
its PDP held; Plot cited 229 distinct revisions.

Reading the table:

- Interactive decisions through Plot plateau near 6,000 req/s per sidecar,
  about 1/30 of in-process. That is the ceiling of one sidecar process.
- Entitlement listings, the audit workload, run at the same rate on both
  engines. Their cost is in Go, not in Plot.
- Analyst sweeps through Plot reach about 84,000 decisions/s, a quarter of
  in-process.
- Cold start and policy change remain the weak points: each new revision
  costs a Plot commit that rebuilds indexes and serializes the whole graph.
  With 32 workers, cold-start throughput rises from about 1,000 to about
  4,900 req/s over the first 9 s.

### Remaining work

- Plot commits and past-revision reads cost O(graph). Incremental indexes and
  an incremental digest belong in the Plot library, which this fork pins
  (ADR-0005); they are not fixed here.
- More than one sidecar would lift the single-process ceiling. A decision
  must still read one revision, so a pool needs revision-aware routing or one
  shared store.
- The authorization service builds a PDP per request (the jit row), so its
  cold-start behavior matches the jit workload.

## Corpus analytics without a key

Test: sdk/tdf_corpus_test.go (Test_CorpusInspection). TDF_CORPUS sets the
object count per container (default 300):

    TDF_CORPUS=3000 go test -run '^Test_CorpusInspection$' -v ./sdk/

Corpus per container: 3,000 TDFs, 410 MiB in memory, payloads 16 to 256 KiB.
Each object has a classification from one of ten nations, a release list, up to
three of 50 programs, and a key ID from one of two KAS keys. The generator
records what it put in each object, and every answer is checked against that
record.

| Measure | ZIP | Keep |
|---|---|---|
| Inventory, 1 worker | 39,959 objects/s | 41,133 objects/s |
| Inventory, 8 workers | 189,449 objects/s | 180,261 objects/s |
| Bytes read for inventory | 1.76% of stored | 1.84% of stored |
| Read runs per object | 7 | 5 |
| Triage queries over the inventory | under 0.2 ms each | under 0.2 ms each |
| Corrupted objects detected without a key | 0 of 300 | 300 of 300 |
| Keyless validation rate | no check | 3,038 MiB/s |

Triage queries answered and checked: objects wrapped with a compromised key
(1,533), objects carrying program p0042 (103), top secret objects released to
one nation (251), and a crypto inventory by algorithm and container.

Inventory reads only manifests, so its cost does not grow with payload size
(the inspection cost benchmark, 2026-12-24). Keep needs two fewer read runs
per object, which matters when each run is an object storage request.

Keyless validation: one payload byte was flipped in every tenth object.
VerifyPayload, added to the Keep reader for this, streams the payload and
checks it against its catalog hash. It needs no key. ZIP has no unkeyed
payload check; its integrity is keyed and is checked only at decrypt. Keep's
hash is unkeyed BLAKE3, so this detects corruption, not deliberate tampering.

Not covered: real object storage latency (the corpus is in memory), and
joining an inventory with authorization ("who could read the affected
objects"), which spans the SDK and the service.
