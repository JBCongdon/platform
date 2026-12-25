# Federated policy: correctness and scale (2026-12-24)

Test and benchmarks: service/internal/access/v2/federation_test.go.

## Policy model

A generator, seeded and deterministic, builds a coalition policy on one
platform:

- Ten nations each own a namespace with a classification hierarchy
  (topsecret > secret > confidential > unclassified). A nation grants its own
  citizens each level up to their clearance, and grants another nation's
  citizens a level only under a bilateral agreement for that level. Agreements
  are drawn per nation and level and are deliberately not monotone.
- A coalition namespace holds rel-to (anyOf), one value per nation, granted by
  nationality. Each object's owner chooses whom it is released to.
- A special access program namespace holds program (allOf) with 5,200 program
  IDs. Each program is granted to the users read into it (claim list
  `.programs[]`).

Users: 120 (30 for listings), random nationality, clearance and up to 40
read-ins. Objects: 400, each with an owner, a level, a release list and up to
three programs. Each user decides a batch of ten objects in one request; half of
each batch is drawn from objects the oracle permits, so permits and denials are
both exercised (631 permits, 569 denies).

## Correctness

TestFederatedPolicyDifferential decides every batch with the in-process PDP,
the Go reference relationship engine and the real plot-relations binary, each
with a long-lived full-policy PDP and with a PDP built per request from a
targeted read. Every decision is checked against an oracle computed from the
generator's own model, not from either engine. A policy change (two owners
withdraw their confidential and secret agreements, one extends top secret, a
tenth of carried programs close) flips 15 decisions; all engines follow it.
TestFederatedEntitlementsDifferential compares each engine's entitlement
listing, with and without comprehensive hierarchy, with the in-process one.

Result: no disagreement, 2,400 decisions per engine and mode, both phases.

## Scale finding and fix

Measured on Apple M-series, `-count 6`, benchstat medians.

Before the fix, a full-policy decision projected every value of the program
definition into the sync:

| Reference engine, full policy | 520 programs | 5,200 programs |
|---|---|---|
| Decision, 10 objects | 3.8 ms | 42 ms |
| Entitlement listing | 2.7 ms | 53 ms |

Plot listing over 5,200 programs measured 38 ms.

The fix (ADR-0002, refined): syncs carry only the value scopes the queries
target, and listings target hierarchy values plus values the subject's own
mappings are on. Grouping carried values once per projection removed a sort
per definition.

## After the fix

| Case | Programs | In-process | Reference | Plot |
|---|---|---|---|---|
| Decision, full policy | 520 | 65 µs | 1.76 ms | 0.79 ms |
| Decision, full policy | 5,200 | 62 µs | 2.38 ms | 1.01 ms |
| Decision, targeted read | 520 | 100 µs | 1.78 ms | 0.82 ms |
| Decision, targeted read | 5,200 | 105 µs | 2.36 ms | 0.89 ms |
| Entitlement listing | 520 | 179 µs | 0.88 ms | 0.99 ms |
| Entitlement listing | 5,200 | 2.1 ms | 5.4 ms | 5.2 ms |

Plot decision latency is nearly flat in the number of programs. The 5,200
full-policy Plot figure varies by ±112% because the first sight of each
program value commits a revision; steady state is the targeted figure. Plot
stays about ten times slower than in-process per decision; the cost buys path
evidence and revisioned policy, not speed.

## Not covered

- Ten separately operated platforms. All namespaces live on one platform, as
  OpenTDF's namespaces allow; cross-platform federation (separate policy
  authorities, key access servers and identity providers) is not exercised.
- Equivalence between national classification schemes is expressed as subject
  mappings per agreement, not as relationship edges.
- Load: these are single-caller latencies, not throughput under concurrency.

Reproduce:

    cd service/internal/access/v2
    PLOT_RELATIONS_BIN=.../plot-relations go test -run TestFederated -v .
    PLOT_RELATIONS_BIN=.../plot-relations FEDERATION_PROGRAMS=5200 \
      go test -run '^$' -bench BenchmarkFederated -count 6 -benchmem .
