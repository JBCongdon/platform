<!-- rutter:status v1 -->
<!-- Rutter writes the Objectives block with `rutter status record`. Edit other sections freely. -->

# Status

One current state per objective. Older states move to `.project/archive/status-history.md`.

## Objectives

<!-- rutter:objectives:start -->

### Run the OpenTDF fork standalone: Keep container, Plot authorization, no dependency on the Rutter checkout

State: Done on JBCongdon/platform keep-container. service/plot-relations builds the Plot sidecar from Plot pinned at b7091db8 (ADR-0005). Plot engine tests and the capability demo pass against it. The local checkout is ~/Dev/github.com/JBCongdon/platform with the fork as origin. Open from the capability objective: per-field manifest exposure, evidence in GetDecision, Keep manifest-first layout.

Updated: 2026-12-25

### Show, test and demo the Keep and Plot capabilities

State: In progress. Done: decision evidence (audit log, why.sh), revision-churn fix, otdfctl encrypt --container, self-checking demo, SDK integrity test, federated coalition policy differential test (10 nations, 5,200 programs, oracle-checked across in-process, reference and Plot) and the scale fix it exposed (targeted value-scope sync; Plot decisions about 1 ms flat to 5,200 programs). Open: granular per-field manifest exposure (ADR); evidence in the GetDecision response (ADR); cross-platform federation (separate platforms, KAS and IdPs) untested; concurrent load test; historical At queries.

Updated: 2026-12-25

### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Complete. Every TDF writer defaults to Keep, ZIP is an opt-out, and ZIP reads stay supported (ADR-0004). Every entitlement path (decisions, registered resource decisions, GetEntitlements, GetEntitlementsRegisteredResource) uses Plot when relationship_engine is configured (ADR-0003). Benchmarks against dd44d5e5 are in .project/benchmarks/2026-12-24-original-vs-replaced.md. Keep writes at about half of ZIP's throughput (BLAKE3 tree), decrypts 9 to 18 percent slower without the rewrap, and serves random reads 42 percent faster. A Plot decision costs 0.4 to 1.1 ms against 12 to 174 us in process. The in-process path is unchanged.

Updated: 2026-12-24

<!-- rutter:objectives:end -->

## Known open

- None recorded.
