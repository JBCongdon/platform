<!-- rutter:status v1 -->
<!-- Rutter writes the Objectives block with `rutter status record`. Edit other sections freely. -->

# Status

One current state per objective. Older states move to `.project/archive/status-history.md`.

## Objectives

<!-- rutter:objectives:start -->

### Show, test and demo the Keep and Plot capabilities

State: In progress. Done: decision evidence surfaced (audit log plus why.sh), revision-churn fix for request-scoped policy, otdfctl encrypt --container, self-checking capability demo in test/keep-plot-demo, SDK test pinning the Keep/ZIP integrity contrast; all pushed to JBCongdon/platform keep-container. Open: granular per-field manifest exposure (needs its own ADR); optional evidence in the GetDecision API response (needs an ADR); historical At queries; larger Plot-versus-in-process differential policy test.

Updated: 2026-12-24

### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Complete. Every TDF writer defaults to Keep, ZIP is an opt-out, and ZIP reads stay supported (ADR-0004). Every entitlement path (decisions, registered resource decisions, GetEntitlements, GetEntitlementsRegisteredResource) uses Plot when relationship_engine is configured (ADR-0003). Benchmarks against dd44d5e5 are in .project/benchmarks/2026-12-24-original-vs-replaced.md. Keep writes at about half of ZIP's throughput (BLAKE3 tree), decrypts 9 to 18 percent slower without the rewrap, and serves random reads 42 percent faster. A Plot decision costs 0.4 to 1.1 ms against 12 to 174 us in process. The in-process path is unchanged.

Updated: 2026-12-24

<!-- rutter:objectives:end -->

## Known open

- None recorded.
