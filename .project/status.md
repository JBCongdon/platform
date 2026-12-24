<!-- rutter:status v1 -->
<!-- Rutter writes the Objectives block with `rutter status record`. Edit other sections freely. -->

# Status

One current state per objective. Older states move to `.project/archive/status-history.md`.

## Objectives

<!-- rutter:objectives:start -->

### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Complete. Every TDF writer defaults to Keep, ZIP is an opt-out, and ZIP reads stay supported (ADR-0004). Every entitlement path (decisions, registered resource decisions, GetEntitlements, GetEntitlementsRegisteredResource) uses Plot when relationship_engine is configured (ADR-0003). Benchmarks against dd44d5e5 are in .project/benchmarks/2026-12-24-original-vs-replaced.md. Keep writes at about half of ZIP's throughput (BLAKE3 tree), decrypts 9 to 18 percent slower without the rewrap, and serves random reads 42 percent faster. A Plot decision costs 0.4 to 1.1 ms against 12 to 174 us in process. The in-process path is unchanged.

Updated: 2026-12-24

<!-- rutter:objectives:end -->

## Known open

- None recorded.
