<!-- rutter:status v1 -->
<!-- Rutter writes the Objectives block with `rutter status record`. Edit other sections freely. -->

# Status

One current state per objective. Older states move to `.project/archive/status-history.md`.

## Objectives

<!-- rutter:objectives:start -->

### Make Plot the long-lived, incrementally maintained policy graph for OpenTDF authorization.

State: In progress. Done and pushed (71b2141e, ADR-0006): PolicyGraph loads the whole entitlement policy into Plot, refreshes by diffing per-scope fingerprints every refresh_interval, and publishes revision-pinned snapshots; decisions build their PDP from the snapshot with no policy reads and never sync; complete syncs reconcile after restarts; the sidecar runs Plot's serve_stdio (pinned 03c86552) with --store so the graph survives restarts. Demo passes 16 of 16 claims; a platform restart kept revision 4 and its digest with nothing re-committed. Open: rerun TestFederatedLoad and TestFederatedSoak against PolicyGraph (earlier tables describe the per-request design); service-level load test; revocation latency is one refresh interval (5s in shipped configs) because OpenTDF has no change feed.

Updated: 2026-12-25

### Run the OpenTDF fork standalone: Keep container, Plot authorization, no dependency on the Rutter checkout

State: Done. Fork main and keep-container are both 63700063. A fresh clone that follows the README (make plot-relations, cp opentdf-dev.yaml opentdf.yaml, go run ./service start) runs with Keep as the container and Plot answering authorization; the capability demo passed on that clone. Without the sidecar the service refuses to start with a make plot-relations hint. Limits: the Plot repository is private, so building the sidecar needs read access; CI drops the Plot block; the Docker image has no sidecar; upstream JS and Java SDKs read ZIP only.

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
