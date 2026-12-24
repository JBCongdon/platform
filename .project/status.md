<!-- rutter:status v1 -->
<!-- Rutter writes the Objectives block with `rutter status record`. Edit other sections freely. -->

# Status

One current state per objective. Older states move to `.project/archive/status-history.md`.

## Objectives

<!-- rutter:objectives:start -->

### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Both halves implemented and pushed to JBCongdon/platform branch keep-container (fe50b93b). Keep: the SDK writes Keep by default (ADR-0001). Plot: the authorization PDP reads attribute entitlement from Plot relationship paths through the plot-relations sidecar (ADR-0002; Rutter ADR-0284, b7091db8). It is opt-in, fails closed, and records the revision and digest on each decision. Not wired: GetEntitlements and GetDecisionRegisteredResource.

Updated: 2026-12-24

<!-- rutter:objectives:end -->

## Known open

- None recorded.
