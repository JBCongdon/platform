# Status history

Archived by Rutter, newest first. Agents read this only when a task depends on older history.

## 2026-12-24 21:15 UTC — superseded

##### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Both halves implemented and pushed to JBCongdon/platform branch keep-container (fe50b93b). Keep: the SDK writes Keep by default (ADR-0001). Plot: the authorization PDP reads attribute entitlement from Plot relationship paths through the plot-relations sidecar (ADR-0002; Rutter ADR-0284, b7091db8). It is opt-in, fails closed, and records the revision and digest on each decision. Not wired: GetEntitlements and GetDecisionRegisteredResource.

Updated: 2026-12-24

## 2026-12-24 20:58 UTC — superseded

##### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Both halves implemented on keep-container. Keep: SDK writes Keep by default (ADR-0001). Plot: the authorization PDP reads attribute entitlement from Plot relationship paths through the plot-relations sidecar (ADR-0002; Rutter ADR-0284, pushed as b7091db8). It is opt-in via relationship_engine, fails closed, and records the revision and digest on each decision. All 137 PDP scenarios pass against a reference engine and the real Plot binary. Not pushed: keep-container needs a destination remote. Not wired: GetEntitlements and GetDecisionRegisteredResource.

Updated: 2026-12-24

## 2026-12-24 20:52 UTC — superseded

##### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Keep half done: commit a675e016 on keep-container (SDK writes Keep by default, ADR-0001, race tests and lint clean, Rust keep verify passes). Plot half not started: it needs a design choice, because Plot has no general authorization graph surface (the rutter-plot sidecar speaks Rutter's engineering-graph schema and project-memory kernel), and ADR-0116 forbids treating a Plot path as permission.

Updated: 2026-12-24

