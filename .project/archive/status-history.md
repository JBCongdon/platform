# Status history

Archived by Rutter, newest first. Agents read this only when a task depends on older history.

## 2026-12-25 02:18 UTC — superseded

##### Run the OpenTDF fork standalone: Keep container, Plot authorization, no dependency on the Rutter checkout

State: Done on JBCongdon/platform keep-container. service/plot-relations builds the Plot sidecar from Plot pinned at b7091db8 (ADR-0005). Plot engine tests and the capability demo pass against it. The local checkout is ~/Dev/github.com/JBCongdon/platform with the fork as origin. Open from the capability objective: per-field manifest exposure, evidence in GetDecision, Keep manifest-first layout.

Updated: 2026-12-25

## 2026-12-25 00:13 UTC — superseded

##### Show, test and demo the Keep and Plot capabilities

State: In progress. Done: decision evidence surfaced (audit log plus why.sh), revision-churn fix for request-scoped policy, otdfctl encrypt --container, self-checking capability demo in test/keep-plot-demo, SDK test pinning the Keep/ZIP integrity contrast; all pushed to JBCongdon/platform keep-container. Open: granular per-field manifest exposure (needs its own ADR); optional evidence in the GetDecision API response (needs an ADR); historical At queries; larger Plot-versus-in-process differential policy test.

Updated: 2026-12-24

## 2026-12-24 22:10 UTC — superseded

##### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Working end to end against a live platform (Keycloak, Postgres, KAS, authorization v2 with relationship_engine plot), on the fork branch keep-container. otdfctl writes Keep TDFs (KEEP magic; Rust keep verify ok). Results: decrypt works through a hierarchy grant (Plot path top, mid, low) and an allOf across two attributes; a project the entity lacks is refused with 403. Deleting a subject mapping revokes access without a restart. Killing the Plot sidecar fails closed for one request, then it restarts. The e2e run found that GetTdfType rejected Keep TDFs; fixed. Not wired: GetEntitlements and GetDecisionRegisteredResource.

Updated: 2026-12-24

## 2026-12-24 21:15 UTC — superseded

##### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Working end to end against a live platform (Keycloak, Postgres, KAS, authorization v2 with relationship_engine plot), on JBCongdon/platform keep-container. otdfctl writes Keep TDFs (KEEP magic; Rust keep verify ok). Results: decrypt works through a hierarchy grant (Plot path top>mid>low) and an allOf across two attributes; a project the entity lacks is refused with 403. Deleting a subject mapping revokes access without a restart. Killing the Plot sidecar fails closed for one request, then it restarts. The e2e run found that GetTdfType rejected Keep TDFs; fixed. Not wired: GetEntitlements and GetDecisionRegisteredResource.

Updated: 2026-12-24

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

