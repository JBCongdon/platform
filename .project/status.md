<!-- rutter:status v1 -->
<!-- Rutter writes the Objectives block with `rutter status record`. Edit other sections freely. -->

# Status

One current state per objective. Older states move to `.project/archive/status-history.md`.

## Objectives

<!-- rutter:objectives:start -->

### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Working end to end against a live platform (Keycloak, Postgres, KAS, authorization v2 with relationship_engine plot), on JBCongdon/platform keep-container. otdfctl writes Keep TDFs (KEEP magic; Rust keep verify ok). Results: decrypt works through a hierarchy grant (Plot path top>mid>low) and an allOf across two attributes; a project the entity lacks is refused with 403. Deleting a subject mapping revokes access without a restart. Killing the Plot sidecar fails closed for one request, then it restarts. The e2e run found that GetTdfType rejected Keep TDFs; fixed. Not wired: GetEntitlements and GetDecisionRegisteredResource.

Updated: 2026-12-24

<!-- rutter:objectives:end -->

## Known open

- None recorded.
