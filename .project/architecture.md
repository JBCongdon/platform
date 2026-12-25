<!-- This file was created by Rutter. Human edits are welcome. -->

# Architecture

## Components

- SDK container seam: sdk/tdf_container.go chooses how TDF bytes are wrapped.
  Keep (sdk/internal/keepstream) is the default for CreateTDF (ADR-0001) and
  for the chunked and experimental streaming writers (ADR-0004); ZIP
  (sdk/internal/zipstream) remains available as an opt-out, and readers
  detect either format.
- Policy decision point (PDP): service/internal/access/v2. The
  PolicyDecisionPoint evaluates subject mappings and applies the anyOf, allOf
  and hierarchy rules. JustInTimePDP builds a PDP for each request, either from
  the entitlement policy cache, from a targeted policy read, or from the
  policy graph snapshot (ADR-0006).
- Policy graph: service/internal/access/v2/policy_graph.go keeps the whole
  entitlement policy in Plot. It reads policy every refresh_interval, commits
  only the scopes that changed and publishes an immutable snapshot of one
  revision and digest; decisions read that revision and never sync
  (ADR-0006).
- Relationship engine adapter: service/internal/access/v2/relations.go
  projects policy into Plot scopes (one per hierarchy definition, one per
  value of any other rule), then evaluates the rules
  against the paths Plot returns (ADR-0002).
- Plot relations client: service/internal/plotrelations runs the
  plot-relations sidecar and speaks protocol v1 to it (ADR-0005).
- Plot sidecar: service/plot-relations builds the plot-relations binary from
  a pinned Plot library dependency (ADR-0005).
- Authorization service: service/authorization/v2. GetDecision,
  GetDecisionMultiResource, GetDecisionBulk, GetDecisionRegisteredResource,
  GetEntitlements and GetEntitlementsRegisteredResource use the Plot
  relationship engine when relationship_engine is configured. This covers decisions and
  entitlement listings, with an entity or a registered resource value as the
  subject (ADR-0002, ADR-0003).
- Capability demo: test/keep-plot-demo runs against a live platform and checks
  each claim it makes: both containers, byte-level integrity, the path behind
  each grant and denial, revocation at a new revision, and fail-closed engine
  failure. why.sh explains recent decisions from the audit log. otdfctl
  encrypt --container keep|zip selects the container.

- Federated policy test: service/internal/access/v2/federation_test.go
  generates a ten-nation coalition policy (bilateral classification
  agreements, per-object release lists, 5,200 special access programs) and
  checks every engine's decisions against an oracle from its own model. It
  runs on one platform; federation across separate platforms, each with its
  own key access server (KAS) and identity provider, is not exercised.

## Flows

- Decision with Plot:
  1. Resolve the resource's attribute values.
  2. Evaluate subject condition sets in Go.
  3. Send one reach query to Plot per required namespace. The query carries
     the projected scopes and request-only overlays.
  4. Apply the rules to the returned paths.
  5. Attach RelationEvidence (revision, digest, paths) to the decision and the
     audit record.

## Trust Boundaries

- The plot-relations sidecar is a local child process that the operator
  configures. Its answers are evidence. OpenTDF decides, and fails closed with
  ErrRelationshipEngine when the engine is unavailable or misbehaves.

## Repositories

- The working fork is JBCongdon/platform (remote `upstream`, branch
  keep-container). opentdf/platform is the fetch-only remote `opentdf`;
  nothing is pushed or proposed there.
