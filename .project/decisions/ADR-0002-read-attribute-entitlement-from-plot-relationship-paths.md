<!-- This file was created by Rutter. Human edits are welcome. -->

# ADR-0002: Read attribute entitlement from Plot relationship paths

Status: Accepted

## Context

The second half of the objective is to use Plot for the authorization service.
The decision point in service/internal/access/v2 evaluates subject mappings into
a map from entitled value FQN to actions. The allOf, anyOf and hierarchy rules
then read that map. Plot (Rutter monorepo, engines/plot) is a versioned graph
kernel. Rutter ADR-0116 says a Plot path is evidence, not permission: policy
must decide above Plot.

## Options

- Option A: Plot holds the entitlement relationships. Go projects subject
  mappings, attribute values and hierarchy order into Plot. Go asks Plot which
  values the entity reaches for the requested action and applies the existing
  rules to the returned paths. Each decision carries the graph revision and
  digest.
- Option B: move the access rules into a Plot-side policy language. This
  conflicts with ADR-0116 and duplicates semantics that OpenTDF owns.
- Option C: record decisions in Plot after the fact. This produces audit only:
  Plot plays no part in the decision.

## Decision

Option A, using the plot-relations sidecar (Rutter ADR-0284).

- Each hierarchy definition the decision needs is projected into one scope.
  Each value of any other rule gets its own scope. Plot keeps every edge
  inside one scope, so a hierarchy's dominance edges need all its values
  together. Policy reads always return a hierarchy complete. A request-scoped
  PDP knows only the anyOf and allOf values its request names. A scope per
  value is therefore complete whenever it is synced, and the revision moves
  only when policy does. Each sync also sends the other layout's scopes
  empty, so a rule change cannot strand node ownership. (Corrected
  2026-12-24. Per-definition scopes for every rule were rewritten with a
  different subset by each request, so the revision moved without any policy
  change. Decisions were unaffected.) A sync carries only the value scopes
  the queries target; others stay as they were, since no query reads them
  and each is synced afresh whenever one does. An entitlement listing
  targets hierarchy values and the values the subject's own mappings are on,
  because no path reaches any other value scope. (Refined 2026-12-24.
  Projecting every value of a 5,200-value allOf definition on each decision
  cost 42 ms; see the federated policy benchmark record.) Value nodes are linked to their subject-mapping nodes by grant edges, one
  per action. The edge type `grants:<name>` carries the action id and
  namespace when those are set. A hierarchy becomes `dominates` edges from
  each value to the next lower one. A subject-mapping node includes its value
  FQN, so a mapping can move between definitions without a scope-ownership
  conflict.
- Subject condition sets stay in Go. They are predicates over entity claims,
  not relationships. A satisfied set becomes a request-only `matched` overlay
  edge from the entity to the mapping. Direct and dynamic entitlements become
  request-only grant edges from the entity to the value. Plot never commits
  overlays.
- Action matching stays in Go. For each required namespace, the
  allowed edge types are those whose action passes the existing
  isRequestedActionMatch check. One reach query is sent per namespace. The
  first query carries the sync, and later queries are pinned to its revision.
- relationRule applies anyOf, allOf and hierarchy to the returned paths. For
  hierarchy it checks the highest resource value in definition order, so the
  outcome matches the in-process rules.
- ResourceDecision gains RelationEvidence: engine, revision, digest, and the
  path for each entitled value. Audit records include it.
- Fail closed. Any engine error returns ErrRelationshipEngine instead of a
  decision.
- Opt-in. With authorization `relationship_engine.engine: plot` and a
  `command` set, the service starts one long-lived sidecar. Without it,
  decisions are unchanged. Entitlement listings and registered resource
  subjects were added later by ADR-0003.

## Consequences

- Every existing PDP scenario (137 subtests) runs again with the relationship
  engine as a differential test, against a Go reference engine and against
  the real Plot binary when PLOT_RELATIONS_BIN is set. Mutating anyOf or
  hierarchy handling breaks that run.
- A seeded federated coalition policy (ten nations, bilateral classification
  agreements, per-object release lists, 5,200 special access programs) is
  decided by every engine and checked against an oracle derived from the
  generator's own model, before and after a policy change. Entitlement
  listings are compared with the in-process listing.
- A decision costs one sidecar round trip per required namespace. Identical
  policy does not advance the revision, so evidence stays stable between
  policy changes.
- The sidecar holds history in memory only. Revisions are comparable within
  one process lifetime, and digests identify content across restarts.
- ADR-0003 extends this to GetEntitlements and to registered resource
  values acting as subjects.

## Rollback

Remove `relationship_engine` from configuration. To remove the code, delete
service/internal/plotrelations and access/v2/relations.go, and restore the
three rule functions in evaluate.go.
