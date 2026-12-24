<!-- This file was created by Rutter. Human edits are welcome. -->

# ADR-0003: Answer entitlement listings and registered resource subjects from Plot

Status: Accepted

## Context

ADR-0002 moved attribute entitlement for entity decisions into Plot. Three
paths still evaluated entitlement in process: GetEntitlements,
GetEntitlementsRegisteredResource and GetDecisionRegisteredResource. In the
last two, a registered resource value is the subject. With the relationship
engine configured, the service gave different kinds of answer depending on
the API used. The plot-relations sidecar only allows edges between nodes of
one scope (Rutter ADR-0284).

## Options

- Option A: project registered resource grants into the definition scopes
  as grant nodes, the same way subject mappings are projected. Answer
  listings with one reach query per grant edge type.
- Option B: send registered resource grants as request-only overlay edges.
  Plot would then never hold the policy and would only see request data.
- Option C: add a Plot operation that returns every reachable target with
  all of its paths. This means a new protocol operation in the sidecar for a
  question that existing reach queries can answer.

## Decision

Option A.

- A registered resource value's grant on an attribute value becomes a node
  named registered-resource:SUBJECT@VALUE inside the scope that holds the
  value (ADR-0002). It has one grant edge per action. Every lookup FQN, including the
  legacy FQN without a namespace, is a subject.
- A registered resource value acting as the subject reaches its grant nodes
  through request-only matched edges. Deactivated values are skipped. A grant
  on a value whose definition is not in policy has no scope to live in, so it
  is sent as a request-only grant edge.
- GetDecisionRegisteredResource uses the same per-namespace reach queries and
  rules as GetDecision, and it carries RelationEvidence.
- GetEntitlements and GetEntitlementsRegisteredResource send one reach query
  per grant edge type, all pinned to the first query's revision. Comprehensive
  hierarchy adds dominates edges, so each grant reaches the values below it.
  Deactivated values are removed from the result. A caller-supplied matched
  subject mapping that the projection does not hold is sent as a request-only
  grant.
- In listings, actions on a value are deduplicated by name.

## Consequences

- With relationship_engine configured, every entitlement answer from the
  service comes from Plot paths. Subject conditions and action matching
  remain in Go.
- A listing costs one round trip for each distinct action identity per
  entity. A decision still costs one round trip per required namespace.
- GetEntitlements syncs every definition it lists. Identical content does
  not advance the revision.
- When several subject mappings grant the same action on one value, a
  listing reports that action once. The in-process path can repeat it.
- The differential suite, now 136 subtests on each engine, covers every
  path. Removing the dominates edges from listings fails 5 cases. Removing a
  registered resource subject's matched edges fails 11. Removing the
  deactivation filter fails the deactivation tests.

## Rollback

Remove relationship_engine from configuration. To remove only this extension,
drop the registered grant nodes from projectDefinition and the relations
branches in GetEntitlements, GetEntitlementsRegisteredResource and
GetDecisionRegisteredResource.
