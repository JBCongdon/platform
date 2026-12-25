<!-- This file was created by Rutter. Human edits are welcome. -->

# ADR-0006: Keep the entitlement policy in Plot as one maintained graph

Status: Accepted

Date: 2026-12-25

Amends ADR-0002, ADR-0003 and ADR-0005.

## Context

ADR-0002 put Plot under the existing decision point, and the decision point
kept its habit of building everything for each request: a request-scoped PDP
read policy from PostgreSQL (or the cache), projected the scopes it needed,
synced them to the sidecar and then queried. The graph in Plot was a
scratch copy rebuilt around each decision. Measured at 50,000 programs, that
cost showed up as the gap between Plot and the in-process engine, and the
sidecar held 9.7 GiB after a soak because each change produced a burst of
500 to 900 revisions.

Plot is a versioned graph that digests incrementally (Rutter ADR-0285) and,
since Rutter ADR-0286, bounds its history, accepts complete syncs and can save
every commit to a Keep log. A graph like that should be kept, not rebuilt.

OpenTDF has no change feed. The policy services write PostgreSQL and nothing
notifies the authorization service; the only invalidation is the cache's own
timer.

## Options

- Option A: keep the per-request projection. Simple, and the graph is never
  stale, but every decision pays to rebuild what barely changes.
- Option B: replace PostgreSQL with Plot as the system of record. This
  needs a new policy service, a migration and a change feed, and it takes KAS
  keys and configuration with it.
- Option C: keep PostgreSQL as the system of record, and maintain the policy
  graph in Plot. A maintainer in the authorization service reads policy on an
  interval, diffs it against what Plot holds and commits only the changes.
  Decisions read the current revision and never write.

## Decision

Option C.

- PolicyGraph (service/internal/access/v2) loads the whole entitlement
  policy on first use and then every relationship_engine.refresh_interval
  (default 30s). It projects each hierarchy definition into one scope and
  each value of any other rule into its own, fingerprints each canonical
  scope with sha256 and sends only the scopes whose fingerprint changed, plus
  an empty scope for each one that disappeared. With nothing to send it
  reuses the last revision.
- Each refresh publishes an immutable PolicySnapshot: the PDP, the registered
  resources, the obligations, a selector index of the subject mappings, and
  the revision and digest the engine reported. A request's PDP is built from
  that snapshot with no policy reads (WithJustInTimePolicySnapshot), and its
  reach queries carry At = revision with no sync. Every decision cites that
  revision and digest, as in ADR-0002.
- Reconcile with complete syncs. The first load, any failed sync, and any
  decision that finds the engine's revision or digest differs from the
  snapshot's (sidecar restarted without its log, or lost state) forces the
  next refresh to send every scope with complete = true. The sidecar then
  empties scopes the service no longer holds. The decision that detected the
  mismatch fails closed with ErrRelationshipEngine; the next refresh, which
  runs at once, repairs it.
- Persist with --store. Plot appends one Keep generation per commit and
  rewrites the log as a checkpoint every 256. After a platform or sidecar
  restart the service's complete sync commits nothing when policy is
  unchanged, and decisions continue at the saved revision and digest. If a
  save fails the sidecar exits and restarts from the log. --retain bounds
  the revisions held for in-flight decisions; the shipped configs keep 64.
- Subject mappings are matched from the snapshot's selector index, mirroring
  the SQL MatchSubjectMappings and its active-value filter, instead of
  querying the database per request.
- The sidecar's loop and flags are Plot's (serve_stdio), pinned to Rutter
  03c86552. This repository's main.rs only calls it.
- PostgreSQL remains the system of record for policy, KAS keys and
  configuration. ADR-0002's rule stays: Plot holds relationships and Go
  applies anyOf, allOf, hierarchy and action matching.

## Consequences

- A policy change reaches decisions within one refresh interval, not on the
  next request. The shipped dev and example configs use 5s; the code default
  is 30s. The demo's revoke and restore steps now wait for the refresh and
  measured 2s and 4s at 5s. This is a real loosening of ADR-0002's
  "next request" and is the cost of having no change feed. Set a short
  interval where revocation latency matters, or add a change feed.
- Policy is read in full each interval. At large scale that read is the
  steady cost; it replaces the per-request read on every decision.
- A restart of the platform keeps the graph. Verified with a live platform: the first
  decision after a restart cited revision 4 and the digest from before it,
  and the reconcile committed nothing.
- Differential tests still pass against the reference engine and the real
  sidecar (the former 137 PDP scenarios), and new tests cover the initial
  complete sync, no-change refreshes, changed and removed scopes, reads of an
  earlier revision, reconcile after engine loss, snapshot decisions with no
  policy reads, and a restart on the Keep log.
- Measured at 50,000 programs, 10,000 users and 1,000,000 objects (benchmarks, 2026-12-25 policy
  graph load): against per-request projection the graph is 1.5x to 5.6x faster on interactive
  reads and 2.4x to 2.9x on sweeps. In a 300 s soak with five policy changes the sidecar held
  about 1 GiB instead of up to 9.9 GiB and made one revision per change instead of hundreds
  per window. It is still about 40x slower than the in-process engine on interactive reads,
  because the sidecar serves one request at a time. All answers matched the oracle.
- With Plot configured, the snapshot takes precedence over
  entitlement_policy_cache: the graph is the cache, so that setting no longer
  affects entitlement reads.
- The Docker image still has no sidecar, and CI still drops the Plot block.

## Rollback

Remove relationship_engine from the authorization configuration to use the
in-process engine. To keep Plot but go back to per-request projection, revert
the PolicyGraph wiring in authorization.go; the sidecar and its protocol are
unchanged and --store can be omitted. Delete tmp/plot-policy-graph.keep to
discard the saved graph; the service rebuilds it from policy.
