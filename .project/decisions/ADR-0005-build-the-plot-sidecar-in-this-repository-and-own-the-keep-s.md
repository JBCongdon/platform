<!-- This file was created by Rutter. Human edits are welcome. -->

# ADR-0005: Build the Plot sidecar in this repository and own the Keep streaming layout rule

Status: Accepted

## Context

This fork is the project. Rutter tracks it; it is not a source tree the fork
builds from. Two pieces the fork depends on were nevertheless decided and
built in the Rutter checkout:

- The plot-relations sidecar binary, which the authorization service runs as
  its relationship engine (ADR-0002, ADR-0003). The service was configured
  with a binary from a local Rutter build.
- The rule that lets a streaming Keep archive defer its layout to the footer.
  The SDK's Keep writer emits the header with segment 0 and cannot seek back
  (ADR-0001), so every Keep TDF it writes depends on that rule.

Plot and Keep themselves are libraries published from one private
repository (Sverdrup-Systems/rutter). Their former standalone repositories
are frozen.

## Options

- Option A: keep building the sidecar in the Rutter checkout and citing its
  decisions. The fork cannot be built or explained on its own.
- Option B: copy Plot's graph kernel and relations module into the fork.
  The fork stands alone but carries a fork of Plot that drifts.
- Option C: build the sidecar in this repository from a pinned Plot library
  dependency, and record here the decisions the fork relies on.

## Decision

Option C.

- service/plot-relations is a Rust crate producing the plot-relations
  binary. It depends on Plot by git, pinned to commit b7091db8, the first
  with kernel::relations. (Now pinned to e054bbe2, which makes commits and
  past-revision reads incremental. The digest is now `lthash16:`; see
  Rutter ADR-0285. Now pinned to 03c86552, which adds bounded history,
  complete syncs and a Keep-backed log; see Rutter ADR-0286 and ADR-0006
  here.) Its main loop is the protocol in
  service/internal/plotrelations: one JSON request per stdin line, one JSON
  response per stdout line, state in memory for the process lifetime. The
  service points relationship_engine.command at that binary.
- The sidecar answers reach queries over named scopes. A sync replaces whole
  scopes and commits a new revision only when content changes; an empty
  scope equals an absent one. Edges stay within one scope. A reach query
  returns paths from a subject to targets over allowed edge types, depth at
  most 64, at a pinned revision, with the revision and a content digest.
- A streaming Keep archive (IS_STREAMING set) records zero for the header's
  catalog_offset and entry_count. The footer and catalog header are
  authoritative, and a reader rejects a streaming header with nonzero values,
  so each streaming archive has exactly one valid encoding. Non-streaming
  archives keep the exact-match rule. sdk/internal/keepstream writes and
  reads that layout; the reference Rust `keep verify` accepts it.
- A Plot path is evidence, not permission. The rules (anyOf, allOf,
  hierarchy) and action matching stay in Go above Plot (ADR-0002).

## Consequences

- One checkout builds and runs everything: Go service, SDK, otdfctl and the
  sidecar (`cd service/plot-relations && cargo build --release`).
- Building the sidecar needs git credentials that can read the private Plot
  repository. CI without them skips the Plot engine tests, which run only
  when PLOT_RELATIONS_BIN is set; the reference engine tests always run.
- Moving to a newer Plot is a one-line rev change plus a run of the Plot
  engine tests.
- Readers of Keep archives built before the streaming rule reject the SDK's
  streaming archives with a catalog-offset mismatch: a fail-closed outcome.

## Rollback

Point relationship_engine.command at any other plot-relations build, or set
relationship_engine.engine to empty to use the in-process engine. Deleting
service/plot-relations affects nothing else. The streaming layout rule cannot
be rolled back without making existing Keep TDFs unreadable; write ZIP with
WithContainer(TDFContainerZIP) instead.
