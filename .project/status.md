<!-- rutter:status v1 -->
<!-- Rutter writes the Objectives block with `rutter status record`. Edit other sections freely. -->

# Status

One current state per objective. Older states move to `.project/archive/status-history.md`.

## Objectives

<!-- rutter:objectives:start -->

### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Keep half done: commit a675e016 on keep-container (SDK writes Keep by default, ADR-0001, race tests and lint clean, Rust keep verify passes). Plot half not started: it needs a design choice, because Plot has no general authorization graph surface (the rutter-plot sidecar speaks Rutter's engineering-graph schema and project-memory kernel), and ADR-0116 forbids treating a Plot path as permission.

Updated: 2026-12-24

<!-- rutter:objectives:end -->

## Known open

- None recorded.
