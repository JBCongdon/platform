# Status history

Archived by Rutter, newest first. Agents read this only when a task depends on older history.

## 2026-12-24 20:52 UTC — superseded

##### Replace the TDF ZIP container wrapper with Keep and use Plot as the authorization decision engine

State: Keep half done: commit a675e016 on keep-container (SDK writes Keep by default, ADR-0001, race tests and lint clean, Rust keep verify passes). Plot half not started: it needs a design choice, because Plot has no general authorization graph surface (the rutter-plot sidecar speaks Rutter's engineering-graph schema and project-memory kernel), and ADR-0116 forbids treating a Plot path as permission.

Updated: 2026-12-24

