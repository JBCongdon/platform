<!-- This file was created by Rutter. Human edits are welcome. -->

# Project

## Purpose

A fork of opentdf/platform that integrates two engines, tracked with Rutter:

- **Keep** replaces the TDF ZIP container (`sdk/internal/keepstream`, see
  ADR-0001).
- **Plot** serves as the authorization decision engine behind
  `service/authorization`.

## Users

- Developers evaluating Keep and Plot inside a working OpenTDF platform.

## Boundaries

- **Repository:** github.com/JBCongdon/platform, remote `origin`. Work happens
  on branch `keep-container`. github.com/opentdf/platform is remote `opentdf`,
  fetch only; nothing is pushed or proposed there.
- **Engines:** Plot and Keep are library dependencies. The Plot sidecar
  builds in service/plot-relations from a pinned Plot commit; the Keep
  container is implemented in sdk/internal/keepstream (ADR-0005).
- **SDK:** the SDK's public API changes only additively; ZIP stays readable
  and writable.

## Principles

- The repository is the source of truth.
- Every Keep archive the SDK writes must pass the reference Rust
  `keep verify`. Run the opt-in check with `KEEP_BIN=<keep> go test ./sdk/...`.
- Follow upstream conventions: run `make fmt`, `make go-lint` (golangci-lint
  v2.13.2 under the module's Go toolchain), and `go test -race` on changed
  modules.
