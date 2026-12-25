# plot-relations

The Plot relationship sidecar the authorization service uses when
`services.authorization.relationship_engine.engine` is `plot` (ADR-0002,
ADR-0003, ADR-0005). The Go client and wire protocol are in
service/internal/plotrelations.

Build from this directory, so cargo picks up .cargo/config.toml (git
credentials for the private Plot repository):

    cd service/plot-relations && cargo build --release

The binary is service/plot-relations/target/release/plot-relations. Point the
service at it:

    services:
      authorization:
        relationship_engine:
          engine: plot
          command: service/plot-relations/target/release/plot-relations
          timeout: 5s

Plot is a pinned git dependency. Its repository is private, so building needs
git credentials that can read it; CI without them skips the Plot engine tests
(they run only when PLOT_RELATIONS_BIN is set).

Run the Go tests against it:

    PLOT_RELATIONS_BIN=$PWD/service/plot-relations/target/release/plot-relations \
      go test ./service/internal/plotrelations/... ./service/internal/access/v2/...
