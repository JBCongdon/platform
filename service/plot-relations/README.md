# plot-relations

The Plot relationship sidecar the authorization service uses when
`services.authorization.relationship_engine.engine` is `plot` (ADR-0002,
ADR-0003, ADR-0005, ADR-0006). The Go client and wire protocol are in
service/internal/plotrelations.

The service keeps the whole entitlement policy in the sidecar as one
long-lived graph. Every `refresh_interval` it reads policy and commits only the
definitions that changed; decisions read the current revision and never write.
The sidecar's flags come from Plot:

- `--store PATH` saves each commit to a Keep log and reopens it on start. After
  a restart the service sends one complete sync; unchanged policy commits
  nothing, and decisions continue at the saved revision.
- `--retain N` bounds the revisions held in memory (default: all).
- `--checkpoint-every N` rewrites the log as one checkpoint every N commits
  (default 256).

If a commit cannot be saved, the sidecar exits; the service restarts it and
reconciles.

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
          args: ["--store", "tmp/plot-policy-graph.keep", "--retain", "64"]
          timeout: 5s
          refresh_interval: 5s

Plot is a pinned git dependency. Its repository is private, so building needs
git credentials that can read it; CI without them skips the Plot engine tests
(they run only when PLOT_RELATIONS_BIN is set).

Run the Go tests against it:

    PLOT_RELATIONS_BIN=$PWD/service/plot-relations/target/release/plot-relations \
      go test ./service/internal/plotrelations/... ./service/internal/access/v2/...
