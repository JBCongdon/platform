# Keep and Plot capability demo

This demo runs against a live platform. It shows what this branch adds:
- the Keep container for TDFs (ADR-0001, ADR-0004);
- the Plot relationship engine for authorization (ADR-0002, ADR-0003).

Every step checks its own claim. The script exits non-zero if the platform
behaves differently from the narration, so it also serves as an end-to-end
test. It takes about ten minutes when presented and under a minute when run
straight through.

| Step | Shows | Claim checked |
|---|---|---|
| 1 | Preflight | The platform answers authorization with Plot. |
| 2 | Both containers | Keep is the default. `--container zip` writes the original layout. The Rust `keep` tool verifies Go output. |
| 3 | Existing files | ZIP TDFs and Keep TDFs both decrypt. |
| 4 | Byte-level integrity | A one-character manifest edit is refused in Keep and accepted silently in ZIP. |
| 5 | Why it was granted | The decision records the relationship path, with revision and digest. |
| 6 | Why it was denied | A denial names the value that no relationship grants. |
| 7 | Live policy change | Revoking and restoring a mapping each produce a new revision within one refresh interval. No restart is needed. |
| 8 | Fail closed | With the engine killed, the request is refused, and the next one recovers. |
| 9 | Cost | Measured overheads, from `.project/benchmarks/`. |

## What this demo does not claim

- **Tamper-proofing.** Keep's BLAKE3 and CRC checksums are unkeyed. Someone
  editing a file deliberately can recompute them. The policy binding,
  assertion signatures and payload authentication tags remain the security
  controls. Step 4 shows integrity: no change goes unnoticed, including
  changes to manifest fields that nothing else covers.
- **Deduplication or deltas.** Payloads are encrypted with random nonces, so
  there is nothing to deduplicate.
- **Cross-SDK support.** Only the Go SDK on this branch reads Keep. The JS
  SDK, the Java SDK and released Go SDKs read ZIP only. Use
  `--container zip`, or `WithContainer(TDFContainerZIP)`, for files they must
  open.
- **Speed.** Plot decisions cost about 0.4–1.4 ms, against tens of
  microseconds in process. Keep writes run at about half of ZIP's throughput.
  Random reads are 42% faster. Step 9 summarizes the trade-offs.

## Prerequisites

1. Start Postgres and Keycloak, provision them, and start the platform.
   Follow `docs/Contributing.md`. Send the platform's log to a file. The demo
   reads audit events from it:

   ```sh
   go run github.com/opentdf/platform/service start > /tmp/otdf-svc.log 2>&1
   ```

2. Enable Plot in `opentdf.yaml`, under `services.authorization`:

   ```yaml
   relationship_engine:
     engine: plot
     command: service/plot-relations/target/release/plot-relations   # cd service/plot-relations && cargo build --release
     args: ["--store", "tmp/plot-policy-graph.keep", "--retain", "64"]
     timeout: 5s
     refresh_interval: 5s
   ```

3. Build otdfctl from this branch, because it needs `--container`:

   ```sh
   (cd otdfctl && go build -o /tmp/otdfctl .)
   ```

4. Optional: install the Rust `keep` CLI, an independent Keep
   implementation. Step 2 uses it to verify the Go output without keys.

The scripts require `jq`. They use the `opentdf`/`secret` client from the
development Keycloak realm. See `lib.sh` to override this or the endpoint.

## Run

```sh
export OTDFCTL=/tmp/otdfctl OTDF_LOG=/tmp/otdf-svc.log KEEP=/path/to/keep
test/keep-plot-demo/setup.sh              # once; safe to repeat
DEMO_PAUSE=1 test/keep-plot-demo/demo.sh  # presenting: Enter advances
test/keep-plot-demo/demo.sh               # testing: runs straight through
```

To explain any recent decision, including ones made outside the demo, run:

```sh
test/keep-plot-demo/why.sh -n 3
```

The setup creates the namespace `keepplot.demo`, with:
- `clearance`, a hierarchy: topsecret > secret > confidential;
- `program`, an anyOf attribute: apollo, gemini.

The client is mapped to `clearance=secret` and `program=apollo`. It can read
confidential apollo material. It cannot read topsecret or gemini material.

## Reading the revision

The revision counts changes to the policy graph that Plot holds. The platform
loads the whole entitlement policy into that graph on first use, then reads
policy every refresh_interval and commits only what changed. Decisions read
the current revision and never write to it, so the revision moves only when
policy changes, as step 7 shows. Two decisions with the same revision and
digest were read from the same graph. With --store the graph is saved to a
Keep log, and the revision continues across platform restarts.
