# Performance: original code vs. replaced code (2026-12-24)

These results compare the original code at dd44d5e5 (upstream main, ZIP
container, in-process entitlement) with keep-container after ADR-0001 to
ADR-0004 (Keep container, entitlement from Plot relationship paths).

Each case ran 6 times and was summarized with benchstat. A ~ means the
difference is not significant at p < 0.05.

Environment: Apple M5 Pro (18 cores), darwin/arm64, Go 1.27.5, and the
a release build of plot-relations (Plot b7091db8, the same code
service/plot-relations now builds).

## How to reproduce

The benchmarks live in sdk/tdf_container_bench_test.go and
service/internal/access/v2/relations_bench_test.go. To get the baseline,
copy them onto dd44d5e5 with only the ZIP or in-process variant. The
fixtures newChunkedFakeKAS, newChunkedTestSDK and getTokenSource must take
testing.TB.

    go test -run '^$' -bench 'BenchmarkTDF|BenchmarkChunkedWrite' -benchmem -count=6 ./sdk
    PLOT_RELATIONS_BIN=.../plot-relations \
      go test -run '^$' -bench BenchmarkPDP -benchmem -count=6 ./service/internal/access/v2

## Container: original ZIP vs. Keep (the new default)

Throughput is single-threaded and uses each writer's default segment size:
2 MiB for ZIP, 1 MiB − 28 bytes for Keep.

| Case | Original (ZIP) | Keep | Change |
|---|---|---|---|
| CreateTDF 4 KiB | 36.3 µs | 38.2 µs | +5% |
| CreateTDF 1 MiB | 2.71 GiB/s | 1.52 GiB/s | −44% |
| CreateTDF 16 MiB | 3.53 GiB/s | 1.69 GiB/s | −52% |
| CreateTDF 64 MiB | 3.65 GiB/s | 1.78 GiB/s | −51% |
| Chunked writer 4 KiB | 37.5 µs | 38.4 µs | ~ |
| Chunked writer 64 MiB | 4.05 GiB/s | 1.94 GiB/s | −52% |
| Decrypt with KAS rewrap, 4 KiB to 64 MiB | 42–51 ms | 39–50 ms | ~ (rewrap dominates) |
| Payload decrypt, key unwrapped, 16 MiB | 4.16 GiB/s | 3.41 GiB/s | −18% |
| Payload decrypt, key unwrapped, 64 MiB | 4.17 GiB/s | 3.78 GiB/s | −9% |
| Random 4 KiB ReadAt in 64 MiB | 352 µs | 205 µs | −42% (faster) |
| Source bytes read per 4 KiB ReadAt | 2.00 MiB | 1.00 MiB | −50% |
| Size, 4 KiB plaintext | 5.53 KiB | 5.64 KiB | +2% (+111 B) |
| Size, 1 MiB plaintext and larger | — | — | +0.01–0.02% |
| Decrypt memory, 64 MiB | 130 MiB/op | 194 MiB/op | +49% |

The ZIP path still in keep-container (the opt-out) matches the original at
every size. Its differences are either not significant or 7% faster at 1 MiB.

On write, the CPU profile of Keep's chunked writer at 64 MiB shows:

- BLAKE3 tree hashing: 40% of CPU (lukechampine.com/blake3, NEON).
- AES-GCM: 13%.
- CRC-32: 15%. Keep's frame prefix carries the CRC, so the writer cannot
  skip it.

The BLAKE3 tree hash is the reason Keep writes at about half of ZIP's speed.

Random access is faster because of the smaller default segment, not the
container framing: each read decrypts one 1 MiB segment instead of one
2 MiB segment.

## Authorization: original in-process vs. Plot relationship paths

The policy has 12 definitions (4 each of hierarchy, anyOf and allOf), 10
values each, and one subject mapping per value. Every engine produced the
same decisions (1/1 and 10/20 entitled). Run-to-run noise on this machine
was ±15–40%.

| Case | Original | In-process now | Reference engine (in memory) | Plot sidecar |
|---|---|---|---|---|
| GetDecision, 1 resource | 22 µs | 12 µs | 114 µs | 400 µs |
| GetDecision, 20 resources | 112 µs | 174 µs | 574 µs | 1.10 ms |
| JIT: build PDP + decide on 20 | 160 µs | 139 µs | 621 µs | 1.07 ms |
| GetEntitlements | 45 µs | 39 µs | 1.23 ms | 1.35 ms |
| GetEntitlements, comprehensive | 42 µs | 60 µs | 866 µs | 1.68 ms |
| allocs/op, decide 20 | 2,661 | 2,661 | 6,519 | 4,571 |

- **In-process today:** the in-process path, used when relationship_engine
  is unset, allocates exactly as much as the original. Its timing
  differences are noise.
- **Plot decisions:** a decision through Plot costs about 0.4–1.1 ms. Each
  decision re-syncs the namespace projection and makes one reach round trip
  per namespace over stdio JSON. The reference engine runs the same Go
  projection without the process boundary. Most of the extra cost is
  projection and sync, not graph search.
- **Plot listings:** a listing makes one reach query per grant edge type
  (ADR-0003). It costs about 30× the in-process listing.

## Possible optimizations (not done)

- Skip re-syncing scopes whose fingerprint the sidecar already holds; keep
  the fingerprints per client.
- Hash Keep segments concurrently. The BLAKE3 tree is independent per
  segment, so CreateTDF could pipeline hashing with encryption.
- Let Keep's entryReader skip earlier frame prefixes when seeking.
