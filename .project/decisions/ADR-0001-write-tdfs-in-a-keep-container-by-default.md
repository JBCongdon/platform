<!-- This file was created by Rutter. Human edits are welcome. -->

# ADR-0001: Write TDFs in a Keep container by default

Status: Accepted

## Context

The Go SDK wrapped every TDF in a streaming ZIP (`sdk/internal/zipstream`):
the payload entry followed by the manifest entry, with Zip64 chosen by input size.
The objective is to replace that wrapper with Keep (the Rutter monorepo Keep engine,
spec v0.1), whose catalog records a BLAKE3 hash per entry. TDF writing is
streaming, out-of-order and concurrent. Segments arrive in any order through
`ChunkedWriter.WriteSegment`, and the bytes are emitted to the caller
immediately. The archive therefore cannot buffer the payload or seek back.

## Drivers

- The container must remain streamable: constant memory, with no seek-back.
- The output must be verifiable by the reference Rust `keep verify`/`extract`.
- The SDK's retry contract (`zipstream.Error.Mutated`) and the chunked
  writer's injection seams must keep working.
- Existing ZIP TDFs must stay readable.

## Roles (DACI)

- Driver: agent:pi
- Approver: human:joel.congdon
- Contributors: none
- Informed: OpenTDF SDK consumers of this fork

## Options

- **Option A: buffer the payload and write a non-streaming Keep archive.**
  This breaks the streaming and chunked-writer contracts.
- **Option B: a streaming Keep profile.** The header defers layout to the
  footer (Rutter ADR-0283). Each encrypted segment becomes one sealed stored
  frame with a fixed 28-byte prefix, and the whole-payload BLAKE3 hash is
  assembled from per-segment subtree nodes at Finalize.
- **Option C: keep ZIP and attach a Keep sidecar.** This does not replace the
  wrapper.

## Decision

Option B, with Keep as the CreateTDF default.

- **Container package:** `sdk/internal/keepstream` writes and reads the
  profile.
- **Segment geometry:**
  - Encrypted segments (nonce + ciphertext + tag) must be a power-of-two KiB
    of at most 1 MiB, so BLAKE3 subtrees combine order-independently.
  - CreateTDF rounds the requested plaintext segment size down to fit: the
    2 MiB default becomes 1 MiB − 28, and 16 KiB becomes 32 KiB − 28.
  - The manifest records the sizes actually used.
- **Segment content:** archive writers that need segment bytes implement
  `WriteSegmentContent(ctx, index, crc, parts...)`. The chunked writer passes
  the nonce and ciphertext without copying.
- **Contiguity:** segments must be contiguous from 0 and full except the last.
  Violations surface at Finalize as unmutated, retryable errors.
- **Manifest:** `payload.protocol` is `"keep"` and `payload.url` stays
  `0.payload`. The manifest entry's BLAKE3 hash is verified on read; the
  payload hash is left to TDF segment integrity (Keep ADR-0001).
- **Selecting a container:**
  - ZIP remains available per call (`WithContainer(TDFContainerZIP)`) or per
    SDK (`WithDefaultTDFContainer`).
  - The public chunked writer originally stayed ZIP unless
    `WithChunkedKeepContainer` was given; ADR-0004 later made it Keep by
    default.
- **Reading:** detects the container from its magic.

## Consequences

- **Positive:**
  - Each entry carries an integrity hash, and the reference Rust tool
    verifies the archives.
  - The archive is ~110 bytes smaller than ZIP for small TDFs.
  - There is no Zip64 mode switch.
- **Negative:**
  - TDFs written with the default are unreadable by SDKs without Keep
    support (JS, Java, older Go).
  - Segment sizes are constrained to powers of two.
  - Sparse or gapped chunked segment sets are rejected under Keep.

## Rollback

Set `WithDefaultTDFContainer(TDFContainerZIP)`, or change the zero value of
`TDFContainer` back to ZIP. Readers keep accepting both containers, so TDFs
already written as Keep stay readable.
