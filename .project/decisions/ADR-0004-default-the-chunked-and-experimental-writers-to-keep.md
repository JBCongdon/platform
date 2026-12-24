<!-- This file was created by Rutter. Human edits are welcome. -->

# ADR-0004: Default the chunked and experimental writers to Keep

Status: Accepted

## Context

ADR-0001 made Keep the CreateTDF default. Two writers still produced ZIP by
default: sdk.NewChunkedWriter and the experimental tdf.Writer that wraps it.
Both documented variable-length segments and sparse index sets.

A Keep payload is hashed with an order-independent BLAKE3 tree. Each
segment's subtree starts at index times the segment size, so Keep needs one
fixed segment size, encrypted to a power of two of at most 1 MiB. The
indices must run from 0 with no gaps, and every segment but the last must be
full. ZIP has none of these limits.

## Options

- Option A: make Keep the default for both writers with a fixed segment
  size. Keep ZIP as an explicit opt-out for callers that need variable sizes
  or sparse indices.
- Option B: keep ZIP as the default for the chunked writers and offer Keep
  only as an opt-in. That leaves ZIP as the default writer behind both
  streaming APIs.

## Decision

Option A.

- sdk.NewChunkedWriter writes Keep unless an option chooses otherwise. Its
  segment size is CreateTDF's 2 MiB default fitted to Keep, which is 1 MiB
  minus 28 bytes. WithChunkedKeepContainer sets another valid size, and
  WithChunkedZipContainer restores ZIP.
- tdf.NewWriter follows the same default. WithKeepSegmentSize and
  WithZipContainer pass through to the matching options, and
  DefaultKeepSegmentSize names the default size.
- Every writer rejects a segment larger than the segment size with
  ErrChunkedSegmentTooLarge. On Keep, WriteSegment also fails with
  ErrSegmentGeometry for a short segment below a higher written index, or
  for any segment above a short one. Only gaps wait until Finalize.
- Reading ZIP TDFs is unchanged.

## Consequences

- Breaking change for callers of either writer that write segments of
  differing sizes or sparse indices. They must add the ZIP option. Both APIs
  are marked experimental.
- The tests that exercise ZIP-only behavior pin ZIP explicitly. Separate
  tests cover the Keep defaults, early geometry rejection and release of a
  failed reservation.
- Keep's 1 MiB segment limit is below S3's 5 MiB minimum multipart part
  size. Callers who upload one segment per part must batch several segments
  into each part.
- Keep's reader indexes frames in order from the start of the payload, so
  reading a segment first reads the 28-byte prefix of each earlier frame,
  but no earlier ciphertext.

## Rollback

Pass WithChunkedZipContainer or WithZipContainer. To restore ZIP as the
default, preset zipArchiveWriterFactory in NewChunkedWriter again and drop
the Keep branch that follows the options.
