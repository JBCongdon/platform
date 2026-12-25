# Inspection cost without a key (2026-12-24)

Test: sdk/tdf_inspection_test.go (Test_InspectionCost).

What an inspector holding no key does: detect the container, open it, and
read the manifest, as LoadTDF does before any key is requested. The source is
an in-memory io.ReadSeeker wrapped to count bytes read and contiguous read
runs. A run approximates one range request against object storage. Payloads
are written by CreateTDF with each container's default segment size.

| Container | Payload | Object | Manifest | Bytes read | Read runs |
|---|---|---|---|---|---|
| ZIP | 4 KiB | 5,667 B | 1,305 B | 1,507 B | 7 |
| ZIP | 1 MiB | 1,050,153 B | 1,311 B | 1,513 B | 7 |
| ZIP | 16 MiB | 16,779,612 B | 1,934 B | 2,136 B | 7 |
| ZIP | 64 MiB | 67,114,068 B | 4,070 B | 4,272 B | 7 |
| Keep | 4 KiB | 5,778 B | 1,306 B | 1,630 B | 5 |
| Keep | 1 MiB | 1,050,399 B | 1,391 B | 1,715 B | 5 |
| Keep | 16 MiB | 16,781,216 B | 2,728 B | 3,052 B | 5 |
| Keep | 64 MiB | 67,119,826 B | 7,002 B | 7,326 B | 5 |

Findings:

- With a seekable source, neither container reads to the end of the object.
  Bytes read are the manifest plus a fixed 202 B (ZIP) or 324 B (Keep). The
  run count is fixed: 7 for ZIP, 5 for Keep, including the leading magic read
  that detects the container.
- The manifest itself grows with the segment count, because it lists one
  hash per segment. Keep's default segment size is smaller than ZIP's, so its
  manifest is larger for the same payload.
- Both containers put the manifest last, behind the payload, and need the
  tail of the object. Neither helps a non-seekable stream, which must be read
  to the end in both cases.
- Runs are dependent: each read's offset comes from the previous one, so on
  object storage the cost is round-trip latency, not bandwidth.

The test fails if bytes read beyond the manifest, or the run count, change
with payload size.
