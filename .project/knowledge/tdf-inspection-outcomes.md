# Outcome Brief: Inspecting and Governing TDFs Without Decryption

Status: Draft outcome brief. This document defines a problem and how success
would be measured. It does not choose a design.
Date: 2026-12-24. TDF3 statements checked against this repository's SDK and
G4 measured on this branch the same day.

## 1. Outcome

People and systems can find, inventory, validate, and govern TDF-protected
objects at scale without holding a payload key, and without exposing sensitive
metadata to inspectors who are not cleared to see it.

The primary use case is inspection: observability, audit, and security
operations (SOC). Bulk and dynamic policy updates follow from it. An
administrator has to locate affected objects before changing their policy.

## 2. Actors and needs

| Actor | Needs to answer | Must not see |
|---|---|---|
| Observability pipeline | Is this a well-formed TDF? Which suites, key authorities, and policy type does it use? Is it intact? | Payload or key material |
| SOC analyst | Which objects use a compromised KAS key, a deprecated suite, or a flagged attribute? Which were accessed, and by whom? | Payload, and sensitive attribute values unless cleared |
| Auditor / compliance | Does the corpus match the required policy and retention rules? Can provenance be shown? | Payload |
| Policy administrator, bulk | Re-tag every object carrying attribute X, safely and within a bounded time | Payload |
| Policy administrator, dynamic | Change who may access one object, or a set smaller than an attribute, without rewriting it | Not applicable |

## 3. Use cases

Primary:

- **Corpus inventory.** List policy types, attributes, authorities, suites,
  and sizes across a store.
- **Validation.** Check structure, registry identifiers, and integrity before
  an object is accepted, routed, or archived.
- **Audit evidence.** Show that a given object existed with given metadata and
  has not been altered.
- **Security operations triage.** Find objects affected by an indicator.

Derived:

- **Crypto agility.** Find every object wrapped with RSA or another
  deprecated suite before a post-quantum migration.
- **Key rotation and compromise.** Find objects whose KAOs name a given
  authority or key; scope the impact.
- **Policy drift.** Find objects pinned to an old policy revision or a retired
  attribute.
- **Incident response.** Revoke or narrow access to an identified set of
  objects quickly.
- **Bulk re-tagging.** Apply a classification or program change across many
  objects.
- **Dynamic access change.** Change access through policy or attribute
  definitions without touching objects. The platform already does this at
  attribute granularity (see G3); the open need is narrower than an
  attribute.
- **Retention and legal hold.** Select objects by metadata and apply holds.
- **Routing and DLP.** Route or block objects at boundaries by label.

Out of scope: inspecting payload contents. Malware scanning and content
classification need plaintext, so they belong at an authorized decryption
point.

## 4. Gaps in current formats

Sources: Binary TDF draft 0.2 (`tdf-specifications`, frame version 2), the
Keep specification v0.1, and the Keep engine's ADR-0001. Statements about
ZIP-based TDF3 are checked against this repository's Go SDK at the
keep-container base, upstream commit dd44d5e5. They have not yet been checked
against the OpenTDF specification text, which may differ from the SDK.

### G1. Integrity cannot be checked without a key

- **TDF3.** Segment hashes and the root signature are both keyed. A GMAC
  segment hash is the AES-GCM tag, the last 16 bytes of that encrypted
  segment, which only the key can verify. The root signature is an HS256 HMAC
  over the concatenated segment hashes, keyed with the payload key (sdk
  tdf.go, validateRootSignature). Without the key, an inspector can compare
  each segment's trailing 16 bytes with the manifest's hash. That catches a
  truncated or reordered object, not an edited segment body.
- **TDF3 assertions.** An assertion can be signed RS256 with a producer key.
  The signature covers the concatenated segment hashes and the assertion's
  own hash (sdk tdf.go, assertion validation). A holder of the public key can
  verify that the producer signed the manifest's segment list. It does not
  cover ciphertext bodies, the policy, or the KAOs.
- **Binary TDF 0.2.** Authentication comes only from payload AEAD and KAO
  wrapping. Any holder of the object key can produce new valid ciphertext
  (§2, §11.2). A signature inside Protected Metadata cannot cover the whole
  object. Whole-object claims must be detached attestations that reference
  the object by hash (§11.2).
- **Keep.** BLAKE3 entry hashes are unkeyed. They detect corruption, not
  tampering (spec §11.5). On this branch the catalog hash rejects a
  one-character manifest edit that the ZIP reader accepts
  (Test_KeepContainer_Tamper, "unbound manifest field"); that is corruption
  detection, not tamper resistance. The Keep reader's VerifyPayload checks
  the whole payload against its catalog hash without a key. Over a
  1,000,000-object corpus it flagged all 100,000 objects with one flipped
  payload byte, with no false alarms; the ZIP reader flagged none, because
  ZIP has no unkeyed payload check (Test_CorpusAtScale).

Result: an inspector without a key cannot tell an intact object from a
modified one. Signed TDF3 assertions are a partial mechanism, not a
whole-object one. For audit and SOC use this is the largest gap.

### G2. Metadata visibility is all or nothing

Binary TDF Protected Metadata is readable by anyone who can read the object
(§5.1). An inline-attributes policy exposes attribute values (§5.2.3). The
KAOs expose which authorities can release the key.

- An inline policy shows too much. Attribute values such as programs or
  codewords can be sensitive in themselves.
- A remote-reference policy (§5.2.4) shows too little. The inspector sees
  only an identifier.

This is the case for per-field or tiered exposure: one class of fields
readable by every inspector, another readable only by cleared roles, and a
third released only by the KAS.

### G3. Policy changes require rewriting or re-encrypting

- **Binary TDF 0.2.** The Policy is carried in Object Key Recovery. Those
  bytes are part of `payload_context`, which is bound to the payload ciphertext
  (§5.1). Changing an inline policy therefore requires new payload ciphertext.
  Only a mutable `REMOTE_REFERENCE` can change effective policy without
  touching the object, and it gives up offline readability.
- **TDF3.** The policy lives in the manifest, outside the payload, so the
  payload ciphertext is never re-encrypted. Each KAO's policy binding is
  HMAC-SHA256 over the base64 policy, keyed on that KAO's key split (sdk
  tdf.go, createPolicyBinding); with one KAS the split is the data key.
  Changing an object's policy therefore needs every split, a KAS unwrap per
  KAO, new bindings, and a rewritten manifest. The manifest sits at the end
  of the container, so updating it rewrites or appends to the file.
- **TDF3 already separates access from objects at attribute granularity.**
  A policy names attribute value FQNs. What they grant lives in the platform,
  in attribute definitions and subject mappings, and is evaluated at each
  rewrap; on this branch the Plot relationship engine answers it. Changing a
  mapping changes who may read every object carrying that value, with no
  object touched. The capability demo (test/keep-plot-demo) shows it:
  deleting a mapping denies a file and restoring it grants it again, at new
  policy revisions, with the file unchanged. Only per-object changes need a
  rewrite: re-tagging, or narrowing one object below what its attributes
  grant.

### G4. Inspection costs dependent round trips, not bytes

A ZIP-based TDF stores its manifest last and its central directory at the
end. The reader seeks to the end-of-central-directory record (sdk
internal/zipstream/reader.go, NewReader), then the central directory, then
the manifest. With a seekable source, such as a file or object-storage range
requests, bytes read do not depend on payload size. Measured on this branch
(sdk Test_InspectionCost, 4 KiB to 64 MiB payloads; details in
benchmarks/2026-12-24-inspection-cost.md):

| Container | Bytes read | Read runs |
|---|---|---|
| ZIP | manifest + 202 B | 7 |
| Keep (current writer) | manifest + 324 B | 5 |

Each run approximates one range request, and each run's offset depends on
the previous one, so the cost across a corpus is round-trip latency per
object. The manifest itself grows with the segment count, one hash per
segment. Only a non-seekable stream has to be read to the end. That is so
for both containers, because both put the manifest after the payload.

## 5. What Keep provides today and what it lacks

| Need | Keep today | Keep lacks |
|---|---|---|
| Read only the inspectable part of an object | Per-entry range reads and a sparse index. This branch's writer still puts the manifest last; manifest-first exists only in the Keep design | A TDF profile that defines which entries hold what, and a manifest-first layout that removes the tail reads |
| Bulk policy updates without touching payloads | Incremental archives: small overlays that reference an unchanged base (spec §10) | Authenticated base references (M7) and a TDF policy-update model |
| Metadata visibility tiers | Multiple entries; catalog and entry extra fields | Per-entry encryption (spec §11.6) and an authenticated catalog (spec §11.5, M7) |
| Integrity checks without a key | Unkeyed BLAKE3 content hashes; the reader checks the manifest on every read and the whole payload on request (VerifyPayload) | A producer-signed commitment over those hashes |

This branch has a Go Keep TDF reader and writer (sdk/internal/keepstream).
It is the default container for CreateTDF and the chunked and experimental
writers (ADR-0001, ADR-0004), with ZIP as an opt-out. It stores the payload
and then the manifest as two entries, verified by unkeyed BLAKE3 catalog
hashes. It defines no TDF profile beyond that: no extra fields, no
per-entry encryption, no signed commitment. The extra-field IDs
0x5444–0x5449 in the Keep `OPENTDF_ENHANCEMENT.md` Appendix A are proposals
only. These capabilities must
hold in the TDF format itself. Keep can make them cheaper, but it must not be
the only place they exist (Keep engine ADR-0001 and its stack integration boundary rules).

## 6. Questions for the upstream format

1. Should Binary TDF define a standard commitment that can be checked without
   a key, such as a producer-signed digest of the exact ciphertext bytes?
   Today such commitments depend on detached, deployment-specific attestations.
   TDF3's RS256 assertions already sign the segment hash list. Should that be
   extended to cover ciphertext bytes, policy, and KAOs, or replaced by a
   dedicated commitment?
2. Should a policy revision be separable from the payload binding? A mutable
   remote reference supports dynamic change but cannot be read offline. An
   inline policy can be read offline but cannot change without re-encryption.
3. Should Protected Metadata have visibility tiers: readable by all, readable
   by cleared inspectors, and released by the KAS? Any tiering must keep
   whole-object binding. A withheld field must stay verifiable, for example
   through salted per-field digests.

## 7. Success measures

| Measure | Target |
|---|---|
| Inspections that need a payload key | 0 |
| Bytes read per inspection | Constant; independent of payload size. Met today with seekable sources, ZIP and Keep (G4) |
| Dependent read round trips per inspection | Fewer than today's 7 (ZIP) and 5 (Keep); 1 is the floor |
| Time to answer "which objects are affected by key or attribute X" across N objects | To be set per deployment; recorded against corpus size. Measured on local disk: 1,000,000 objects inventoried in 21 s (Keep) or 24 s (ZIP) with 32 workers, then each query under 0.1 s (benchmarks, load and corpus at scale, 2026-12-24) |
| Cost of a bulk policy update | Proportional to metadata size; no payload re-encryption |
| Sensitive attribute values shown to uncleared inspectors | 0 |
| Tampering detectable without a key | Yes. Today, as far as this review found: no. Corruption is detectable without a key in Keep; it is not in ZIP. |

## 8. Risks any solution must address

- Field counts, sizes, and KAO lists can leak information even when values
  are hidden.
- Unsalted digests of low-entropy fields can be confirmed by guessing.
- A reader can be downgraded if withheld or stripped fields are treated as
  absent. Commitments must be mandatory where they are declared.
- Inspection metadata is untrusted until verified (Keep engine ADR-0001).
- Mutable policy references move trust to the policy service. Its
  availability and revision semantics become part of the security boundary.

## 9. Open items

- Name the customers or programs behind the SOC, audit, and bulk-update use
  cases, and record a baseline measure for each.
- Verify the TDF3 statements in §4 against the OpenTDF specification text.
  They are checked against this repository's SDK only.
- Decide which §6 questions to raise with the Binary TDF authors.
- Write a Keep ADR only after a use case has a named party and a measure.
  Per-field exposure is one candidate design among several.
