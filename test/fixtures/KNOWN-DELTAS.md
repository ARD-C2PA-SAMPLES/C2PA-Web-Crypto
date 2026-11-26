# Known deltas vs the WASM oracle

Tracked, intentional differences between `@nettrek/c2pa-web-crypto` and the
`@contentauth/c2pa-web` (c2pa-rs) oracle, plus documented verification-surface limitations.
Everything not listed here is held to exact parity by the unit tests. This file is the
self-contained record (it does not rely on git history, which is squashed).

The reference is **`@contentauth/c2pa-web` 0.17.2 (c2pa-rs 0.92.2)**, captured with the C2PA trust
list as `tsaTrust` in every mode (see PARITY.md).

## Intentional ManifestStore-mapping parity rules (reproduced c2pa-rs behavior)

- `c2pa.ingredient.*` → `manifest.ingredients`; `c2pa.thumbnail.claim*` → `manifest.thumbnail`
  (ResourceRef); `c2pa.thumbnail.ingredient*` → the owning ingredient's `thumbnail`.
- `c2pa.actions` (v1) reported under the current label `c2pa.actions.v2`.
- `__N` duplicate-instance suffix split into a base label + `instance`.
- null-valued CBOR map fields dropped (serde `skip_serializing_if = none`).
- raw `uuid`/binary assertions (e.g. `sony.original.signature`) not surfaced in the friendly report.
- the plain `c2pa.hash.data` hard binding omitted from the report (`.part`/`multi-asset`/`.bmff` kept).
- assertion `data` is compared order-independently (c2pa-rs round-trips third-party actions through
  its typed structs and reorders keys; the field set matches).
- byte strings in generic assertion `data` are reported as `"b64'<base64>'"` strings (c2pa-rs ≥ 0.92);
  typed hashed URIs (the CAWG `signer_payload`, ICA `c2paAsset`) keep `number[]`.
- a `cawg.x509.cose` identity reports a claim-style `signature_info` (`alg`, `issuer`, `common_name`,
  `cert_serial_number`, `time`); without its own timestamp it inherits the claim's signing time.
- an ICA identity reports the credential summary plus the subject's `c2paAsset`.

## Spec deviations / parity calls in force

- **TSA (RFC 3161) sig-alg PKCS1-v1_5 accepted (§13.2 / §14.5.1.1) — spec-defect interpretation, not a
  break.** We accept RSASSA-PKCS1-v1_5 (incl. the bare `rsaEncryption` OID + separate SHA-2
  digestAlgorithm, the RFC 3370/5652 CMS encoding) for a TSA token's SignerInfo signature.
  Reconciled against the spec text (not just parity):
  - §13.2.1's allowed list (ES/PS/Ed only, no PKCS1-v1_5) is written in **COSE** identifiers and
    §13.2 scopes it to the **claim signature** (ll. 2142–2150). A TimeStampToken is **CMS/PKCS#7**,
    not COSE — the list is a category mismatch for it.
  - §14.5.1.1 **explicitly allows** `sha256/384/512WithRSAEncryption` (PKCS#1 v1.5) as certificate
    signatureAlgorithms (ll. 2413–2423) and **scopes the profile to time-stamp-signing certs**
    (ll. 2469, 2481). So the C2PA PKI deliberately contemplates PKCS#1 v1.5 in the TSA world.
  - The only text tying the TSA token signature to §13.2 is §15.8.2 l. 3394 — an over-broad
    cross-reference; §10.3.2.5.3 constrains only the messageImprint **hash** (§13.1), not the TSA
    signature scheme.
  - The c2pa-rs reference validator (`validate_timestamp_sig` → `validator_for_sig_and_hash_algs`)
    maps both `sha256WithRSAEncryption` and `rsaEncryption`(+SHA-2) to `RsaLegacyValidator`
    (PKCS#1 v1.5) with **no §13.2 gate** on the TSA path.
  - Every ARD active-manifest TSA (`rsaEncryption`) + c2pa5 / firefly_meta / cloudfront /
    conformance-truepic (PKCS1-v1_5) sign this way — standard RFC 3161 behavior. Enforcing §15.8.2
    literally would reject nearly all real TSAs. → accept; do not gate.
- **`c2pa.hash.collection.data` in the hard-binding set (§15.10.1.2 / §11.2.2).** c2pa-rs omits it
  (a c2pa-rs gap); we follow the spec. Spec over parity; oracle-neutral (no fixture uses it).
- **v1 `c2pa.hash.bmff` (unversioned) is NOT a hard binding (§18.6.1, l.5246).** The spec says a
  validator "shall ignore any c2pa.hash.bmff assertions", and §15.10.1.2 lists only `.v2`/`.v3`. So a
  manifest whose sole binding is the unversioned label fails `claim.hardBindings.missing`
  (fail-closed) rather than counting a binding the Merkle/standalone path never verifies. No fixture
  uses it.
- **BMFF `exact:false` flags matching mirrors c2pa-rs, not the spec's literal direction (§18.6.2,
  l.5278).** The spec matches iff `box_flags AND desired == desired` (box has *at least* the desired
  bits). c2pa-rs (`bmff_io.rs`) matches iff `box ⊆ desired` — the opposite direction — and we mirror
  c2pa-rs so real assets signed with c2pa-rs semantics verify. Interop, not soundness: exclusions
  live in the *signed* assertion, and the producer can satisfy either rule by setting the box flags.
- **Non-BMFF active hard binding reported non-matching (§15.5.5).** A `c2pa.hash.boxes`/`data`/
  `collection.data` active binding this fragmented-BMFF reader cannot verify is reported
  non-matching (safe direction) rather than silently Valid. No product stream has such a binding.
- **`original` + `update` manifest boxes (Annex A.5.3).** c2pa-rs merges the update store into the
  original; we throw `C2paBoxError` (`kind: 'unsupported'`), so the bridge falls back to WASM.

## Shared-with-reference conformance gaps — decision: MATCH c2pa-rs (2026-07-20)

Each of these was raised by the pre-publish audit as a spec-vs-reference gap. Per the project rule
(spec outranks parity except where a settled call is recorded here), the explicit decision is to
**match the c2pa-rs reference** rather than lead it — each is fail-closed or non-exploitable in the
C2PA context, and leading would risk false-rejects or oracle-parity regressions with no product
benefit. Recorded so they are not re-flagged.

- **COSE `crit` header not processed (RFC 9052 §3.1 / COSE-3).** Neither this reader nor c2pa-rs
  rejects an unrecognized critical COSE header. Non-exploitable: the protected header (incl. any
  `crit`) is covered by the claim signature, so a `crit` entry cannot be injected without breaking
  it. Leading (enumerating understood labels + rejecting) risks false-rejecting producers that emit
  a benign `crit`. Match; no fixture carries a `crit` header.
- **Trust-anchor own validity/expiry not checked (RFC 5280 §6.1 / X509-3).** Every CA certificate
  between leaf and anchor is checked at the gated reference time (`claimSignature.outsideValidity`),
  but the anchor itself is not — an expired C2PA root would keep validating. c2pa-rs iterates
  `full_chain` excluding the external anchor (same behavior). Match; anchor validity is a
  trust-list-maintenance concern.
- **Critical `nameConstraints`/`policyConstraints` accepted, not processed (RFC 5280 §6.1.4 /
  X509-4).** These OIDs are in the recognized-extension set, so a *critical* instance does not trip
  `unhandledCriticalExt`, but the constraints are not actually enforced. Mirrors c2pa-rs
  (`certificate_profile.rs` matches the arms and does nothing). Full nameConstraints processing is a
  large addition with no bearing on the C2PA trust list (not name-constrained in practice). Match.
- **SHA-1 accepted for OCSP `CertID` issuer hashes (RFC 6960 / TS-3).** RFC 6960 CertID commonly uses
  SHA-1 by design (a name/key identifier, not a security digest) and c2pa-rs accepts it; a collision
  still needs a validly-signed response from an authorized responder. Match. (A SHA-1 timestamp
  messageImprint is ignored as untrusted, as in c2pa-rs ≥ 0.92, #2830.)
- **Merkle `location` sequence continuity across fragments not enforced (§15.12.2 / BMFF-3).**
  Per-fragment verification checks only that `location` is an in-range integer; it does not track
  that a rendition's fragments arrive as a contiguous 0,1,2,… sequence, so a fragment reorder/replay
  within a signed set is not caught. c2pa-rs `verify_stream_segment` is likewise stateless; its
  sequence check (#2702) only covers whole-file paths, which this reader does not support (see
  "monolithic Merkle" below). Documented as a streaming-integrity limitation.
- **Truncated trailing `mdat` (BMFF-5).** A final `mdat` whose declared size overruns EOF is handled
  by breaking box parsing (its bytes still land in the hash tail but without a V2 offset marker),
  whereas c2pa-rs clamps it to a parsed+marked box. Fail-closed (malformed input → hash mismatch);
  affects only corrupt assets. Accept the fail-closed mismatch.

## Deferred (not yet implemented)

- **COSE-4 Ed25519 runtime feature-detection.** The Ed25519 COSE alg and the cert/OCSP signature arm
  are wired, but where `crypto.subtle` lacks Ed25519 the failure surfaces as a generic signature
  mismatch rather than a distinct `algorithm.unsupported`. Fail-closed (false-reject only); no
  fixture uses Ed25519. Distinct-code surfacing deferred.
- **STATE-2 CAWG binding/diagnostic codes gating.** The `cawg.identity.*` binding/diagnostic codes
  are reported but do not set `hardFail` (non-gating); c2pa-rs tolerates CAWG X.509 identity failure
  codes in `validation_state` (`is_tolerated_manifest_failure_code`). No fixture carries a broken
  identity binding, so the code set itself is unverified against the oracle.
- **Online OCSP query (§15.9.2).** The stapled/offline OCSP check (§15.9.1) is implemented
  (`src/x509/verifyOcsp.ts`; a stapled `revoked` for the active signer → Invalid). The **online**
  query is not performed — it is spec-optional and privacy-sensitive (RFC 6960 online lookup "can
  reveal … the identity of the asset being validated"); a per-validation network fetch is a product
  decision. Absent revocation info is treated as not revoked (§15.9). Offline revocation only fires
  when a **trusted** time-stamp supplies the attested time (§15.9.1 precondition).
- **CAWG ICA credential signature (CAWG Identity §7–§8).** The `cawg.identity_claims_aggregation` (ICA) COSE
  signature is **not** cryptographically verified (needs issuer-key / `did:jwk` resolution); its
  summary is surfaced without signature verification. The x509.cose form IS verified (its signature
  is required — an unverifiable x509.cose identity withholds its summary). No fixture exercises a
  tampered ICA credential.
- **CAWG §7.1 completeness.** The `expected_partial_claim` / `expected_claim_generator` /
  `expected_countersigners` guards are not validated; `cawg.identity.hard_binding_incorrect` is not
  emitted; only the primary `cawg.identity` instance is validated; CAWG X.509 identity *expiry*
  (`cawg.x509.signature.outside_validity`) is not evaluated.
- **Icons in databoxes.** Action/template/softwareAgent icons are resolved against claim assertions
  (hash compared); an icon URI into `c2pa.databoxes` is accepted unresolved (no databox parsing).
- **Verification-surface conformance gaps (see STATUS.md "Documented known limitations").** The
  redaction claim-signature-hash method (§15.11.3.3.1), manifest-type semantic validators
  (§15.10.1–.3 / §15.11.3), time-stamp/certificate-status *assertion* fallbacks (§15.8.1.2 / §15.9),
  compressed manifest stores (§15.5), monolithic Merkle (§15.12.2.1) and multi-asset fallback
  (§18.9), and TSA/OCSP-responder profile+key-size enforcement beyond the active leaf. Each is
  fail-closed or non-exploitable (byte tampering is still caught by the hashed-URI / hard-binding
  checks).
- **v2 `validation_results` (§14).** The SUCCESS/informational codes (`claimSignature.validated`,
  `assertion.hashedURI.match`, `cawg.x509.credential.trusted`, `timeStamp.*`, …) and `specVersion`
  are not emitted. The flat `validation_status` matches the oracle exactly for all 11 streams in all
  three modes (trust off, trust on, trust + CAWG trust). The v2 arrays are not consumed by the
  bridge/player.

## Captured-oracle deltas

- **audio-good.m4a (standalone, trust-off).** Conformant, but its signer (Pixel Recorder / Google)
  is expired vs *now* and the conformance tests configure no `tsaTrust`, so the timestamp is not
  honored → Invalid. No local oracle; the conformance test asserts only that the m4a parses + the
  signer is extracted, not the state.
- **video-good.mp4 (standalone, trust-off)** — same mechanism: its Google LLC signer (claim signed
  2025-09-19) has since lapsed, so the fixture is Invalid on `signingCredential.expired` alone. The
  conformance test asserts the parse plus the *absence* of any non-credential code rather than a
  state that flips with the calendar.

## Coverage note

Coverage spans both standard versions (v1.4 Truepic video, v2.2 video + audio) via the official
`c2pa-org/public-testfiles` conformance assets (`test/fixtures/conformance/`,
`test/unit/conformance.test.ts`) in addition to the captured-oracle HLS streams. Rules without a
fixture (actions, BMFF box layout, key usage, intermediate validity, ingredient attestations) carry
synthetic regressions; `test/fixtures/upstream/` holds the c2pa-rs certificates they reuse.
