# Known deltas vs the WASM oracle

Tracked, intentional differences between `@nettrek/c2pa-web-crypto` and the
`@contentauth/c2pa-web` (c2pa-rs) oracle, plus documented verification-surface limitations.
Everything not listed here is held to exact parity by the unit tests. This file is the
self-contained record (it does not rely on git history, which is squashed).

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
  (Contrast the SHA-1-messageImprint case, where we are instead *stricter* than c2pa-rs per §13.1.)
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
- **Trust-anchor own validity/expiry not checked (RFC 5280 §6.1 / X509-3).** Chain-cert validity is
  checked at the gated reference time, but the anchor reached via `anchorsBySubject` is not — an
  expired C2PA root would keep validating. c2pa-rs iterates `full_chain` excluding the external
  anchor (same behavior). Leading (enforcing `valid(anchor)`) could flip Trusted→Valid on oracle
  streams if a bundled root aged out. Match; anchor validity is a trust-list-maintenance concern.
- **Critical `nameConstraints`/`policyConstraints` accepted, not processed (RFC 5280 §6.1.4 /
  X509-4).** These OIDs are in the recognized-extension set, so a *critical* instance does not trip
  `unhandledCriticalExt`, but the constraints are not actually enforced. Mirrors c2pa-rs
  (`certificate_profile.rs` matches the arms and does nothing). Full nameConstraints processing is a
  large addition with no bearing on the C2PA trust list (not name-constrained in practice). Match.
- **Anchors not partitioned by EKU purpose (§14.5.1.2 / X509-7).** One flat anchor set + one flat
  allowed-EKU set: a timestamp-only anchor could in principle validate a claim-signing leaf. Matches
  c2pa-rs's single `additional_ekus` model; low exploitability since the C2PA list is not
  purpose-partitioned. Match; revisit if the trust list ever distinguishes purposes.
- **SHA-1 accepted for OCSP `CertID` issuer hashes (RFC 6960 / TS-3).** RFC 6960 CertID commonly uses
  SHA-1 by design (a name/key identifier, not a security digest) and c2pa-rs accepts it; a collision
  still needs a validly-signed response from an authorized responder. Match. (Contrast the timestamp
  messageImprint, where SHA-1 IS rejected per §13.1 — stricter than c2pa-rs, deliberately.)
- **Merkle `location` sequence continuity not enforced (§15.12.2 / BMFF-3).** Per-fragment
  verification checks only `location < count`; it does not track that a rendition's fragments arrive
  as a contiguous 0,1,2,… sequence, so a fragment reorder/replay within a signed set is not caught.
  c2pa-rs `verify_stream_segment` is likewise stateless (only `location < count`); enforcing order
  needs per-rendition expected-`location` state threaded from the caller, which the per-fragment
  reader API does not carry. Match the reference; documented as a streaming-integrity limitation.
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
  are reported but do not set `hardFail` (non-gating), per the comment in `verify.ts` asserting this
  is intentional fork parity (CAWG identity validation runs on a separate status tracker in c2pa-rs).
  Whether these should gate the top-level `validation_state` needs empirical confirmation against a
  freshly captured WASM oracle (requires the fork build; see STATUS.md "Oracle re-capture"). Behavior
  left as-is (fork-parity) pending that check — do not change gating without the oracle result.

- **Online OCSP query (§15.9.2).** The stapled/offline OCSP check (§15.9.1) is implemented
  (`src/x509/verifyOcsp.ts`; a stapled `revoked` for the active signer → Invalid). The **online**
  query is not performed — it is spec-optional and privacy-sensitive (RFC 6960 online lookup "can
  reveal … the identity of the asset being validated"); a per-validation network fetch is a product
  decision. Absent revocation info is treated as not revoked (§15.9). Note: offline revocation only
  fires when a **trusted** time-stamp supplies the attested time (§15.9.1 precondition), so under a
  trust-off config (no anchored TSA) it is effectively inert; under trust-on it is active.
- **CAWG ICA credential signature (CAWG Identity §7–§8).** The `cawg.identity_claims_aggregation` (ICA) COSE
  signature is **not** cryptographically verified (needs issuer-key / `did:jwk` resolution); its
  summary is surfaced without signature verification. The x509.cose form IS verified (its signature
  is required — an unverifiable x509.cose identity withholds its summary). No fixture exercises a
  tampered ICA credential.
- **CAWG §7.1 completeness (shared with the c2pa-rs fork).** The `expected_partial_claim` /
  `expected_claim_generator` / `expected_countersigners` guards are not validated;
  `cawg.identity.hard_binding_incorrect` (referencing the wrong-but-present hard binding) is not
  emitted (any `c2pa.hash.*` reference satisfies the hard-binding check); and only the primary
  `cawg.identity` instance is validated — additional `cawg.identity__N` instances are surfaced
  without signature verification (all non-gating; an unreferenced extra instance still trips
  `assertion.undeclared`).
- **Verification-surface conformance gaps (see STATUS.md "Documented known limitations").** Update-
  manifest-as-active content binding (§15.12), the redaction claim-signature-hash method
  (§15.11.3.3.1), assertion-specific + manifest-type semantic validators (§15.10.1–.3 / §15.11.3),
  time-stamp/certificate-status *assertion* fallbacks (§15.8.1.2 / §15.9), multiple/compressed
  manifest stores (§15.5), monolithic Merkle (§15.12.2.1) and multi-asset fallback (§18.9), ECDSA
  curve/alg cross-acceptance and Ed25519 cert/OCSP signatures (§13.2.1), and chain-cert/TSA/OCSP-
  responder profile+key-size enforcement beyond the active leaf. Each is fail-closed or
  non-exploitable (byte tampering is still caught by the hashed-URI / hard-binding checks) and most
  are shared with c2pa-rs. Not in scope for the preview.
- **v2 `validation_results` + trust-on flat parity (§14).** The SUCCESS/informational codes
  (`claimSignature.validated`, `assertion.hashedURI.match`, `cawg.identity.trusted`/`well-formed`,
  `timeStamp.*`, …) are not emitted, and full trust-on flat-array parity is not done. Trust-off flat
  parity is exact for 10/11 streams (`test/unit/status-codes.test.ts`). The array is not consumed by
  the bridge/player.

## Captured-oracle deltas

- **real_v1 (trust-off) — 3 ingredient `signingCredential.expired` codes.** The stock oracle
  reports the three oldest ingredient signers expired; we don't, because we honor each ingredient's
  embedded timestamp `genTime` unconditionally (the deliberate design that keeps genai Valid), at
  which those certs were still valid (Aug 2025). real_v1 is Invalid either way (cosmetic). Guarded
  exactly by `test/unit/status-codes.test.ts`.
- **audio-good.m4a (standalone, trust-off).** Conformant, but its signer (Pixel Recorder / Google)
  is expired vs *now* and its TSA does not chain to a bundled self-signed C2PA root, so trust-off
  honors *now* → Invalid (same mechanism as cloudfront). No local oracle; the conformance test
  asserts only that the m4a parses + the signer is extracted, not the state.

## Coverage note

Coverage spans both standard versions (v1.4 Truepic video, v2.2 video + audio) via the official
`c2pa-org/public-testfiles` conformance assets (`test/fixtures/conformance/`,
`test/unit/conformance.test.ts`) in addition to the captured-oracle HLS streams.
