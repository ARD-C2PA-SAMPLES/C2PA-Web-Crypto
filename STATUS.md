# @nettrek/c2pa-web-crypto — status

A from-scratch, WebCrypto-based C2PA reader/verifier for fragmented BMFF, built to replace
the `@contentauth/c2pa-web` (WASM) reader surface the `@nettrek/c2pa-hls-bridge` uses
(`createC2pa → reader.fromBlob / fromBlobFragment` → c2pa-types `ManifestStore`). Validated
against a captured WASM oracle (trust-off `oracle.json` + trust-on `oracle-trust.json`) over 11
fixture streams plus the official C2PA public conformance assets. **`npm test` is the source of
truth (currently 205 tests, green).** This file tracks what is **still open, deferred, or
knowingly divergent from spec**; it does not narrate landed history (git history is squashed, so
nothing here relies on it).

## Landed in the pre-release-preview audit (2026-07-02)

Soundness-hardening pass over the whole verification surface (C2PA 2.4 §13/§14/§15/§18 + CAWG 1.2):

- **Timestamp-trust holes closed (§14.4.3 / §14.5.1.1).** An EKU-less certificate no longer
  bypasses a constrained EKU set (a CA cert could otherwise be accepted as a trusted TSA), and the
  TSA trust store no longer inherits the allow-listed end-entities (the private credential store
  "shall not apply to validating time-stamps"). Both would have let a holder forge trusted
  timestamps and backdate an expired/revoked signer.
- **v1 `c2pa.hash.bmff` no longer silently accepted (§18.6.1).** The unversioned label is excluded
  from the hard-binding set (§18.6.1: validators "shall ignore" it), so a v1-bmff-only manifest
  fails `claim.hardBindings.missing` instead of validating with no content check.
- **CAWG x509.cose signature now required (§7.1/§8.2).** An identity whose COSE signature cannot be
  verified (missing/undecodable signature, no x5chain, non-sliceable `signer_payload`) is a
  signature failure that withholds the reported summary, not an unverified pass. `pad1`/`pad2` are
  checked for zero-fill → `cawg.identity.pad.invalid`.
- **Reader never crashes on malformed input.** Fuzzing found 17 uncaught-throw classes escaping
  `fromBlob`/`fromBlobFragment`; all now degrade to Invalid or `null` (guarded claim/bmff/merkle
  decodes, a top-level catch, CBOR/JUMBF nesting depth caps, non-spread string decoding).

## Landed in the pre-publish audit-remediation pass (2026-07-20)

Remediation of a pre-publish security & spec-conformance audit (its stable finding IDs —
`PARSE-*`, `STATE-*`, `BMFF-*`, `COSE-*`, `X509-*`, `TS-*` — are used below, in the
`test/unit/audit-*.test.ts` regression names, and in KNOWN-DELTAS.md; the audit document
itself has been retired now that every finding is resolved or recorded). All fixes are
no-ops for the conformant fixtures (recon-gated) and carry synthetic regressions; `npm test` green.

- **Malformed-input hardening (PARSE-2/4/6/3).** A `jumd` description box is bounded before
  its size is trusted, closing a non-throwing ~4e9-iteration label-scan hang on adversarial
  media (the only live remote DoS on the product path). Nested indefinite-length CBOR string
  chunks are rejected (controlled `CborError`, not a `RangeError`). Manifest/assertion counts
  are capped (fail-closed).
- **Content-integrity gates (PARSE-1, STATE-1, BMFF-1).** Ambiguous duplicate assertion labels
  are rejected as unresolved (§8.4), closing a validate-first/report-last differential. An
  update-manifest-active asset is now content-bound via the `parentOf` chain to the binding
  manifest, or hard-fails `claim.hardBindings.missing` (§15.12). Every per-track Merkle box in
  a muxed fragment is verified and must match a MerkleMap (§18.6.6) — the reader no longer
  verifies only the first box.
- **Redaction (STATE-3).** A redacted assertion still present in the store must have all JUMBF
  content/padding bytes zeroed, else `assertion.notRedacted` (§15.11.3.3.1) — closing an
  integrity-check-suppression vector.
- **COSE (COSE-1/2/5/6).** The protected `alg` is bound to the leaf key type (§13.2.1); exactly
  one `x5chain` is required across both header buckets, unprotected fallback text-label-only
  (§14.2); a non-nil detached payload is rejected (§13.2.2).
- **X.509 (X509-1/5/6 + Ed25519 chain arm).** The DER TLV reader is bounds-checked (adversarial
  DER → deterministic Invalid, not a NaN mis-parse); `pathLenConstraint` is decoded full-width
  and sign-aware; the redundant self-issued-anchor branch now verifies the signature; Ed25519
  certificate/OCSP signatures verify (§13.2.1 direction).
- **BMFF conformance (BMFF-2/4/7).** Out-of-order/overlapping/negative subset ranges →
  `assertion.bmffHash.malformed`; the V2 offset marker survives a subset that excludes a box's
  head; a present-but-non-array `merkle` field is malformed (no fall-through to whole-file hash).
- **Timestamp (TS-1/2/4).** Ingredient manifests honor an embedded `sigTst` genTime only when
  the token actually validates (imprint + TSA CMS signature + self-consistency), so a forged
  token can no longer suppress `signingCredential.expired`; OCSP window comparison is epoch-ms
  (not lexical across mixed ISO forms); the TSA ECDSA curve comes from the key, not the digest.

## Remaining / deferred work

### Product/privacy-gated (network fetch)
- **Online OCSP query (§15.9.2)** — `plans/online-ocsp-revocation.md`. The stapled/offline check
  (§15.9.1) has landed (`src/x509/verifyOcsp.ts`). The remaining online query is spec-optional and
  privacy-sensitive (the query "can reveal … the identity of the asset being validated");
  `signingCredential.ocsp.skipped` is a valid outcome. A per-validation network fetch is a product
  call.
- **CAWG ICA credential signature** — `plans/cawg-ica-signature.md`. The ICA form
  (`cawg.identity_claims_aggregation`) COSE signature is **not** cryptographically verified (needs
  `did:jwk`/`did:web` issuer-key resolution; `did:web` is a network fetch). Its summary is surfaced
  unverified. The x509.cose form IS verified. Non-gating for `validation_state`.

### Cosmetic (not consumed by the bridge/player)
- **v2 `validation_results` success codes + trust-on flat parity** — `plans/validation-results-v2.md`.
  The v2 success/informational codes are unpopulated; trust-off flat parity is done (10/11 streams).

### Optional hardening (non-blocking; noted during the 2026-07-20 remediation)
These are code-quality/defense-in-depth refactors, not open soundness gaps — the corresponding
findings are already closed:
- **Single canonical assertion resolver.** PARSE-1 is fixed by rejecting ambiguous duplicate labels,
  but assertion resolution is still done in three places (`validateAssertions` `find`,
  `toManifestStore` last-wins map, `Reader.resourceToBytes` `find`). Folding them into one resolver
  that rejects ambiguity would prevent future sign-vs-display drift by construction.
- **Positive-success `validation_state` model.** `Valid` is derived from the absence of `hardFail`
  (see the load-bearing invariant comment in `verify/verify.ts`). Modelling it on positive success
  codes (`claimSignature.validated` + inside-validity, as the fork does) would remove the "new
  ungated failure silently defaults to Valid" footgun; STATE-4 documents the invariant in the
  meantime.

### Documented known limitations (verification-surface gaps — see KNOWN-DELTAS.md for rationale)
These are conformance gaps a `validator` MAY be expected to cover; each is fail-closed or
non-exploitable and does not affect the ARD product streams. Most are shared with c2pa-rs.
- **Update-manifest as active manifest (§15.12).** *Now content-bound (STATE-1, 2026-07-20):* the
  `parentOf` chain is walked to the binding manifest and its hard binding verified, else
  `claim.hardBindings.missing`. Still deferred: the extra update-manifest structural rules below
  (thumbnail/multi-asset prohibition, `manifest.multipleParents`).
- **Redaction claim-signature-hash method (§15.11.3.3.1).** The `assertion.notRedacted` zeroed-content
  check *is now enforced (STATE-3, 2026-07-20)*. Still deferred: re-validating a redaction-excused
  ingredient manifest via the claim-signature hash; a missing/undecodable signature on a non-active
  manifest is not itself a failure.
- **Assertion-specific + manifest-type semantic validation (§15.10.1.2–.3 / §15.10.3.2 / §15.11.3).**
  The per-assertion-type validators (actions first-position/ingredient cross-checks, cloud-data,
  external-reference, session-keys, time-stamp assertion, alternative-content), the extra
  manifest-type rules (`manifest.multipleParents`, update-manifest thumbnail/multi-asset
  prohibition, parentOf relationship checks), and ingredient field validation are not implemented.
  (`assertion.notRedacted` zeroed-content IS now implemented — STATE-3.) Byte-level tampering of any
  assertion is still caught by the hashed-URI check (§15.10).
- **Time-stamp assertion (§15.8.1.2) + certificate-status assertion (§15.9) fallbacks.** Only the
  COSE `sigTst`/`sigTst2` timestamp and the active signer's stapled `rVals` OCSP are consumed;
  revocation/timestamp evidence carried by *other* manifests' assertions is not.
- **Multiple manifest stores / compressed (`brob`) manifests (§15.5).** A second embedded C2PA store
  is not detected as invalid; an unparseable trailing manifest is dropped rather than rejected.
- **CAWG completeness (§7.1):** `expected_partial_claim`/`expected_claim_generator`/
  `expected_countersigners`, `hard_binding_incorrect`, and additional `cawg.identity__N` instances
  are not validated (shared with the c2pa-rs fork).
- **Monolithic Merkle (`fixedBlockSize`/`variableBlockSizes`, §15.12.2.1)** and **multi-asset
  fallback (§18.9)** are unimplemented (fail-closed: reported non-matching).
- **ECDSA curve/alg cross-acceptance (§13.2.1).** The COSE claim `alg` is now explicitly bound to the
  leaf key type (COSE-1), so a mismatched alg is rejected rather than relying on WebCrypto to throw.
  **Ed25519 certificate/OCSP signatures now verify** (COSE-4 chain arm, 2026-07-20). Chain-cert
  (intermediate) expiry and the §14.5.1.1 profile are enforced only for the active leaf;
  ingredient/TSA/OCSP-responder key-size and profile checks are partial (shared with c2pa-rs).

## Spec deviations / parity calls in force

- **TSA (RFC 3161) signature algorithm (§13.2 / §14.5.1.1).** We accept RSASSA-PKCS1-v1_5 (incl. the
  bare `rsaEncryption` OID + separate SHA-2 digestAlgorithm) for a TSA token's SignerInfo signature.
  Correct interpretation, not a spec break (§13.2's COSE list scopes the *claim* signature; a
  TimeStampToken is CMS; §14.5.1.1 explicitly allows PKCS#1 v1.5 for time-stamp-signing certs). The
  c2pa-rs reference validator maps these to a PKCS#1 v1.5 validator with no §13.2 gate; every ARD
  active-manifest TSA signs this way. Full rationale in KNOWN-DELTAS.md.
- **`c2pa.hash.collection.data` in the hard-binding set** (§15.10.1.2 / §11.2.2) — c2pa-rs omits it;
  we follow the spec. Oracle-neutral (no fixture uses it).
- **SHA-1 messageImprint rejected** (§13.1) — spec-correct; *stricter* than c2pa-rs.
- **BMFF `exact:false` flags matching** — matches the c2pa-rs semantics (box ⊆ desired) rather than
  the spec's literal direction (desired ⊆ box); a parity-over-spec call so real signed assets verify.
- **Non-BMFF active hard binding reported non-matching** (§15.5.5) — a `c2pa.hash.boxes`/`data`/
  `collection.data` active binding this fragmented-BMFF reader cannot verify is reported
  non-matching (safe direction) rather than silently Valid. No product stream has such a binding.

## Known captured-oracle deltas

- **real_v1 (trust-off)** — its three oldest ingredient signers are reported
  `signingCredential.expired` by the stock oracle but not by us: we honor each ingredient's
  embedded timestamp `genTime` unconditionally (the deliberate design that keeps genai Valid), at
  which those certs were still valid. real_v1 is Invalid either way (cosmetic). Guarded by
  `test/unit/status-codes.test.ts`.
- **audio-good.m4a (standalone, trust-off)** — conformant, but its signer is expired vs *now* and
  its TSA does not chain to a bundled self-signed C2PA root, so trust-off honors *now* → Invalid
  (same mechanism as cloudfront). No local oracle; the conformance test asserts only parse + signer.

See `test/fixtures/KNOWN-DELTAS.md` for the detailed rationale of each.

## Operational notes

- **Oracle re-capture requires the fork.** `npm test` uses `src/` + the committed oracle JSONs and
  needs no fork. But regenerating `oracle-trust.json` (or capturing a *trusted* CAWG identity for
  the deferred v2 codes) MUST use the fork build in `scratch/c2pa-web-fork`
  (c2pa-rs `feat/c2pa-cawg-untrusted-differentiation`) — the stock `@contentauth/c2pa-web` 0.12 in
  `node_modules` produces the pre-fork `signingCredential.untrusted` result and would silently
  revert the CAWG differentiation. To capture the trusted-CAWG v2 codes, extend
  `test/oracle/entry.js` `__initTrust` to pass `settings.cawg_trust`, drive `index.html?trust=1`
  into a *separate* file (do not overwrite the without-`cawgTrust` `oracle-trust.json`).
- **CAWG trust model (do not regress).** The CAWG identity is trust-evaluated against
  `settings.cawgTrust` independently of the claim signer: untrusted (no `cawgTrust` / not
  allow-listed) → `cawg.identity.untrusted` (flat failure) + gates to Valid; trusted → non-gating
  (→ Trusted with a trusted claim signer). Only the claim signer drives Trusted. The bridge toggle
  `enableCawgIdentityTrustVerification` passes the C2PA trust list as `cawgTrust` and is the
  intended mechanism — keep it.

## Publish / integration TODO

- Publish `@nettrek/c2pa-web-crypto`; switch the bridge (`feat/webcrypto`) off the `file:` dogfood
  dep to the published version. First publish of the scoped package needs `--access public`; a
  preview should ship under a `preview`/`next` dist-tag (or a `-preview.N` prerelease version).
- For CAWG `Trusted` parity on the WASM fallback, the fork (`@contentauth/c2pa-web@…fork`) must be
  published/consumed — otherwise the WASM side diverges from the WebCrypto `Trusted` on CAWG streams.

## References (gitignored scratch clones, read-only, Apache-2.0)

- `scratch/c2pa-rs` — authoritative BMFF/Merkle hashing.
- `scratch/c2pa-rs-fork` — `feat/c2pa-cawg-untrusted-differentiation` (CAWG model).
- `scratch/c2pa-web-fork` — the fork WASM build (oracle re-capture).
- `scratch/svta-cml` — SVTA common-media-library c2pa (BMFF primitives).
