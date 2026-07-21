# CAWG ICA credential-signature verification (CAWG Identity §7–§8)

**Status:** low priority, non-gating for `validation_state`. **The x509.cose path is done**
(`src/cawg/validateIdentity.ts`: identity COSE signature verified over `signer_payload`,
`referenced_assertions` bound to the claim, sig_type/CBOR diagnostics; a signature-invalid X.509
identity has its `signature_info` withheld). This file covers only the remaining **ICA** form.

## What's left

The `cawg.identity_claims_aggregation` (ICA) identity — an embedded COSE_Sign1 wrapping a W3C
Verifiable Credential — has its credential summary surfaced (`transformCawgIdentity` →
`icaCredentialSummary`) **without verifying the credential's COSE signature**. A forged/tampered
ICA credential is therefore reported as if genuine (reported-data soundness only; CAWG is
non-gating, so `validation_state` is unaffected).

Verifying it is deferred because the ICA signer key is not an embedded X.509 chain but an
**issuer key that must be resolved** from the VC `issuer` — a `did:jwk` (key inline in the DID) or
`did:web` (key fetched over the network) identifier. `did:jwk` is resolvable offline; `did:web`
needs a fetch (same product/privacy considerations as online OCSP).

## If implementing

- In `validateCawgIdentity` (`src/cawg/validateIdentity.ts`) add an ICA branch alongside the
  x509.cose one: decode the embedded `signature` COSE_Sign1, resolve the issuer key, and verify the
  signature over the VC payload. On failure, mark the identity not-validated so the mapper withholds
  the summary (reuse the existing `cawgWithholdSignatureInfo` path in `toManifestStore.ts`).
- Emit the ICA diagnostics: `cawg.identity.cbor.invalid` (already emitted for a malformed assertion)
  and the ICA success `cawg.ica.credential_valid` (a v2 success — see
  [`validation-results-v2.md`](validation-results-v2.md)).
- Scope `did:jwk` first (offline); gate `did:web` behind the same product decision as §15.9.2.
- Keep CAWG **non-gating**; do not touch the trust trichotomy already in `verify.ts`.

## References

- Spec `specs/cawg-identity-1.2.txt`: §7 (validating the assertion), §8 (signature
  validation); the VC issuer / DID resolution.
- c2pa-rs: `sdk/src/identity/claim_aggregation/ica_signature_verifier.rs` (the ICA verifier +
  DID resolution), `ica_credential.rs` (the summary already mirrored in `transformIdentity.ts`).
- Our code: `src/cawg/transformIdentity.ts` (ICA reshaper), `src/cawg/validateIdentity.ts`
  (x509 verification to extend), `src/cose/decodeSign1.ts`.

## Acceptance

`npm test` stays green (the clean genai/real_v1 ICA ingredients must still surface the same
summary). Add a tamper unit test: flip a byte in the ICA credential payload → summary withheld /
`cawg.identity.*` failure, `validation_state` unchanged. Re-verify the bridge smoke test. Commit
`feat(cawg): verify ICA credential signature`, no `Co-Authored-By`; update `STATUS.md` /
`KNOWN-DELTAS.md`.
