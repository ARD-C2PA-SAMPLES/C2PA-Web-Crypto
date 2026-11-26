# v2 `validation_results` success codes (§14)

**Status:** optional / cosmetic. Does **not** change `validation_state`; the bridge/player does not
consume the status arrays. **Flat `validation_status[]` parity is done** (exact `{code,url}`
multiset for all 11 streams in trust-off, trust-on and trust + CAWG trust,
`test/unit/status-codes.test.ts`, `test/unit/trust.test.ts`). This file covers only the remaining,
non-consumed surface.

## What's left

**v2 `validation_results` — success/informational codes.** We never populate
`store.validation_results`. c2pa-rs puts SUCCESS and informational codes there (the flat array
holds only failures): `claimSignature.validated`, `claimSignature.insideValidity`,
`assertion.hashedURI.match` / `assertion.bmffHash.match` (per validated assertion),
`signingCredential.trusted`, `signingCredential.ocsp.skipped`, `timeStamp.validated` / `.trusted`,
`ingredient.manifest.validated`, the CAWG successes `cawg.x509.credential.trusted` /
`cawg.x509.signature.validated` / `cawg.ica.credential_valid` (see
[`cawg-ica-signature.md`](cawg-ica-signature.md)), plus `specVersion` (`2.4.0`). Shape:
`{ activeManifest: { success[], informational[], failure[] }, ingredientDeltas: [...], specVersion }`.

## Notes for implementing

- `runVerification` (`src/verify/verify.ts`) already computes everything the success codes need
  (per-manifest signature validity, cert validity at refTime, trust, timestamp trust, BMFF hash,
  OCSP outcome). `assertion.hashedURI.match` needs a per-assertion success emit (the verification
  already happens in `validateAssertions`).
- `MapOptions` (`src/map/toManifestStore.ts`) already has a `validationResults` slot; wire it.
- The committed oracles carry the reference v2 arrays: `oracle.json` holds the full
  `manifestStore.validation_results`; the trust captures keep only the flat list, so extend
  `trustResult` in `test/oracle/entry.js` and re-capture all three modes together if trust-on v2
  codes are wanted.
- `ingredientDeltas` groups statuses by the ingredient assertion they were found under
  (c2pa-rs `add_status` by `ingredient_uri`); that tracking does not exist yet.
- Match the `ValidationStatus` wire shape `{code, url, explanation?}` (`success`/`kind`/
  `ingredient_uri` are not serialized).

## References

- Spec `specs/c2pa-2.4.txt`: §14 (state-relevant successes 2307/2309), the status-code table.
- c2pa-rs: `sdk/src/validation_results.rs` (v2 shape, `from_store`, `pub const` code names),
  `sdk/src/validation_status.rs` (flat wire shape).
- Our code: `src/verify/verify.ts::runVerification`, `src/map/toManifestStore.ts`
  (`MapOptions.validationResults`), `test/unit/status-codes.test.ts` (extend to compare v2).

## Acceptance

`npm test` stays green (`validation_state` + full-manifest parity unchanged). Add a v2 parity test
comparing our `validation_results` to the oracle as a normalized code multiset. Re-verify the
bridge smoke test. Commit `feat: v2 validation_results code emission`, no `Co-Authored-By`; update
`STATUS.md` / `KNOWN-DELTAS.md`.
