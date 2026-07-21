# v2 `validation_results` success codes + trust-on flat parity (§14)

**Status:** optional / cosmetic. Does **not** change `validation_state`; the bridge/player does not
consume the status arrays. **Trust-off flat `validation_status[]` parity is done** (exact
`{code,url}` multiset for 10/11 streams, `test/unit/status-codes.test.ts`, with real_v1's documented
3-code delta). This file covers only the two remaining, non-consumed surfaces.

## What's left

1. **v2 `validation_results` — success/informational codes.** We never populate
   `store.validation_results`. c2pa-rs (and the fork) put SUCCESS codes there (the flat array holds
   only failures): `claimSignature.validated`, `claimSignature.insideValidity`,
   `assertion.hashedURI.match` / `assertion.bmffHash.match` (per validated assertion),
   `signingCredential.trusted`, `signingCredential.ocsp.notRevoked`, `timeStamp.validated` /
   `.trusted`, and the CAWG successes `cawg.identity.well-formed` / `cawg.identity.trusted` /
   `cawg.ica.credential_valid` (see [`cawg-ica-signature.md`](cawg-ica-signature.md)). Shape:
   `{ activeManifest: { success[], informational[], failure[] }, ingredientDeltas: [...] }`.
2. **Full trust-on flat-array parity.** Under trust-on, per-manifest untrusted / expired emission
   is only partially aligned (a few pre-existing EXTRA codes vs `oracle-trust.json`, e.g. on
   ingredient signers). Only relevant if exact trust-on flat parity is wanted.

## Notes for implementing

- `runVerification` (`src/verify/verify.ts`) already computes everything the success codes need
  (per-manifest signature validity, cert validity at refTime, trust, timestamp trust, BMFF hash,
  OCSP outcome). `assertion.hashedURI.match` needs a per-assertion success emit (the verification
  already happens in `validateAssertions`).
- `MapOptions` (`src/map/toManifestStore.ts`) already has a `validationResults` slot; wire it.
- **Exact v2 codes need a fork-oracle capture.** The committed `oracle-trust.json` was captured
  *without* `cawg_trust`. To get the fork's exact v2 code-set (esp. the CAWG successes), capture the
  fork build (`scratch/c2pa-web-fork`) *with* `cawg_trust`: extend `test/oracle/entry.js`
  `__initTrust` to pass `settings.cawg_trust`, drive `index.html?trust=1` into a **separate** file
  (do not overwrite `oracle-trust.json`).
- Match the `ValidationStatus` wire shape `{code, url, explanation?}` (`success`/`kind`/
  `ingredient_uri` are not serialized).

## References

- Spec `specs/c2pa-2.4.txt`: §14 (state-relevant successes 2307/2309), the status-code table.
- c2pa-rs: `sdk/src/validation_results.rs` (v2 shape + `pub const` code names),
  `sdk/src/validation_status.rs` (flat wire shape).
- Our code: `src/verify/verify.ts::runVerification`, `src/map/toManifestStore.ts`
  (`MapOptions.validationResults`), `test/unit/status-codes.test.ts` (extend to compare v2).

## Acceptance

`npm test` stays green (`validation_state` + full-manifest parity unchanged). Add a v2 parity test
comparing our `validation_results` to a fork oracle as a normalized code multiset. Re-verify the
bridge smoke test. Commit `feat: v2 validation_results code emission`, no `Co-Authored-By`; update
`STATUS.md` / `KNOWN-DELTAS.md`.
