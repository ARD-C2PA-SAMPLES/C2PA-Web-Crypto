# Online OCSP revocation query (§15.9.2)

**Status:** product/privacy-gated — do only if live revocation is wanted. **The stapled/offline
check (§15.9.1) is already implemented** (`src/x509/verifyOcsp.ts`): a stapled `revoked` response
for the active signer (authorized responder, within its validity window vs the attested
time-stamp) → `signingCredential.ocsp.revoked` → Invalid; `good`/`unknown`/absent → not revoked.
This file covers only the remaining **online** query.

## What's left

When no stapled OCSP response resolves the signer's status (or there is none), §15.9.2 lets a
validator *optionally* query the OCSP responder named in the cert's AIA extension over the network,
then apply the same accept/reject logic to the fetched response.

This is deliberately unimplemented because it is:
- **Optional** — spec: "this query is optional"; `signingCredential.ocsp.skipped` is a valid outcome.
- **Privacy-sensitive** — the query "can reveal to an observer the identity of the asset being
  validated" (§15.9.2).
- **Network-bound** — a per-validation fetch in a browser/worker (CORS, latency). A product call.

## If implementing

- **Reuse the offline core.** `verifyOcsp.ts` already parses a `BasicOCSPResponse`, matches CertID,
  verifies the authorized responder, and decides good/revoked/unknown. Factor the per-response
  decision so a fetched response feeds the same path (currently `checkStapledOcsp` only iterates
  stapled DERs).
- **Discover the responder** via the leaf cert's AuthorityInfoAccess extension (id-ad-ocsp
  `1.3.6.1.5.5.7.48.1`), RFC 6960 §3.1. `parseCert` does not expose AIA yet — add it.
- **Build + POST the OCSP request** (RFC 6960 §2.4.1: `TBSRequest` with the same CertID) to the
  accessLocation; this is the only genuinely new machinery.
- **Timing rule differs slightly from §15.9.1** (§15.9.2, lines 3480-3504): with a valid
  time-stamp use the attested time within `(thisUpdate,nextUpdate)`; without one use the *current*
  real-world time within `(thisUpdate,nextUpdate)`. `revoked` (reason ≠ removeFromCRL) → reject;
  `unknown` → `signingCredential.ocsp.unknown` (informational); no response → `.inaccessible`;
  chose not to query → `.skipped`.
- **Success codes** (`signingCredential.ocsp.notRevoked`) belong in v2 `validation_results` — see
  [`validation-results-v2.md`](validation-results-v2.md).

## References

- Spec `specs/c2pa-2.4.txt`: §15.9.2 (3470-3504), §14.5.2 (2503-2526, AIA), RFC 6960
  §2.4.1 / §3.1 / §3.2 / §4.2.2.2.
- c2pa-rs: `sdk/src/crypto/ocsp/fetch.rs` (the online fetch), `sdk/src/crypto/cose/ocsp.rs`
  (`OcspFetchPolicy`).
- Our offline implementation to extend: `src/x509/verifyOcsp.ts`, wired in
  `src/verify/verify.ts` (active-manifest OCSP block) using `verifyManifest`'s `attestedTime`.

## Acceptance

`npm test` stays green; a `good`/`revoked` fetched-response path unit-tested against an
openssl-generated response (as for §15.9.1). Re-verify the bridge smoke test. Update `STATUS.md`
/ `KNOWN-DELTAS.md`. Commit `feat(ocsp): online OCSP query (§15.9.2)`, no `Co-Authored-By`.
