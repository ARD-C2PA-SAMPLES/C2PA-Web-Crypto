# @nettrek/c2pa-web-crypto

A dependency-free, **WebCrypto-based C2PA reader/verifier** for fragmented BMFF (HLS/DASH) and
standalone BMFF assets — no WASM, no worker, verification runs in-thread on the Web Crypto API.

> ⚠️ **Early release.** The verification surface is extensively tested (see below) but is not yet
> hardened for general use, and APIs and behavior may change. Remaining differences vs the reference
> implementation are tracked in [`test/fixtures/KNOWN-DELTAS.md`](test/fixtures/KNOWN-DELTAS.md);
> they are fail-closed (we reject what the reference accepts, not the reverse).

## Purpose & scope

This library is a drop-in replacement for **[`@contentauth/c2pa-web`](https://github.com/contentauth/c2pa-js)**
(the WASM C2PA core) — **but only for the *verification* / reading surface** that
`@nettrek/c2pa-hls-bridge` consumes:

```
createC2pa() → sdk.reader.fromBlob(...) / sdk.reader.fromBlobFragment(...) → c2pa-types ManifestStore
```

It reads a C2PA manifest store out of an asset, verifies it (signatures, certificate chain/profile,
timestamps, hard-binding + assertion hashes, CAWG identity, revocation), and produces a
[`@contentauth/c2pa-types`](https://www.npmjs.com/package/@contentauth/c2pa-types) `ManifestStore`
with a `validation_state` of `Valid` / `Invalid` / `Trusted`.

**It is verification-only.** It does **not** sign, embed, build, or otherwise *produce* C2PA
manifests — there is no claim generator / signer here. For creating manifests, use `c2pa-rs` or the
official tooling. The WASM implementation remains the path for anything outside the reader surface.

### What it verifies

- COSE_Sign1 claim signatures (ECDSA P-256/384/521, RSASSA-PSS, Ed25519) via WebCrypto.
- X.509 certificate profile (§14.5.1.1) and RFC 5280 §6 trust-chain building to configured anchors.
- RFC 3161 timestamps (`sigTst`/`sigTst2`) and their effect on certificate-validity reference time.
- BMFF hard binding: fragmented Merkle (`c2pa.hash.bmff.v2/v3`) and standalone whole-file hashes,
  including nested-path / subset / qualifier exclusions (§18.6).
- Every claim-referenced assertion's hashed-URI (§15.10), structural rules (§15.10.1 / §15.11),
  and CAWG identity assertions (`cawg.x509.cose` COSE signature — required — plus
  `referenced_assertions` binding and `pad1`/`pad2` zero-fill).
- Stapled OCSP revocation (§15.9.1).

It is also hardened against malformed input: adversarial, truncated, or corrupt assets degrade to an
`Invalid` result or a `null` reader. `fromBlob`/`fromBlobFragment` throw only a `C2paBoxError`, for
C2PA boxes that resolve to no single manifest store (a retagged or duplicated manifest box), which
the WASM reader rejects as well, so tampering never reads as an unsigned asset.

The reference is `@contentauth/c2pa-web` **0.17.2 (c2pa-rs 0.92.2)**: the `manifests` map and the
flat `validation_status` match it for every fixture stream, including the CAWG Identity 1.3 codes
(`cawg.x509.credential.untrusted`) and the C2PA 2.4 actions and ingredient rules.

### Known limitations & not-in-scope for the preview

This is a **verification-only** reader (no signing/embedding). Beyond that, the preview does **not**
guarantee the following; each is documented with rationale in `STATUS.md` / `test/fixtures/KNOWN-DELTAS.md`:

- **Online revocation** (OCSP §15.9.2) and **`did:web` CAWG issuer resolution** — not performed
  (network/privacy; a product decision). Stapled OCSP (§15.9.1) and `did:jwk` are in scope.
- **CAWG ICA credential signature** (`cawg.identity_claims_aggregation`) — surfaced unverified
  (issuer-key resolution deferred). The `cawg.x509.cose` form is verified.
- **v2 `validation_results` success/informational codes** — not populated (the flat
  `validation_status` failure list is; the arrays are not consumed by the bridge/player).
- **Assertion-specific & manifest-type semantic validation** — the actions and ingredient assertion
  rules are implemented; cloud-data, session-keys, time-stamp/cert-status assertion fallbacks, the
  redaction claim-signature-hash method, composed `original` + `update` boxes, and compressed
  manifest stores are not. Byte-level tampering of any assertion is still caught by the hashed-URI /
  hard-binding checks.
- **Scope of BMFF hashing** — fragmented Merkle (`c2pa.hash.bmff.v2/v3`) and standalone whole-file
  BMFF; monolithic Merkle (§15.12.2.1) and multi-asset (§18.9) are not. Non-BMFF hard bindings
  (`c2pa.hash.data`/`boxes`/`collection.data`) as the *active* binding are reported non-matching.
- **Documented spec-parity calls** — TSA PKCS#1-v1.5 acceptance, `c2pa.hash.collection.data` in the
  hard-binding set, `exact:false` BMFF-flag matching. See `KNOWN-DELTAS.md`.

Current state, deliberate spec deviations, and remaining work are tracked in the repository:
`STATUS.md`, `test/fixtures/KNOWN-DELTAS.md`, and `plans/` (not shipped in the npm package).
Test-suite is the source of truth (`npm test`).

## Usage

```ts
import { createC2pa } from '@nettrek/c2pa-web-crypto'

const c2pa = await createC2pa()                       // trust-off (default)
// fragmented (HLS/DASH): init segment + one media fragment
const reader = await c2pa.reader.fromBlobFragment('video/mp4', initBlob, fragmentBlob)
// standalone (whole file):
// const reader = await c2pa.reader.fromBlob('video/mp4', blob)
const store = await reader?.manifestStore()
console.log(store?.validation_state)                  // 'Valid' | 'Invalid' | 'Trusted'
```

Trust verification (chain-to-anchor + allow-list, and CAWG identity trust) is opt-in via
`Settings`:

```ts
const c2pa = await createC2pa({ settings: {
  trust:     { trustAnchors, trustConfig, allowedList },      // C2PA signer trust list
  tsaTrust:  { trustAnchors },                                // timestamp (TSA) anchors
  cawgTrust: { trustAnchors, trustConfig, allowedList },      // CAWG identity trust list
  verify:    { verifyTrust: true }
}})
```

Timestamps are honored only from a TSA that chains to `tsaTrust`. The library ships no anchors:
without `trust` / `tsaTrust` nothing is trusted, exactly like `@contentauth/c2pa-web` ≥ 0.17, so pass
the same settings to both engines for identical results. The C2PA specification (§14.4) expects the
official C2PA Trust List and C2PA TSA Trust List to be included. The built-in C2PA EKU set always
applies; a `trustConfig` adds to it.

## Specifications

- **C2PA 2.4** — the primary specification.
  [spec.c2pa.org/…/2.4](https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html)
- **CAWG Identity Assertion** — creator-identity assertions (`cawg.identity`).
  [cawg.io/identity](https://cawg.io/identity/)
- **JUMBF** — ISO/IEC 19566-5 (JPEG Universal Metadata Box Format), the manifest-store container.
- **ISO BMFF** — ISO/IEC 14496-12 (ISO Base Media File Format), the box structure.

The C2PA 2.4 and CAWG 1.2 text is vendored verbatim under [`specs/`](specs/) — the section +
line-number citations in the source comments (e.g. `§18.6.1 (line 5246)`) refer to those files, so
the references stay valid without an external checkout. See [`specs/README.md`](specs/README.md).

### Cryptography / encoding RFCs

| RFC | Used for |
|---|---|
| [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) / [8152](https://www.rfc-editor.org/rfc/rfc8152) | COSE (COSE_Sign1 claim signatures) |
| [RFC 8230](https://www.rfc-editor.org/rfc/rfc8230) | RSA (RSASSA-PSS) algorithms for COSE |
| [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) | CBOR (claims, assertions, COSE) |
| [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) | X.509 PKI certificate & path validation |
| [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) | PKCS #1 (RSA signatures, RSASSA-PSS params) |
| [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652) | CMS (timestamp token / OCSP structures) |
| [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) | Time-Stamp Protocol (TSA tokens) |
| [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960) | OCSP (stapled revocation) |

## Reference implementations & trust data

- **[contentauth/c2pa-rs](https://github.com/contentauth/c2pa-rs)** — the authoritative Rust
  implementation; our BMFF/Merkle hashing and validation logic are cross-checked against it.
  The CAWG X.509 identity codes follow [PR #2516](https://github.com/contentauth/c2pa-rs/pull/2516)
  (CAWG Identity 1.3).
- **[contentauth/c2pa-js](https://github.com/contentauth/c2pa-js)** — `@contentauth/c2pa-web`
  (the WASM reader this library replaces) and `@contentauth/c2pa-types` (the `ManifestStore` types).
- **Trust lists** — the library ships none. The official C2PA Trust List and C2PA TSA Trust List
  live in [c2pa-org/conformance-public](https://github.com/c2pa-org/conformance-public/tree/main/trust-list);
  the test fixtures pin the frozen interim list from `verify.contentauthenticity.org/trust/`
  (`test/fixtures/trust/`), which the oracle was captured with.

## Test assets

- **[c2pa-org/public-testfiles](https://github.com/c2pa-org/public-testfiles)** — the conformance
  catalog (`samples.json` with `expectedFailureCodes`), spanning conformant + non-conformant assets.
- **[contentauth.github.io/example-assets](https://contentauth.github.io/example-assets/)** —
  Content Authenticity example assets.
- **[Content Credentials Verify](https://contentcredentials.org/verify)** — reference verifier for
  cross-checking a given asset's expected result.

All test fixtures — media, provenance, and expectations — are committed under `test/fixtures/`
so the suite is self-contained and does not depend on upstream availability (several fixtures
were captured from ephemeral URLs that no longer resolve). See `test/fixtures/RECON.md`
(fixture format + Merkle scheme), `test/fixtures/PARITY.md`, and
`test/fixtures/conformance/README.md` for provenance and regeneration commands.

## Development

```sh
npm test                    # the hermetic parity + regression suite (source of truth)
npm run typecheck
npm run build               # emit dist/ (consumed by the bridge)
npm run test:trust-freshness  # opt-in, network: assert the pinned trust list still matches upstream
```

A one-off recon/debug TS script can be run without a build via `node test/_run.mjs <file.ts>`
(esbuild-bundles it so it can import `src/*.ts` directly).

## License

MIT © netTrek GmbH & Co. KG
