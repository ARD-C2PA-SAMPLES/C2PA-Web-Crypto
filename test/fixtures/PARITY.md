# WASM oracle parity baselines

`<stream>/oracle.json` holds the `@contentauth/c2pa-web` (WASM) output captured
via the browser harness (`test/oracle/`), to diff our implementation against.
Current capture: **c2pa-web 0.17.2 (c2pa-rs 0.92.2)**, stock build. Three files per stream:

| File | Settings | Content |
|---|---|---|
| `oracle.json` | `tsaTrust` only | full reader output (below) |
| `oracle-trust.json` | `trust` + `tsaTrust` + `verifyTrust` | `validation_state` + flat `validation_status` |
| `oracle-trust-cawg.json` | as above + `cawgTrust` = the C2PA list | same, CAWG identity trusted |

`tsaTrust` is the C2PA trust list (`trust/anchors.pem`) in every mode: c2pa-rs ≥ 0.92 trusts no TSA
without it, and the bridge configures it that way. Each `oracle.json`:

```jsonc
{
  "initBlob": { "manifestStore": {…}, "crJson": {…}, "activeLabel": "…" }, // fromBlob(init.mp4)
  "byStep": {
    "00001": { "manifestStore": {…}, "crJson": …, "activeLabel": … },     // fromBlobFragment(init, seg-00001)
    "00002": {…}, "00003": {…}
  }
}
```

Regenerate: `node test/oracle/build.mjs`, run `node test/oracle/save-server.mjs` (port 8794),
serve the `test/` directory over HTTP (any static server), then open `/oracle/index.html`,
`/oracle/index.html?trust=1` and `/oracle/index.html?trust=1&cawg=1` in a browser; each page writes
its file per stream through the save server and sets `window.__done`.

The parity suites (`test/unit/manifest-parity.test.ts`, `fixtures.test.ts`, `trust.test.ts`,
`status-codes.test.ts`) now span **all 11 streams** in `streams.json` (see RECON.md), not just the
original five. The table below is the original-five baseline; the state/status parity assertions are
data-driven over every stream and its committed oracle.

## Parity contract (AVC540 rendition)

The original five streams: **C2PA claim v2**, signature alg **Ps256** (RSA-PSS, SHA-256),
hash assertion **`c2pa.hash.bmff.v3`**, signer "Westdeutscher Rundfunk".
Trust verification is **off** in the baseline, so every store carries
informational `signingCredential.untrusted` status entries (and
`cawg.x509.credential.untrusted` for a CAWG identity) yet can still be `Valid`.

| stream | fromBlob(init) | seg1 | seg2 | seg3 | #manifests |
|---|---|---|---|---|---|
| real_extend_v1 | Invalid | **Invalid** | Invalid | Invalid | 6 |
| real_v1 | Invalid | **Invalid** | Invalid | Invalid | 8 |
| schattenflotte_v3 | Invalid | **Valid** | Valid | Valid | 4 |
| genai_v1 | Invalid | **Valid** | Valid | Valid | 3 |
| gaza_v1 | Invalid | **Valid** | Valid | Valid | 3 |

Notes:
- `fromBlob(init)` alone is always `Invalid` — the BMFF hash covers fragment
  data absent from the init segment. Use it only as the **manifest-parse** baseline
  (manifests/assertions/signature_info parse fine); use `byStep` for validation.
- **real_v1 / real_extend_v1 are `Invalid` even per-fragment** despite valid
  fragment hashes — they carry deep ingredient chains (6–8 manifests) and the
  store flips to Invalid on an ingredient failure. This is now reproduced (their
  `validation_status` is asserted in `status-codes.test.ts`; the step 4/5/7 pipeline has landed).
- Active manifest of a `Valid` store (schattenflotte) carries:
  `c2pa.actions.v2`, `c2pa.hash.bmff.v3`, `cawg.identity`; claim_version 2;
  signature_info `{alg:Ps256, issuer/common_name:"Westdeutscher Rundfunk",
  cert_serial_number, time}`.
