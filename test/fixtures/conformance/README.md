# Conformance fixtures (C2PA public test files)

Independently-generated, spec-conformant assets from the official
[`c2pa-org/public-testfiles`](https://github.com/c2pa-org/public-testfiles) repository,
covering **both standard versions**. Used by `test/unit/conformance.test.ts` to exercise
the reader on files that did not come from our captured WASM oracle.

The media is **committed** in-repo (like all media under `test/fixtures/`) so the suite is
self-contained and independent of upstream availability. This note records provenance so the
assets can be regenerated if the catalog ever needs refreshing — re-fetch with:

```sh
# v2.2 (PR #29 head — pin the SHA below; update if the PR advances/merges)
SHA=ae61d4c5cee15cf641cd9455916c75db81753567
B=https://github.com/c2pa-org/public-testfiles/raw
curl -fsSL "$B/$SHA/2.2/video/good/mp4/a.mp4" -o 2.2/video-good.mp4
curl -fsSL "$B/$SHA/2.2/audio/good/m4a/a.m4a" -o 2.2/audio-good.m4a
# v1.4 (on main)
curl -fsSL "$B/main/legacy/1.4/video/mp4/truepic-20230212-zoetrope.mp4" -o 1.4/video-truepic.mp4
# c2pa-rs SDK test asset (Apache-2.0) — standalone v1, nested-path/subset/flags exclusions
curl -fsSL "https://github.com/contentauth/c2pa-rs/raw/main/sdk/tests/fixtures/video1.mp4" -o video1-nested-exclusions.mp4
```

| local path | source | spec | catalog expectation |
|---|---|---|---|
| `2.2/video-good.mp4` | `2.2/video/good/mp4/a.mp4` | 2.2 (claim v2) | conformant → Valid |
| `2.2/audio-good.m4a` | `2.2/audio/good/m4a/a.m4a` | 2.2 (claim v2) | conformant → Valid* |
| `1.4/video-truepic.mp4` | `legacy/1.4/video/mp4/truepic-20230212-zoetrope.mp4` | 1.4 (claim v1) | conformant → Valid |
| `video1-nested-exclusions.mp4` | c2pa-rs `sdk/tests/fixtures/video1.mp4` (Apache-2.0) | 1.x (claim v1) | conformant → Valid |

The PR #29 `samples.json` catalog (schema: `conformant`, `manipulated`,
`expectedFailureCodes`) is the authoritative expected-outcome source.

\* `audio-good` is reported `Invalid` in our **trust-off** model (expired signer cert +
TSA not chaining to a bundled self-signed C2PA root → genTime not honored → checked vs
now); the conformance "Valid" assumes timestamp-honoring validation. The test asserts
only that the m4a parses and the signer is extracted, not the state. See
`../KNOWN-DELTAS.md`.

`video1-nested-exclusions.mp4` is the regression that pins **§18.6 BMFF exclusion
breadth**: its `c2pa.hash.bmff.v2` hard binding uses **nested-path + subset exclusions**
(`/moov/trak/mdia/minf/stbl/stco` with a subset over the chunk-offset table, etc.). The
reader now walks the full box tree, so the whole-file hash recomputes byte-exactly (its
assertion verifies), every other assertion hash-verifies, and the C2PA test signer is valid
vs now → **Valid** in trust-off. `test/unit/conformance.test.ts` also proves the subset
carves precisely (tampering the excluded offset table stays Valid; tampering the included
stco header or `mdat` flips to Invalid).

Standalone whole-file BMFF hash verification (§18.6.2) is implemented; a synthetic mdat tamper
covers the mismatch. A public negative asset (`2.2/video/bad/mp4/a-bad-01.mp4`, catalog
`expectedFailureCodes: ["assertion.bmffHash.mismatch"]`) could be added as an independent
regression if desired.
