# Parity fixtures — recon notes

The five original C2PA test streams (Bento4 mp4-dash fMP4 HLS, VOD). For each we keep the
master playlist, the `AVC540` video media playlist, and `AVC540/` init + first
3 media segments. All five carry per-fragment `uuid`/"merkle" boxes.

| stream | init.mp4 | per-seg merkle box | notes |
|---|---|---|---|
| real_extend_v1 | 145 KB | ~141 B, 2 hashes | "extended" |
| real_v1 | 188 KB | ~175 B | plain real |
| schattenflotte_v3 | 76 KB | present | per-frag proof verified in validation.test.ts |
| genai_v1 | 68 KB | ~141 B | GenAI assertions expected |
| gaza_v1 | 60 KB | ~243 B, 5 hashes | |

## The 11-stream set (streams.json) — provenance

`streams.json` drives the parity suites over **11** streams: the five above plus six added later
(the "muxed / standalone-MP4 additions"). Media is committed in-repo; each also has a committed
WASM oracle (`<stream>/oracle.json`, and `oracle-trust.json` for the trust-on suite). Characteristics
(from the reader, not a URL — the exact upstream source of the six additions is not otherwise
recorded in-tree; re-capture via `test/oracle/` if the media is lost):

| stream | shape | claim | hard binding | notes |
|---|---|---|---|---|
| real_extend_v1, real_v1 | HLS init+seg | v2 | `c2pa.hash.bmff.v3` | deep ingredient chains (6/8 manifests) → Invalid |
| schattenflotte_v3, genai_v1, gaza_v1 | HLS init+seg | v2 | `c2pa.hash.bmff.v3` | Valid per-fragment; carry `cawg.identity` (x509.cose) |
| gl1, c2pa5, firefly_meta | HLS init+seg | v1 | `c2pa.hash.bmff.v2` | single/short manifest chains |
| cloudfront | HLS init+seg | v2 | `c2pa.hash.bmff.v2` | expired signer; trust-on → Trusted via a trusted TSA |
| nagr_s3, nagr_nt | standalone MP4 | v2 | `c2pa.hash.bmff.v3` | whole-file (`fromBlob`) path, 2 manifests each |

The **original five** were downloaded 2026-06-30 from
`https://ccavmedia-dd.akamaized.net/c2pa/<stream>/` (see below). The six additions were captured
through the oracle harness from assorted public C2PA-signed streams whose exact upstream URLs
were not recorded — which is precisely why the media itself is now committed rather than
re-fetched: for these six there is nothing left to re-fetch from. The media, the oracle JSONs,
and the characteristics above are all tracked, so the suite is fully self-contained.

## Box structure (identical scheme across all five)

**init.mp4**: `ftyp` · **`uuid` (C2PA)** · `moov{mvhd,trak{…},mvex{mehd,trex}}`

The C2PA `uuid` box payload (after the 16-byte C2PA UUID
`d8fe c3d6 1b0e 483c 9297 5828 877e c481`):
- 4 bytes `00 00 00 00` (version+flags)
- null-terminated purpose string `"manifest"`
- then the JUMBF manifest store (`jumb`/`jumd`/`c2pa`/`c2ma` … boxes)

**seg-NNNNN.m4s**: **`uuid` (C2PA)** · `moof{mfhd,traf{tfhd,tfdt,trun}}` · `mdat`

The segment `uuid` box payload:
- 4 bytes `00 00 00 00`
- purpose string `"merkle"`
- CBOR map `{ uniqueId, localId, location, hashes: [ <32-byte>… ] }`
  (the per-fragment Merkle proof row; hash count varies by tree position)

## Verification scheme = C2PA fragmented-BMFF Merkle tree

`c2pa.hash.bmff.v2` assertion in the init manifest carries the Merkle tree
definition (alg, init segment hash, root hashes). Each media fragment carries
a `uuid`/"merkle" box with the proof hashes for that fragment. Validation:
1. parse JUMBF manifest from init, verify the COSE_Sign1 claim signature once;
2. for each fragment: hash its covered bytes (per BMFF exclusions), combine with
   the fragment's proof hashes up to the Merkle root, compare to the assertion.

Fixtures downloaded 2026-06-30 from `https://ccavmedia-dd.akamaized.net/c2pa/<stream>/`.
