// Independent coverage from the official C2PA public test files
// (github.com/c2pa-org/public-testfiles), spanning BOTH standard versions:
//   - 2.2/video/good/mp4/a.mp4  → conformance/2.2/video-good.mp4   (claim v2)
//   - 2.2/audio/good/m4a/a.m4a  → conformance/2.2/audio-good.m4a   (claim v2)
//   - legacy/1.4/video/mp4/truepic-…  → conformance/1.4/video-truepic.mp4 (claim v1)
// These are standalone (whole-file) assets read via fromBlob — not the captured
// WASM-oracle HLS streams — so they exercise our reader on independently-generated
// files. The samples.json catalog marks all three conformant (expected Valid under a
// timestamp-honoring trust config). We assert the outcomes we can confirm in trust-off
// without a local WASM oracle; see KNOWN-DELTAS.md for the documented boundary cases.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { scanBoxes } from '../../src/bmff/parseBoxes'
import { buildBmffTree } from '../../src/bmff/bmffTree'

function buf (rel: string): Uint8Array { return new Uint8Array(readFileSync(`test/fixtures/${rel}`)) }

// v2.2 video (Google LLC signer, claim signed 2025-09-19). This asserted `Valid` until
// the signer cert lapsed vs *now*; trust-off honors now, so it is Invalid on expiry
// alone — the same boundary already documented for the audio fixture below. Not a
// regression and not a divergence: c2pa-web 0.13.4 reports the identical two codes and
// Invalid for this file. Rather than pin a state that flips with the calendar, we assert
// the parse plus the exact reason, so any *assertion*-level regression still fails here.
test('conformance 2.2 video (good): reads, and is Invalid on signer expiry alone', async () => {
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf('conformance/2.2/video-good.mp4')]))
    assert.ok(reader, 'reader')
    const ms = await reader!.manifestStore()
    const am = ms.manifests?.[ms.active_manifest!]
    assert.equal(am?.claim_version, 2, 'claim v2')
    assert.ok(am?.signature_info?.issuer, 'signer present')
    const codes = new Set((ms.validation_status ?? []).map(s => s.code))
    assert.ok(codes.has('signingCredential.expired'), 'expired is the gating reason')
    assert.deepEqual(
        [...codes].filter(c => !c.startsWith('signingCredential.')),
        [],
        'nothing beyond the credential codes — no assertion/hash/structural failure'
    )
})

// v1.x Truepic video. Regression for the COSE text-label `"x5chain"` cert chain
// (this file carries the chain under the string key, not integer label 33); before
// the fix the active signature couldn't be parsed → claimSignature.missing → Invalid.
// A v1 claim needs no timestamp trust, so the validating Truepic token's genTime is
// honored and the (older) signer is valid at signing time → Valid.
test('conformance 1.4 video (good, Truepic): reads v1 claim + Valid via x5chain text label', async () => {
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf('conformance/1.4/video-truepic.mp4')]))
    assert.ok(reader, 'reader')
    const ms = await reader!.manifestStore()
    const am = ms.manifests?.[ms.active_manifest!]
    assert.equal(am?.claim_version, 1, 'claim v1')
    assert.equal(am?.signature_info?.issuer, 'Truepic', 'Truepic signer resolved (x5chain text label)')
    assert.equal(ms.validation_state, 'Valid')
})

// v2.2 audio (m4a, ISO-BMFF audio). We assert structural parse only — its signer cert
// is expired vs now and no TSA is trusted without `tsaTrust`, so trust-off reports
// Invalid (the cloudfront-class timestamp/trust boundary). The conformance
// catalog expects Valid under a timestamp-honoring config; we do not have a local WASM
// oracle to pin the trust-off state, so validation_state is intentionally not asserted.
test('conformance 2.2 audio (good): reads m4a BMFF + extracts signer', async () => {
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf('conformance/2.2/audio-good.m4a')]))
    assert.ok(reader, 'reader')
    const ms = await reader!.manifestStore()
    const am = ms.manifests?.[ms.active_manifest!]
    assert.equal(am?.claim_version, 2, 'claim v2')
    assert.ok(am?.signature_info?.issuer, 'signer present')
    assert.ok((am?.assertions ?? []).some(a => a.label.startsWith('c2pa.hash.bmff')), 'bmff hard binding present')
})

// Standalone whole-file BMFF hash regression (§18.6.2): the standalone (whole-file,
// no-Merkle) BMFF hard binding is verified. Tampering a byte inside mdat (covered by the
// whole-file hash, outside the C2PA manifest box and the exclusions) must flip the good
// asset to Invalid with assertion.bmffHash.mismatch.
test('conformance 2.2 video (tampered mdat): standalone BMFF hash mismatch → Invalid', async () => {
    const good = buf('conformance/2.2/video-good.mp4')
    const mdat = scanBoxes(good).find(b => b.type === 'mdat')
    assert.ok(mdat, 'mdat present')
    const tampered = new Uint8Array(good)
    tampered[mdat!.payloadStart + 32] ^= 0xff // flip a media-data byte (covered by the hash)
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([tampered]))
    const ms = await reader!.manifestStore()
    assert.equal(ms.validation_state, 'Invalid', 'tampered standalone asset must be Invalid')
    const codes = (ms.validation_status ?? []).map(s => s.code)
    assert.ok(codes.includes('assertion.bmffHash.mismatch'), `expected bmffHash.mismatch, got ${JSON.stringify(codes)}`)
})

// c2pa-rs `video1.mp4` (Apache-2.0): an independently-generated **standalone v1** asset
// carrying a JSON `stds.schema-org.CreativeWork`, a `c2pa.actions.v2`, and a **custom
// third-party** `my.assertion` — none of which our captured-oracle HLS fixtures exercise.
// Its whole-file `c2pa.hash.bmff.v2` uses NESTED-PATH + subset + flags exclusions
// (`/meta/iloc`, `/moov/…/stco`, `/moof/traf/tfhd`, `/moof/traf/trun`) — the §18.6
// exclusion breadth. This is the regression that pins that support: the whole-file BMFF hash
// now recomputes byte-exactly (its assertion verifies), every other assertion hash-verifies
// (assertion validation is a no-op), and the C2PA test signer is valid vs now → the asset reads **Valid** in
// trust-off. (Before the exclusion-breadth fix this reported `assertion.bmffHash.mismatch`.)
test('conformance video1 (c2pa-rs, nested exclusions): whole-file hash + assertions verify → Valid', async () => {
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf('conformance/video1-nested-exclusions.mp4')]))
    assert.ok(reader, 'reader')
    const ms = await reader!.manifestStore()
    const am = ms.manifests?.[ms.active_manifest!]
    assert.equal(am?.claim_version, 1, 'claim v1')
    assert.equal(am?.signature_info?.alg, 'Es256')
    assert.equal(am?.signature_info?.issuer, 'C2PA Test Signing Cert')
    const byLabel = new Map((am?.assertions ?? []).map(a => [a.label, a]))
    // JSON assertion carries kind:"Json"; the custom assertion's data is surfaced.
    assert.equal(byLabel.get('stds.schema-org.CreativeWork')?.kind, 'Json', 'JSON assertion kind')
    assert.ok(byLabel.has('my.assertion'), 'custom third-party assertion surfaced')
    assert.ok(byLabel.has('c2pa.actions.v2'), 'actions assertion surfaced')
    // The nested-path/subset/flags whole-file BMFF hash verifies + no assertion failure.
    const codes = (ms.validation_status ?? []).map(s => s.code)
    assert.ok(!codes.some(c => c.startsWith('assertion.')), `no assertion failures expected, got ${JSON.stringify(codes)}`)
    // Trust-off: a conformant asset with a valid (non-expired) test signer → Valid.
    assert.equal(ms.validation_state, 'Valid')
})

// Proves the nested-path + subset exclusion carves EXACTLY the right bytes (not that the
// hash vacuously passes): video1's `/moov/trak/mdia/minf/stbl/stco` is excluded with
// subset [offset 16 → end] (the absolute chunk-offset table), keeping only its 12-byte
// header. Tampering inside the excluded table stays Valid; tampering the included header,
// or media in mdat, flips to Invalid via assertion.bmffHash.mismatch.
test('conformance video1: subset exclusion carves the stco offset table precisely', async () => {
    const good = buf('conformance/video1-nested-exclusions.mp4')
    const tree = buildBmffTree(good)
    const stco = tree.boxesByPath.get('/moov/trak/mdia/minf/stbl/stco')?.[0]
    const mdat = tree.boxesByPath.get('/mdat')?.[0]
    assert.ok(stco && mdat, 'stco + mdat located')
    const stateAfter = async (offset: number): Promise<string | null | undefined> => {
        const t = new Uint8Array(good); t[offset] ^= 0xff
        const r = await (await createC2pa()).reader.fromBlob('video/mp4', new Blob([t]))
        return (await r!.manifestStore()).validation_state
    }
    // Inside the excluded subset (offset ≥ 16 within stco): not hashed → still Valid.
    assert.equal(await stateAfter(stco!.start + 20), 'Valid', 'excluded stco offset-table byte is not hashed')
    // The stco header (offset < 16) is NOT excluded → hashed → Invalid.
    assert.equal(await stateAfter(stco!.start + 10), 'Invalid', 'included stco header byte is hashed')
    // Media content in mdat is hashed → Invalid.
    assert.equal(await stateAfter(mdat!.start + 32), 'Invalid', 'mdat media byte is hashed')
})
