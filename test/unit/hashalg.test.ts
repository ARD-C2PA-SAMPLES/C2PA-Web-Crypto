// Hash-algorithm strictness regression (§15.4/§13.1): strict alg selection, claim-alg
// fallback, non-BMFF hard-binding guard (§15.12), and malformed BMFF exclusions
// (§15.12.2). Fixtures all use sha256 + non-empty exclusions + BMFF+Merkle bindings,
// so every check is a no-op for them; these synthesize the failing conditions.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { webcryptoDigestForC2pa } from '../../src/bmff/bmffHash'
import { verifyInitHash, parseFragmentMerkle, UnsupportedAlgError, parseMerkleMaps, type MerkleMap } from '../../src/bmff/merkle'
import { unverifiedHardBindingCode } from '../../src/verify/structuralChecks'
import { bmffHashAssertion } from '../../src/verify/verify'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import { parseManifestStore, assertionByLabel, type ParsedManifest } from '../../src/model/parseManifestStore'
import { decode } from '../../src/cbor/decode'

// ── A. Strict alg resolver — no silent SHA-256 default ───────────────────────────
test('webcryptoDigestForC2pa maps only the §13.1 allowed algs, else null', () => {
    assert.equal(webcryptoDigestForC2pa('sha256'), 'SHA-256')
    assert.equal(webcryptoDigestForC2pa('sha384'), 'SHA-384')
    assert.equal(webcryptoDigestForC2pa('sha512'), 'SHA-512')
    assert.equal(webcryptoDigestForC2pa('SHA256'), 'SHA-256') // case-insensitive
    for (const bad of ['sha3-256', 'md5', 'sha1', '', undefined]) {
        assert.equal(webcryptoDigestForC2pa(bad), null, `${bad} must be unsupported`)
    }
})

function genaiMaps (): { init: Uint8Array, maps: MerkleMap[], map: MerkleMap, exclusions: any[] } {
    const init = new Uint8Array(readFileSync('test/fixtures/genai_v1/AVC540/init.mp4'))
    const box = readC2paBox(init) as { jumbf: Uint8Array }
    const store = parseManifestStore(parseJumbf(box.jumbf)!, box.jumbf)
    const active = store.byLabel.get(store.activeLabel!)!
    const a = assertionByLabel(active, 'c2pa.hash.bmff.v3')!
    const d = decode(a.raw) as Record<string, unknown>
    const maps = parseMerkleMaps(d)
    // The init belongs to one rendition — pick its map via a fragment's uniqueId/localId.
    const seg = new Uint8Array(readFileSync('test/fixtures/genai_v1/AVC540/seg-00001.m4s'))
    const fm = parseFragmentMerkle(seg)!
    const map = maps.find(m => m.uniqueId === fm.uniqueId && m.localId === fm.localId)!
    return { init, maps, map, exclusions: (d.exclusions as any[]) }
}

// A end-to-end (hash path): an unsupported alg throws instead of defaulting to SHA-256.
test('verifyInitHash throws UnsupportedAlgError for an unsupported map alg', async () => {
    const { init, map, exclusions } = genaiMaps()
    await assert.rejects(() => verifyInitHash(init, { ...map, alg: 'md5' }, exclusions, undefined, undefined), UnsupportedAlgError)
})

// ── B. Claim-alg fallback — a map/assertion without alg resolves via the claim ───
test('verifyInitHash resolves via the claim alg when map+assertion omit it', async () => {
    const { init, map: matched, exclusions } = genaiMaps()
    const map = { ...matched, alg: undefined } // strip the per-map alg
    // No assertion alg, claim alg = sha256 → resolves SHA-256 → init hash still verifies.
    assert.equal(await verifyInitHash(init, map, exclusions, undefined, 'sha256'), true)
    // No alg anywhere → unsupported (proves there is no silent default).
    await assert.rejects(() => verifyInitHash(init, map, exclusions, undefined, undefined), UnsupportedAlgError)
})

// ── C. Non-BMFF active hard binding is not silently Valid ────────────────────────
test('unverifiedHardBindingCode maps boxes/data/collection to a mismatch, bmff to null', () => {
    assert.equal(unverifiedHardBindingCode('c2pa.hash.boxes'), 'assertion.boxesHash.mismatch')
    assert.equal(unverifiedHardBindingCode('c2pa.hash.data'), 'assertion.dataHash.mismatch')
    assert.equal(unverifiedHardBindingCode('c2pa.hash.collection.data'), 'assertion.collectionHash.mismatch')
    // BMFF is verified by the Merkle/standalone path, not this guard.
    assert.equal(unverifiedHardBindingCode('c2pa.hash.bmff.v3'), null)
    assert.equal(unverifiedHardBindingCode('c2pa.actions.v2'), null)
})

// ── D. Malformed BMFF exclusions (§15.12.2) ──────────────────────────────────────
/** Minimal ParsedManifest carrying a single bmff-hash assertion with the given raw CBOR. */
function manifestWithBmff (rawCbor: Uint8Array): ParsedManifest {
    const box: any = { type: '', typeUuid: new Uint8Array(0), children: [], range: { start: 0, end: 0 } }
    return {
        label: 'urn:c2pa:M', claimVersion: 2, isUpdateManifest: false,
        claim: { version: 2, alg: 'sha256', createdAssertions: [], gatheredAssertions: [], redactedAssertions: [], raw: {} },
        claimRaw: new Uint8Array(0),
        assertions: [{ label: 'c2pa.hash.bmff.v3', dataType: 'cbor', raw: rawCbor, decoded: {}, box }],
        box, claimBox: box, assertionStoreBox: box, signatureBox: undefined
    }
}
// CBOR map { "exclusions": <arr> } hand-encoded (the lib has no CBOR encoder).
const EXCLUSIONS_KEY = [0x6a, ...[...'exclusions'].map(c => c.charCodeAt(0))] // text(10) "exclusions"

test('bmffHashAssertion flags an empty exclusions array as malformed', () => {
    const raw = new Uint8Array([0xa1, ...EXCLUSIONS_KEY, 0x80]) // { exclusions: [] }
    const bmff = bmffHashAssertion(manifestWithBmff(raw))
    assert.ok(bmff)
    assert.equal(bmff!.malformed, true)
})

test('bmffHashAssertion does not flag a non-empty exclusions array', () => {
    // { exclusions: [ {} ] } → 0xa1 key 0x81(array 1) 0xa0(empty map)
    const raw = new Uint8Array([0xa1, ...EXCLUSIONS_KEY, 0x81, 0xa0])
    const bmff = bmffHashAssertion(manifestWithBmff(raw))
    assert.ok(bmff)
    assert.equal(bmff!.malformed, false)
})
