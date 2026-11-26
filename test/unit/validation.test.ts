// Step 5 regression: validation_state parity vs the WASM oracle via the
// fromBlobFragment path (init + media fragment), plus fragment-tamper rejection.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { ORACLE_SETTINGS } from '../oracleSettings'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import { parseManifestStore, assertionByLabel } from '../../src/model/parseManifestStore'
import { decode } from '../../src/cbor/decode'
import { parseMerkleMaps, verifyFragment, verifyInitHash } from '../../src/bmff/merkle'
import type { BmffExclusion } from '../../src/bmff/bmffHash'

const STREAMS = ['real_extend_v1', 'real_v1', 'schattenflotte_v3', 'genai_v1', 'gaza_v1']
const SEGS = ['seg-00001.m4s', 'seg-00002.m4s', 'seg-00003.m4s'] as const

function fixture (stream: string, name: string): Uint8Array {
    return new Uint8Array(readFileSync(`test/fixtures/${stream}/AVC540/${name}`))
}

for (const stream of STREAMS) {
    test(`${stream}: fromBlobFragment validation_state matches oracle`, async () => {
        const oracle = JSON.parse(readFileSync(`test/fixtures/${stream}/oracle.json`, 'utf8'))
        const init = fixture(stream, 'init.mp4')
        const c2pa = await createC2pa({ settings: ORACLE_SETTINGS })
        for (const seg of SEGS) {
            const reader = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([init]), new Blob([fixture(stream, seg)]))
            assert.ok(reader, `${stream} ${seg}: reader`)
            const ours = (await reader!.manifestStore()).validation_state
            const want = oracle.byStep[seg].manifestStore.validation_state
            assert.equal(ours, want, `${stream} ${seg}`)
        }
    })

    test(`${stream}: init hash + every fragment's Merkle proof verify`, async () => {
        const init = fixture(stream, 'init.mp4')
        const store = parseManifestStore(parseJumbf(readC2paBox(init)!.purpose === 'manifest' ? (readC2paBox(init) as { jumbf: Uint8Array }).jumbf : new Uint8Array(0))!)
        const active = store.byLabel.get(store.activeLabel!)!
        const a = assertionByLabel(active, 'c2pa.hash.bmff.v3') ?? assertionByLabel(active, 'c2pa.hash.bmff.v2')
        assert.ok(a, 'bmff hash assertion')
        const data = decode(a!.raw) as Record<string, unknown>
        const exclusions = (data.exclusions as BmffExclusion[]) ?? []
        const maps = parseMerkleMaps(data)
        const alg = data.alg as string | undefined
        for (const seg of SEGS) {
            const fragment = fixture(stream, seg)
            assert.ok(await verifyFragment(fragment, maps, exclusions, alg), `${stream} ${seg} merkle`)
        }
        // init hash for the rendition the fragments belong to
        const { parseFragmentMerkle } = await import('../../src/bmff/merkle')
        const fm = parseFragmentMerkle(fixture(stream, 'seg-00001.m4s'))!
        const map = maps.find(m => m.uniqueId === fm.uniqueId && m.localId === fm.localId)!
        assert.ok(await verifyInitHash(init, map, exclusions, alg), `${stream} init hash`)
    })

    test(`${stream}: a tampered fragment fails validation`, async () => {
        const init = fixture(stream, 'init.mp4')
        const seg = fixture(stream, 'seg-00001.m4s')
        const tampered = new Uint8Array(seg)
        tampered[tampered.length - 1] ^= 0xff // corrupt mdat payload
        const c2pa = await createC2pa({ settings: ORACLE_SETTINGS })
        const reader = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([init]), new Blob([tampered]))
        assert.equal((await reader!.manifestStore()).validation_state, 'Invalid', 'tampered fragment must be Invalid')
    })
}
