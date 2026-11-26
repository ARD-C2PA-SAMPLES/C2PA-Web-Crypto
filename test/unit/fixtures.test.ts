// Data-driven parity across ALL fixtures in streams.json (the original 5 plus
// the muxed / standalone-MP4 additions): manifest count, signature_info, and
// validation_state vs the WASM oracle. HLS uses fromBlobFragment; standalone MP4
// uses fromBlob.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { ORACLE_SETTINGS } from '../oracleSettings'
import type { ManifestStore, SignatureInfo } from '../../src/types'

interface Spec { init?: string, segments?: string[], mp4?: string }
const STREAMS: Record<string, Spec> = JSON.parse(readFileSync('test/fixtures/streams.json', 'utf8'))

// All streams now match the WASM oracle's validation_state, including cloudfront
// (its expired signer's RFC 3161 timestamp is honored only when the TSA chain is
// trusted; trust-off has no DigiCert-TS root, so it falls back to `now` → expired).
const KNOWN_VALIDATION_DELTAS = new Set<string>([])

function buf (rel: string): Uint8Array {
    return new Uint8Array(readFileSync(`test/fixtures/${rel}`))
}
function oracle (stream: string): { blob?: { manifestStore: ManifestStore }, initBlob?: { manifestStore: ManifestStore }, byStep?: Record<string, { manifestStore: ManifestStore }> } {
    return JSON.parse(readFileSync(`test/fixtures/${stream}/oracle.json`, 'utf8'))
}
function sig (s: SignatureInfo | null | undefined): unknown {
    return s ? { alg: s.alg ?? null, issuer: s.issuer ?? null, common_name: s.common_name ?? null, cert_serial_number: s.cert_serial_number ?? null, time: s.time ?? null } : null
}

// Focused RFC 3161 TSA-timestamp regression (trust verification off):
//  - cloudfront's signer is expired vs now and its DigiCert TSA is not a C2PA
//    root → the timestamp is not honored → Invalid.
//  - genai's expired ingredient carries a timestamp → honored → the active
//    manifest stays Valid (its own signer is still within validity).
//  - real_v1's expired ingredients carry no timestamp → Invalid.
test('TSA timestamp trust gates expired-signer validation (trust off)', async () => {
    const c2pa = await createC2pa({ settings: ORACLE_SETTINGS })
    const read = async (initRel: string, segRel: string): Promise<string | undefined> => {
        const r = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf(initRel)]), new Blob([buf(segRel)]))
        return (await r!.manifestStore()).validation_state
    }
    assert.equal(await read('cloudfront/init.mp4', 'cloudfront/seg-0.m4s'), 'Invalid', 'cloudfront: untrusted TSA → expired')
    assert.equal(await read('genai_v1/AVC540/init.mp4', 'genai_v1/AVC540/seg-00001.m4s'), 'Valid', 'genai: honored ingredient timestamp')
    assert.equal(await read('real_v1/AVC540/init.mp4', 'real_v1/AVC540/seg-00001.m4s'), 'Invalid', 'real_v1: expired ingredients, no timestamp')
})

for (const [stream, spec] of Object.entries(STREAMS)) {
    test(`${stream}: validation_state + manifest parity`, async () => {
        const c2pa = await createC2pa({ settings: ORACLE_SETTINGS })
        const o = oracle(stream)

        if (spec.mp4) {
            const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf(spec.mp4)]))
            assert.ok(reader, 'reader')
            const ours = await reader!.manifestStore()
            const want = o.blob!.manifestStore
            assert.equal(ours.active_manifest, want.active_manifest, 'active manifest')
            assert.equal(Object.keys(ours.manifests ?? {}).length, Object.keys(want.manifests ?? {}).length, 'manifest count')
            assert.equal(ours.validation_state, want.validation_state, 'validation_state')
            for (const [id, om] of Object.entries(want.manifests ?? {})) {
                if (om.signature_info) assert.deepEqual(sig(ours.manifests?.[id]?.signature_info), sig(om.signature_info), `sig ${id}`)
            }
            return
        }

        const init = buf(spec.init!)
        // structural: parse parity from a plain fromBlob(init)
        const initReader = await c2pa.reader.fromBlob('video/mp4', new Blob([init]))
        assert.ok(initReader, 'init reader')
        const initStore = await initReader!.manifestStore()
        assert.equal(Object.keys(initStore.manifests ?? {}).length, Object.keys(o.initBlob!.manifestStore.manifests ?? {}).length, 'manifest count')

        // validation_state per fragment
        for (const segPath of spec.segments!) {
            const seg = segPath.split('/').pop()!
            const reader = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([init]), new Blob([buf(segPath)]))
            assert.ok(reader, `${seg}: reader`)
            const ours = await reader!.manifestStore()
            if (!KNOWN_VALIDATION_DELTAS.has(stream)) {
                assert.equal(ours.validation_state, o.byStep![seg].manifestStore.validation_state, `${seg} validation_state`)
            }
        }
    })
}
