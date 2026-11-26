// Comprehensive ManifestStore parity: full deep-equality of the entire `manifests`
// map (every manifest, every field — claim metadata, ingredients, thumbnails,
// signature_info, and every assertion's decoded data + kind) plus active_manifest,
// for EVERY stream, via the real verification path (fromBlob runs runVerification
// so signature_info is populated). Only the validation_status[] array and
// validation_state enum are excluded — validation_state is asserted separately in
// fixtures.test.ts (it needs fragment input), and we intentionally do not emit the
// full c2pa-rs validation_status code set. This guards against mapping regressions
// the selective projection in map.test.ts would miss (e.g. assertion `kind`).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { ORACLE_SETTINGS } from '../oracleSettings'
import type { ManifestStore } from '../../src/types'

interface Spec { init?: string, mp4?: string }
const STREAMS: Record<string, Spec> = JSON.parse(readFileSync('test/fixtures/streams.json', 'utf8'))

function buf (rel: string): Uint8Array { return new Uint8Array(readFileSync(`test/fixtures/${rel}`)) }

for (const [stream, spec] of Object.entries(STREAMS)) {
    test(`${stream}: full manifests map matches oracle`, async () => {
        const c2pa = await createC2pa({ settings: ORACLE_SETTINGS })
        const rel = spec.init ?? spec.mp4!
        const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf(rel)]))
        assert.ok(reader, 'reader')
        const ours = await reader!.manifestStore()
        const oj = JSON.parse(readFileSync(`test/fixtures/${stream}/oracle.json`, 'utf8'))
        const oracle: ManifestStore = (oj.initBlob ?? oj.blob).manifestStore
        assert.equal(ours.active_manifest, oracle.active_manifest, 'active_manifest')
        assert.deepEqual(ours.manifests, oracle.manifests, 'manifests')
    })
}
