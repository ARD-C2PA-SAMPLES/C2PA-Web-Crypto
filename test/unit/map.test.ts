// Step 3 regression: structural ManifestStore parity vs the WASM oracle.
//
// Full deep-equality (claim metadata, ingredients, thumbnail, and decoded
// assertion `data` — including both cawg.identity forms) for the ACTIVE manifest
// and for ALL manifests of every stream, including the deep real-world chains
// (real_v1/real_extend_v1). Assertion `data` is compared order-independently, so
// the cosmetic JSON key reordering c2pa-rs applies to third-party actions
// (e.g. `parameters` map keys) is not a delta.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { WebCryptoReader } from '../../src/reader/Reader'
import type { Manifest, ManifestStore } from '../../src/types'

const STREAMS = ['schattenflotte_v3', 'genai_v1', 'gaza_v1', 'real_extend_v1', 'real_v1']

async function ourStore (stream: string): Promise<ManifestStore> {
    const init = new Uint8Array(readFileSync(`test/fixtures/${stream}/AVC540/init.mp4`))
    const reader = WebCryptoReader.create({ init })
    assert.ok(reader, `${stream}: reader`)
    return reader!.manifestStore()
}

function oracleStore (stream: string): ManifestStore {
    return JSON.parse(readFileSync(`test/fixtures/${stream}/oracle.json`, 'utf8')).initBlob.manifestStore
}

/** Comparable projection of a manifest. `withData` includes decoded assertion data. */
function project (m: Manifest, withData: boolean): unknown {
    const assertions = (m.assertions ?? []).map(a => ({
        label: a.label,
        instance: a.instance ?? null,
        created: a.created === true,
        kind: a.kind ?? null,
        // Both cawg.identity forms (x509.cose and the ICA verifiable-credential
        // form) are now transformed to match the oracle, so their data is compared.
        ...(withData ? { data: a.data } : {})
    }))
    const ingredients = (m.ingredients ?? []).map(i => ({
        label: i.label ?? null,
        title: i.title ?? null,
        format: i.format ?? null,
        instance_id: i.instance_id ?? null,
        relationship: i.relationship ?? null,
        active_manifest: i.active_manifest ?? null,
        thumbnail: i.thumbnail ?? null
    }))
    return {
        claim_version: m.claim_version ?? null,
        claim_generator: m.claim_generator ?? null,
        claim_generator_info: m.claim_generator_info ?? null,
        instance_id: m.instance_id ?? null,
        title: m.title ?? null,
        format: m.format ?? null,
        thumbnail: m.thumbnail ?? null,
        assertions,
        ingredients
    }
}

for (const stream of STREAMS) {
    test(`${stream}: active manifest full parity`, async () => {
        const ours = await ourStore(stream)
        const oracle = oracleStore(stream)
        assert.equal(ours.active_manifest, oracle.active_manifest, 'active manifest id')
        const id = oracle.active_manifest!
        assert.deepEqual(project(ours.manifests![id], true), project(oracle.manifests![id], true))
    })

    test(`${stream}: all manifests full parity`, async () => {
        const ours = await ourStore(stream)
        const oracle = oracleStore(stream)
        const oracleIds = Object.keys(oracle.manifests ?? {})
        assert.equal(Object.keys(ours.manifests ?? {}).length, oracleIds.length, 'manifest count')
        for (const id of oracleIds) {
            assert.ok(ours.manifests?.[id], `${id} present`)
            assert.deepEqual(project(ours.manifests![id], true), project(oracle.manifests![id], true), `manifest ${id}`)
        }
    })
}
