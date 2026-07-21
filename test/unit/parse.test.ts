// Step 2 regression: BMFF → C2PA box → JUMBF → claim/assertions parse parity
// against the WASM oracle, across all fixture streams.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf, childByType } from '../../src/jumbf/parseJumbf'
import { decode } from '../../src/cbor/decode'

const STREAMS = ['real_extend_v1', 'real_v1', 'schattenflotte_v3', 'genai_v1', 'gaza_v1']

function parseInit (stream: string) {
    const init = new Uint8Array(readFileSync(`test/fixtures/${stream}/AVC540/init.mp4`))
    const c2pa = readC2paBox(init)
    assert.ok(c2pa && c2pa.purpose === 'manifest', `${stream}: C2PA manifest box`)
    const root = parseJumbf(c2pa.jumbf)
    assert.ok(root && root.type === 'c2pa', `${stream}: JUMBF c2pa store`)
    return root!
}

for (const stream of STREAMS) {
    test(`${stream}: manifest count + active assertions match oracle`, () => {
        const oracle = JSON.parse(readFileSync(`test/fixtures/${stream}/oracle.json`, 'utf8'))
        const oms = oracle.initBlob.manifestStore
        const root = parseInit(stream)

        const manifests = root.children.filter(m => m.label)
        const oracleIds = Object.keys(oms.manifests ?? {})
        assert.equal(manifests.length, oracleIds.length, 'manifest count')

        // every oracle manifest id is present in our parse
        const ourIds = new Set(manifests.map(m => m.label))
        for (const id of oracleIds) assert.ok(ourIds.has(id), `manifest ${id} present`)

        // active manifest: non-ingredient assertion labels match the oracle's
        // (the oracle lifts c2pa.ingredient.* assertions into `ingredients`).
        const active = manifests.find(m => m.label === oms.active_manifest)
        assert.ok(active, 'active manifest parsed')
        const ours = (childByType(active!, 'c2as')?.children ?? [])
            .map(a => a.label)
            .filter((l): l is string => !!l && !l.startsWith('c2pa.ingredient'))
            .sort()
        const oracleLabels = (oms.manifests[oms.active_manifest].assertions ?? [])
            .map((a: { label: string }) => a.label)
            .filter((l: string) => !l.startsWith('c2pa.ingredient'))
            .sort()
        assert.deepEqual(ours, oracleLabels, 'active non-ingredient assertion labels')
    })

    test(`${stream}: every assertion + claim + signature decodes`, () => {
        const root = parseInit(stream)
        for (const m of root.children.filter(m => m.label)) {
            const claimBox = childByType(m, 'c2cl')
            assert.ok(claimBox, `${m.label}: claim box`)
            const claimData = claimBox!.children.find(c => c.dataType === 'cbor')?.data
            assert.ok(claimData && (decode(claimData) as object), `${m.label}: claim decodes`)

            const store = childByType(m, 'c2as')
            assert.ok(store, `${m.label}: assertion store`)
            for (const a of store!.children) {
                const data = a.children.find(c => c.dataType === 'cbor' || c.dataType === 'json')
                if (data?.dataType === 'cbor') {
                    assert.doesNotThrow(() => decode(data.data!), `${m.label}/${a.label}: cbor decodes`)
                }
            }

            const sig = childByType(m, 'c2cs')
            assert.ok(sig?.children.find(c => c.dataType === 'cbor')?.data, `${m.label}: signature box`)
        }
    })
}
