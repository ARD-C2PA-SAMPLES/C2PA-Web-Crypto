// Step 6 regression: resolve thumbnail resources by JUMBF URI. real_v1 carries
// c2pa.thumbnail.claim.jpeg / c2pa.thumbnail.ingredient assertions.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { WebCryptoReader } from '../../src/reader/Reader'
import type { ManifestStore } from '../../src/types'

function readerFor (stream: string): WebCryptoReader {
    const init = new Uint8Array(readFileSync(`test/fixtures/${stream}/AVC540/init.mp4`))
    const r = WebCryptoReader.create({ init })
    assert.ok(r, `${stream}: reader`)
    return r!
}

test('real_v1: manifest/ingredient thumbnails resolve to JPEG bytes', async () => {
    const reader = readerFor('real_v1')
    const store = await reader.manifestStore() as ManifestStore

    // collect every thumbnail ResourceRef present (manifest + ingredient)
    const refs: string[] = []
    for (const m of Object.values(store.manifests ?? {})) {
        if (m.thumbnail?.identifier) refs.push(m.thumbnail.identifier)
        for (const ing of m.ingredients ?? []) {
            if (ing.thumbnail?.identifier) refs.push(ing.thumbnail.identifier)
        }
    }
    assert.ok(refs.length > 0, 'at least one thumbnail reference')

    for (const id of refs) {
        const bytes = await reader.resourceToBytes(id)
        assert.ok(bytes.length > 2, `${id}: non-empty`)
        // JPEG SOI marker
        assert.equal(bytes[0], 0xff, `${id}: JPEG byte 0`)
        assert.equal(bytes[1], 0xd8, `${id}: JPEG byte 1`)
    }
})

test('unknown resource URI resolves to empty bytes', async () => {
    const reader = readerFor('genai_v1')
    const bytes = await reader.resourceToBytes('self#jumbf=/c2pa/nope/c2pa.assertions/nope')
    assert.equal(bytes.length, 0)
})
