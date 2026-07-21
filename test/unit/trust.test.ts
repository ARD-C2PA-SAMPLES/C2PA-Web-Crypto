// Step 7 regression: validation_state parity vs the trust-ON WASM oracle
// (oracle-trust.json), with X.509 chain-to-anchor + allow-listed end-entity
// trust evaluation. Streams whose signer chains to a trust anchor (or is an
// allow-listed end-entity with its issuer present) become "Trusted".
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa, type Settings } from '../../src/createC2pa'

interface Spec { init?: string, segments?: string[], mp4?: string }
const STREAMS: Record<string, Spec> = JSON.parse(readFileSync('test/fixtures/streams.json', 'utf8'))

const TRUST_SETTINGS: Settings = {
    trust: {
        trustAnchors: readFileSync('test/fixtures/trust/anchors.pem', 'utf8'),
        allowedList: readFileSync('test/fixtures/trust/allowed.sha256.txt', 'utf8'),
        trustConfig: readFileSync('test/fixtures/trust/store.cfg', 'utf8')
    },
    verify: { verifyTrust: true }
}

function buf (rel: string): Uint8Array {
    return new Uint8Array(readFileSync(`test/fixtures/${rel}`))
}

for (const [stream, spec] of Object.entries(STREAMS)) {
    test(`${stream}: trust-on validation_state matches oracle`, async () => {
        const o = JSON.parse(readFileSync(`test/fixtures/${stream}/oracle-trust.json`, 'utf8'))
        const c2pa = await createC2pa({ settings: TRUST_SETTINGS })

        if (spec.mp4) {
            const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf(spec.mp4)]))
            assert.equal((await reader!.manifestStore()).validation_state, o.blob.validation_state)
            return
        }
        const init = buf(spec.init!)
        for (const segPath of spec.segments!) {
            const seg = segPath.split('/').pop()!
            const reader = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([init]), new Blob([buf(segPath)]))
            assert.equal((await reader!.manifestStore()).validation_state, o.byStep[seg].validation_state, `${seg}`)
        }
    })
}

test('trusted signer reports no untrusted status; untrusted signer does', async () => {
    const c2pa = await createC2pa({ settings: TRUST_SETTINGS })
    // cloudfront → Trusted, schattenflotte → Valid (untrusted)
    const trusted = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf('cloudfront/init.mp4')]), new Blob([buf('cloudfront/seg-0.m4s')]))
    const ts = await trusted!.manifestStore()
    assert.equal(ts.validation_state, 'Trusted')
    assert.ok(!(ts.validation_status ?? []).some(s => s.code === 'signingCredential.untrusted'), 'no untrusted code when trusted')

    // schattenflotte: claim signer trusted (allow-list) but a present CAWG identity is
    // untrusted → the fork reports the DIFFERENTIATED `cawg.identity.untrusted` code and
    // the untrusted identity gates the state to Valid (never Trusted).
    const untrusted = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf('schattenflotte_v3/AVC540/init.mp4')]), new Blob([buf('schattenflotte_v3/AVC540/seg-00001.m4s')]))
    const us = await untrusted!.manifestStore()
    assert.equal(us.validation_state, 'Valid')
    assert.ok((us.validation_status ?? []).some(s => s.code === 'cawg.identity.untrusted'), 'cawg.identity.untrusted code when the identity is not trusted')
})

test('cawgTrust supplied → CAWG identity trusted → Trusted (fixed WASM fork parity)', async () => {
    // The fixed fork (c2pa-rs "cawg-untrusted-differentiation") honors the caller's
    // cawg_trust for the X.509 identity signer. When a dedicated CAWG trust list is
    // supplied whose allow-list contains the WDR signer cert, the CAWG identity is trusted
    // (a success — cawg.identity.trusted lives in validation_results v2, not the flat
    // validation_status), it does NOT gate, and — the claim signer also being trusted —
    // the manifest reaches Trusted. (Without cawgTrust the identity is untrusted and gates
    // to Valid — see the "trusted signer …" test and the trust-on oracle parity above.)
    const settings: Settings = {
        ...TRUST_SETTINGS,
        cawgTrust: {
            trustAnchors: readFileSync('test/fixtures/trust/anchors.pem', 'utf8'),
            allowedList: readFileSync('test/fixtures/trust/allowed.sha256.txt', 'utf8'),
            trustConfig: readFileSync('test/fixtures/trust/store.cfg', 'utf8')
        }
    }
    const c2pa = await createC2pa({ settings })
    const reader = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf('schattenflotte_v3/AVC540/init.mp4')]), new Blob([buf('schattenflotte_v3/AVC540/seg-00001.m4s')]))
    const s = await reader!.manifestStore()
    assert.equal(s.validation_state, 'Trusted', 'cawgTrust that allow-lists the identity signer → Trusted')
    assert.ok(!(s.validation_status ?? []).some(st => st.code === 'cawg.identity.untrusted'), 'no cawg.identity.untrusted when the identity is trusted')
})

test('cawg.identity (x509.cose) transforms to signature_info matching the oracle', async () => {
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([buf('schattenflotte_v3/AVC540/init.mp4')]))
    const store = await reader!.manifestStore()
    const active = store.manifests![store.active_manifest!]
    const cawg = (active.assertions ?? []).find(a => a.label === 'cawg.identity')
    assert.ok(cawg, 'cawg.identity present on active manifest')
    const oracle = JSON.parse(readFileSync('test/fixtures/schattenflotte_v3/oracle.json', 'utf8'))
        .initBlob.manifestStore.manifests[store.active_manifest!].assertions.find((a: { label: string }) => a.label === 'cawg.identity')
    assert.deepEqual(cawg!.data, oracle.data, 'cawg.identity data matches oracle')
})
