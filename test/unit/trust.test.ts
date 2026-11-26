// Step 7 regression: validation_state parity vs the trust-ON WASM oracle
// (oracle-trust.json), with X.509 chain-to-anchor + allow-listed end-entity
// trust evaluation. Streams whose signer chains to a trust anchor (or is an
// allow-listed end-entity with its issuer present) become "Trusted".
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa, type Settings } from '../../src/createC2pa'
import { parseCertificate } from '../../src/x509/parseCert'
import { parsePemCertificates } from '../../src/x509/trust'
import { ORACLE_SETTINGS, ORACLE_TRUST_SETTINGS } from '../oracleSettings'

interface Spec { init?: string, segments?: string[], mp4?: string }
const STREAMS: Record<string, Spec> = JSON.parse(readFileSync('test/fixtures/streams.json', 'utf8'))

const TRUST_SETTINGS: Settings = ORACLE_TRUST_SETTINGS

function buf (rel: string): Uint8Array {
    return new Uint8Array(readFileSync(`test/fixtures/${rel}`))
}

// The C2PA list doubling as the CAWG identity trust list (bridge
// `enableCawgIdentityTrustVerification`), captured into oracle-trust-cawg.json.
const CAWG_TRUST_SETTINGS: Settings = { ...TRUST_SETTINGS, cawgTrust: TRUST_SETTINGS.trust }

const flat = (s: { validation_status?: Array<{ code: string, url?: string | null }> | null }): string[] =>
    (s.validation_status ?? []).map(v => `${v.code} @ ${v.url ?? ''}`).sort()

for (const [file, settings] of [['oracle-trust.json', TRUST_SETTINGS], ['oracle-trust-cawg.json', CAWG_TRUST_SETTINGS]] as const) {
    for (const [stream, spec] of Object.entries(STREAMS)) {
        test(`${stream}: ${file} validation_state and status match`, async () => {
            const o = JSON.parse(readFileSync(`test/fixtures/${stream}/${file}`, 'utf8'))
            const c2pa = await createC2pa({ settings })

            if (spec.mp4) {
                const s = await (await c2pa.reader.fromBlob('video/mp4', new Blob([buf(spec.mp4)])))!.manifestStore()
                assert.equal(s.validation_state, o.blob.validation_state)
                assert.deepEqual(flat(s), flat(o.blob))
                return
            }
            const init = buf(spec.init!)
            for (const segPath of spec.segments!) {
                const seg = segPath.split('/').pop()!
                const s = await (await c2pa.reader.fromBlobFragment('video/mp4', new Blob([init]), new Blob([buf(segPath)])))!.manifestStore()
                assert.equal(s.validation_state, o.byStep[seg].validation_state, `${seg}`)
                assert.deepEqual(flat(s), flat(o.byStep[seg]), `${seg}`)
            }
        })
    }
}

test('trusted signer reports no untrusted status; untrusted signer does', async () => {
    const c2pa = await createC2pa({ settings: TRUST_SETTINGS })
    // cloudfront's signer IS trusted (no untrusted code); its state is nonetheless
    // Invalid because the `c2pa.created` action lacks a digitalSourceType (§18.15.4.5,
    // gating since c2pa-rs 0.90). The point of this test is the trust evaluation,
    // i.e. the absence of the untrusted code.
    const trusted = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf('cloudfront/init.mp4')]), new Blob([buf('cloudfront/seg-0.m4s')]))
    const ts = await trusted!.manifestStore()
    assert.equal(ts.validation_state, 'Invalid')
    assert.ok(!(ts.validation_status ?? []).some(s => s.code === 'signingCredential.untrusted'), 'no untrusted code when trusted')

    // schattenflotte: claim signer trusted (allow-list) but a present CAWG identity is
    // untrusted → `cawg.x509.credential.untrusted` (CAWG Identity 1.3, c2pa-rs >= 0.91),
    // and the untrusted identity gates the state to Valid (never Trusted).
    const untrusted = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf('schattenflotte_v3/AVC540/init.mp4')]), new Blob([buf('schattenflotte_v3/AVC540/seg-00001.m4s')]))
    const us = await untrusted!.manifestStore()
    assert.equal(us.validation_state, 'Valid')
    assert.ok((us.validation_status ?? []).some(s => s.code === 'cawg.x509.credential.untrusted'), 'cawg.x509.credential.untrusted when the identity is not trusted')
})

test('cawgTrust supplied → CAWG identity trusted → Trusted', async () => {
    // A dedicated CAWG trust list whose allow-list contains the WDR signer cert trusts the
    // X.509 identity (`cawg.x509.credential.trusted` is a v2 success, not in the flat
    // validation_status). It does NOT gate, and, the claim signer also being trusted, the
    // manifest reaches Trusted. Without cawgTrust the identity gates to Valid.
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
    assert.ok(!(s.validation_status ?? []).some(st => st.code === 'cawg.x509.credential.untrusted'), 'no cawg.x509.credential.untrusted when the identity is trusted')
})

test('timestamps are trusted only via tsaTrust; verifyTimestampTrust:false honors any validating TSA', async () => {
    // cloudfront's signer expired after signing; only a trusted DigiCert timestamp keeps it valid.
    const pems = readFileSync('test/fixtures/trust/anchors.pem', 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)!
    const nonDigicert = pems.filter(p => !parseCertificate(parsePemCertificates(p)[0]).subject.O?.includes('DigiCert')).join('\n')
    const expiredOn = async (settings: Settings): Promise<boolean> => {
        const c2pa = await createC2pa({ settings })
        const s = await (await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf('cloudfront/init.mp4')]), new Blob([buf('cloudfront/seg-0.m4s')])))!.manifestStore()
        return (s.validation_status ?? []).some(v => v.code === 'signingCredential.expired')
    }
    assert.equal(await expiredOn({}), true, 'no tsaTrust → no TSA trusted → expired vs now (as c2pa-rs)')
    assert.equal(await expiredOn(ORACLE_SETTINGS), false, 'a tsaTrust list with DigiCert trusts the timestamp')
    assert.equal(await expiredOn({ tsaTrust: { trustAnchors: nonDigicert } }), true, 'tsaTrust without DigiCert → timestamp untrusted → expired vs now')
    assert.equal(await expiredOn({ tsaTrust: { trustAnchors: nonDigicert }, verify: { verifyTimestampTrust: false } }), false, 'timestamp trust check disabled')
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
