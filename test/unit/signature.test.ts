// Step 4 regression: signature_info parity vs the WASM oracle, and COSE_Sign1
// signature validity, across all manifests of all fixture streams.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import { parseManifestStore } from '../../src/model/parseManifestStore'
import { verifyManifestSignature } from '../../src/verify/verifyManifest'
import { decodeSign1, x5chain } from '../../src/cose/decodeSign1'
import { parseCertificate } from '../../src/x509/parseCert'
import { verifyCoseSign1 } from '../../src/cose/verify'
import { dataChild } from '../../src/jumbf/parseJumbf'
import type { ManifestStore, SignatureInfo } from '../../src/types'

const STREAMS = ['real_extend_v1', 'real_v1', 'schattenflotte_v3', 'genai_v1', 'gaza_v1']

async function ourStore (stream: string): Promise<ManifestStore> {
    const init = new Uint8Array(readFileSync(`test/fixtures/${stream}/AVC540/init.mp4`))
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlob('video/mp4', new Blob([init]))
    assert.ok(reader, `${stream}: reader`)
    return reader!.manifestStore()
}

function oracleStore (stream: string): ManifestStore {
    return JSON.parse(readFileSync(`test/fixtures/${stream}/oracle.json`, 'utf8')).initBlob.manifestStore
}

/** Normalize signature_info for comparison (drop nulls / order). */
function sig (s: SignatureInfo | null | undefined): unknown {
    if (!s) return null
    return {
        alg: s.alg ?? null,
        issuer: s.issuer ?? null,
        common_name: s.common_name ?? null,
        cert_serial_number: s.cert_serial_number ?? null,
        time: s.time ?? null
    }
}

for (const stream of STREAMS) {
    test(`${stream}: signature_info matches oracle for all manifests`, async () => {
        const ours = await ourStore(stream)
        const oracle = oracleStore(stream)
        for (const [id, om] of Object.entries(oracle.manifests ?? {})) {
            if (!om.signature_info) continue // only compare where the oracle reports one
            assert.deepEqual(sig(ours.manifests?.[id]?.signature_info), sig(om.signature_info), `manifest ${id}`)
        }
    })

    test(`${stream}: every manifest's COSE claim signature verifies`, async () => {
        const init = new Uint8Array(readFileSync(`test/fixtures/${stream}/AVC540/init.mp4`))
        const root = parseJumbf(readC2paBox(init)!.purpose === 'manifest' ? (readC2paBox(init) as { jumbf: Uint8Array }).jumbf : new Uint8Array(0))!
        const parsed = parseManifestStore(root)
        for (const m of parsed.manifests) {
            const v = await verifyManifestSignature(m, new Date().toISOString())
            assert.ok(v.signatureValid, `${m.label}: signature valid`)
        }
    })

    test(`${stream}: a tampered claim payload fails verification`, async () => {
        const init = new Uint8Array(readFileSync(`test/fixtures/${stream}/AVC540/init.mp4`))
        const root = parseJumbf((readC2paBox(init) as { jumbf: Uint8Array }).jumbf)!
        const m = parseManifestStore(root).manifests.at(-1)! // active
        const sign1 = decodeSign1(dataChild(m.signatureBox!, 'cbor')!.data!)
        const cert = parseCertificate(x5chain(sign1)[0])
        const tampered = new Uint8Array(m.claimRaw)
        tampered[tampered.length - 1] ^= 0xff // flip a byte of the signed claim
        assert.equal(await verifyCoseSign1(sign1, tampered, cert.spki), false, 'tampered claim must not verify')
    })
}
