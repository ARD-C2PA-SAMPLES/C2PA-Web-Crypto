// C2PA end-entity certificate-profile enforcement regression (§14.5.1.1).
// The mandatory gate: EVERY conformant fixture signer must pass the profile check
// (a too-strict check would false-positive on real streams). Plus crafted-CertInfo
// cases for each violation class.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf, dataChild } from '../../src/jumbf/parseJumbf'
import { parseManifestStore } from '../../src/model/parseManifestStore'
import { decodeSign1, x5chain } from '../../src/cose/decodeSign1'
import { parseCertificate, type CertInfo } from '../../src/x509/parseCert'
import { checkCertificateProfile } from '../../src/x509/certProfile'

// ── Mandatory gate: every fixture signer (active + ingredients) is profile-valid ──
const FIXTURE_MANIFEST_FILES = [
    'genai_v1/AVC540/init.mp4', 'real_v1/AVC540/init.mp4', 'real_extend_v1/AVC540/init.mp4',
    'schattenflotte_v3/AVC540/init.mp4', 'gaza_v1/AVC540/init.mp4', 'c2pa5/init.mp4', 'gl1/init.mp4',
    'firefly_meta/init.mp4', 'cloudfront/init.mp4', 'nagr_s3/asset.mp4', 'nagr_nt/asset.mp4',
    'conformance/2.2/video-good.mp4', 'conformance/1.4/video-truepic.mp4', 'conformance/2.2/audio-good.m4a'
]

test('every conformant fixture signer passes the C2PA certificate profile', () => {
    let checked = 0
    for (const rel of FIXTURE_MANIFEST_FILES) {
        const p = `test/fixtures/${rel}`
        if (!existsSync(p)) continue
        const box = readC2paBox(new Uint8Array(readFileSync(p)))
        if (!box || box.purpose !== 'manifest') continue
        const store = parseManifestStore(parseJumbf(box.jumbf)!, box.jumbf)
        for (const m of store.manifests) {
            if (!m.signatureBox) continue
            const sig = dataChild(m.signatureBox, 'cbor')?.data
            if (!sig) continue
            const cert = parseCertificate(x5chain(decodeSign1(sig))[0])
            const r = checkCertificateProfile(cert)
            assert.equal(r.valid, true, `${rel} ${m.label}: unexpectedly invalid (${r.reason})`)
            checked++
        }
    }
    assert.ok(checked >= 20, `expected many signers checked, got ${checked}`)
})

// ── Crafted-CertInfo violation classes ───────────────────────────────────────────
function baseValidCert (): CertInfo {
    // A conformant RSA-2048 end-entity signer (mirrors the fixture Adobe/WDR leaves).
    return {
        serialNumber: '1', issuer: { attrs: {}, CN: 'Issuer' }, subject: { attrs: {}, CN: 'Signer' },
        notBefore: '2020-01-01T00:00:00+00:00', notAfter: '2030-01-01T00:00:00+00:00',
        spki: new Uint8Array(0), signatureAlgOid: '1.2.840.113549.1.1.11', tbs: new Uint8Array(0),
        signature: new Uint8Array(0), issuerDer: new Uint8Array([1, 2, 3]), subjectDer: new Uint8Array([4, 5, 6]),
        eku: ['1.3.6.1.5.5.7.3.4'], isCa: false, version: 3, hasEku: true,
        spkiAlgOid: '1.2.840.113549.1.1.1', rsaModulusBits: 2048,
        keyUsage: { digitalSignature: true, nonRepudiation: false, keyCertSign: false },
        hasAki: true, hasSki: true, hasUniqueId: false, unhandledCriticalExt: false
    }
}

test('the baseline conformant crafted cert is valid', () => {
    assert.equal(checkCertificateProfile(baseValidCert()).valid, true)
})

const cases: Array<[string, (c: CertInfo) => void, string]> = [
    ['v1 certificate', c => { c.version = 1 }, 'version'],
    ['unsupported signature algorithm', c => { c.signatureAlgOid = '1.2.840.113549.1.1.5' /* sha1WithRSA */ }, 'sigAlg'],
    ['disallowed EC curve', c => { c.spkiAlgOid = '1.2.840.10045.2.1'; c.ecCurveOid = '1.3.132.0.10' /* secp256k1 */; c.rsaModulusBits = undefined }, 'ecCurve'],
    ['RSA modulus < 2048', c => { c.rsaModulusBits = 1024 }, 'rsaModulus'],
    ['self-signed CA', c => { c.isCa = true; c.subjectDer = new Uint8Array([1, 2, 3]) /* == issuerDer */; c.hasSki = true }, 'selfSigned'],
    ['issuer/subject unique id present', c => { c.hasUniqueId = true }, 'uniqueId'],
    ['anyExtendedKeyUsage', c => { c.eku = ['2.5.29.37.0'] }, 'anyEku'],
    ['no allowed EKU', c => { c.eku = ['1.3.6.1.5.5.7.3.1' /* serverAuth only */] }, 'noAllowedEku'],
    ['timeStamping + another purpose (exclusivity)', c => { c.eku = ['1.3.6.1.5.5.7.3.8', '1.3.6.1.5.5.7.3.4'] }, 'ekuExclusivity'],
    ['non-CA leaf missing EKU', c => { c.hasEku = false; c.eku = [] }, 'missingEku'],
    ['missing KeyUsage', c => { c.keyUsage = undefined }, 'missingKeyUsage'],
    ['non-CA leaf with keyCertSign', c => { c.keyUsage = { digitalSignature: true, nonRepudiation: false, keyCertSign: true } }, 'keyCertSign'],
    ['manifest signer with nonRepudiation only (c2pa-rs #2972)', c => { c.keyUsage = { digitalSignature: false, nonRepudiation: true, keyCertSign: false } }, 'digitalSignature'],
    ['missing AKI', c => { c.hasAki = false }, 'missingAki'],
    ['unhandled critical extension', c => { c.unhandledCriticalExt = true }, 'unhandledCritical'],
    ['end-entity leaf flagged CA', c => { c.isCa = true /* issuerDer != subjectDer, so not self-signed */; c.hasSki = true }, 'leafIsCa']
]

test('a time-stamping cert may rely on nonRepudiation without digitalSignature', () => {
    const c = baseValidCert()
    c.eku = ['1.3.6.1.5.5.7.3.8']
    c.keyUsage = { digitalSignature: false, nonRepudiation: true, keyCertSign: false }
    assert.equal(checkCertificateProfile(c).valid, true)
})

for (const [name, mutate, reason] of cases) {
    test(`profile rejects: ${name} → ${reason}`, () => {
        const c = baseValidCert()
        mutate(c)
        const r = checkCertificateProfile(c)
        assert.equal(r.valid, false, `${name} should be invalid`)
        assert.equal(r.reason, reason, `${name} reason`)
    })
}
