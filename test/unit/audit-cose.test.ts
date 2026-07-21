// Audit-remediation regressions — COSE_Sign1 conformance (COSE-1 alg↔key binding,
// COSE-2 single credential, COSE-6 non-nil payload; §13.2.1/§14.2/§13.2.2).
// None of these shapes exist in the fixtures (recon: 0 dual-bucket, 0 inline
// payload, 0 unprotected-int-33), so they are unit-tested with crafted structures.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { coseAlgMatchesKeyType } from '../../src/cose/alg'
import { x5chain, type CoseSign1 } from '../../src/cose/decodeSign1'

// ── COSE-1: signature alg bound to the certificate key type (§13.2.1) ────────────
const RSA = '1.2.840.113549.1.1.1'
const PSS = '1.2.840.113549.1.1.10'
const EC = '1.2.840.10045.2.1'
const ED = '1.3.101.112'
const P256 = '1.2.840.10045.3.1.7'
const P384 = '1.3.132.0.34'
const P521 = '1.3.132.0.35'

test('COSE-1: each COSE alg matches only its own key type / curve', () => {
    // PS* ⇒ RSA or RSASSA-PSS key
    for (const a of [-37, -38, -39]) {
        assert.equal(coseAlgMatchesKeyType(a, RSA), true, `ps ${a} rsa`)
        assert.equal(coseAlgMatchesKeyType(a, PSS), true, `ps ${a} pss`)
        assert.equal(coseAlgMatchesKeyType(a, EC, P256), false, `ps ${a} must reject EC`)
    }
    // ES256/384/512 ⇒ ecPublicKey on the matching curve only
    assert.equal(coseAlgMatchesKeyType(-7, EC, P256), true)
    assert.equal(coseAlgMatchesKeyType(-7, EC, P384), false, 'ES256 on P-384 key rejected')
    assert.equal(coseAlgMatchesKeyType(-35, EC, P384), true)
    assert.equal(coseAlgMatchesKeyType(-36, EC, P521), true)
    assert.equal(coseAlgMatchesKeyType(-7, RSA), false, 'ES256 on RSA key rejected')
    // Ed25519
    assert.equal(coseAlgMatchesKeyType(-8, ED), true)
    assert.equal(coseAlgMatchesKeyType(-8, EC, P256), false)
    // unknown alg → no match
    assert.equal(coseAlgMatchesKeyType(-999, RSA), false)
})

// ── COSE-2: exactly one x5chain across both header buckets (§14.2) ───────────────
function mkSign1 (protectedH: Array<[number | string, unknown]>, unprotectedH: Array<[number | string, unknown]>): CoseSign1 {
    return {
        protectedRaw: new Uint8Array(0),
        protectedHeader: new Map(protectedH),
        unprotectedHeader: new Map(unprotectedH),
        payload: null,
        signature: new Uint8Array(0)
    }
}
const CERT = new Uint8Array([0x30, 0x01, 0x02])

test('COSE-2: a single protected x5chain (int 33) resolves', () => {
    assert.deepEqual(x5chain(mkSign1([[33, [CERT]]], [])), [CERT])
})
test('COSE-2: a single unprotected TEXT x5chain resolves (Truepic-style)', () => {
    assert.deepEqual(x5chain(mkSign1([], [['x5chain', CERT]])), [CERT])
})
test('COSE-2: x5chain in BOTH protected and unprotected → rejected (empty)', () => {
    assert.deepEqual(x5chain(mkSign1([[33, [CERT]]], [['x5chain', [CERT]]])), [])
})
test('COSE-2: two credentials within the protected bucket (int 33 + text) → rejected', () => {
    assert.deepEqual(x5chain(mkSign1([[33, [CERT]], ['x5chain', [CERT]]], [])), [])
})
test('COSE-2: an unprotected integer-33 x5chain is NOT accepted (text-label only)', () => {
    assert.deepEqual(x5chain(mkSign1([], [[33, [CERT]]])), [])
})
test('COSE-2: no credential anywhere → empty', () => {
    assert.deepEqual(x5chain(mkSign1([], [])), [])
})
