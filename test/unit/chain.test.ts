// Trust-chain regression (§14.5.1.2): RFC 5280 §6 chain constraints, the P-521 ECDSA
// DER-length fix, and x5chain protected-header precedence.
// Cert material generated offline with openssl and embedded as DER:
//   ROOT (CA) → INTER (CA:FALSE, non-CA) → LEAF   — a chain a correct validator rejects
//   R521 (P-521 CA) → CHILD (ES512-signed)         — exercises the long-form DER length
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { buildTrustStore, evaluateTrust, ecdsaDerToRaw, verifyCertSignedBy, parsePemCertificates } from '../../src/x509/trust'
import { tsaTrustStore } from '../../src/x509/verifyTimestamp'
import { parseCertificate } from '../../src/x509/parseCert'
import { x5chain, type CoseSign1 } from '../../src/cose/decodeSign1'

const B64 = {
    ROOT: 'MIIBlDCCATmgAwIBAgIUZE6TwUa3GDu2Othkd/TuzGIRdn8wCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI2MDcwMTE1NDkzOVoXDTQwMDMwOTE1NDkzOVowFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7Bdj7zwYvipdax5jneKIvzX2dcek6HYtKR0LdhIX062Z9Hs2Z1GNKN3eQuxsnOdr4xzsSUKZJkE9AQVh4jTkMqNjMGEwHwYDVR0jBBgwFoAUEQhplsNOWRFRqi5AtsVRm52IQswwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFBEIaZbDTlkRUaouQLbFUZudiELMMAoGCCqGSM49BAMCA0kAMEYCIQCvu4TsUZgmRBBD5SM7wtAABzKAbmNfDlkljh7tf98C+AIhALzdkP3I1oUa+VsEq4kJIVMqKtrRy0w7fvXlzQbo4G/1',
    INTER: 'MIIBlzCCAT2gAwIBAgIUXaguwk3gQThG7Uc+d0I6UT02yPgwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMVGVzdCBSb290IENBMB4XDTI2MDcwMTE1NDkzOVoXDTM3MDYxMzE1NDkzOVowHjEcMBoGA1UEAwwTTm9uLUNBIEludGVybWVkaWF0ZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIU9VBl5wSzb+g2SjSMPMGpn477jLIt/fvfJWE4r9ddUmSmynfdwakaXr2tYvSUWZQnEXqhrRYqK00bz3oe0XIijYDBeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMB0GA1UdDgQWBBTJSn662Rh20WNrKABjqcea6As3cTAfBgNVHSMEGDAWgBQRCGmWw05ZEVGqLkC2xVGbnYhCzDAKBggqhkjOPQQDAgNIADBFAiEAkul9o4aM2ZVngBi9oX9Uf7oEu2fQ1dbAyOsaqbU5flACIE/drjU6IYq10lUmG8FOA6/vxxFsbB6V2foR5o5CWpU+',
    LEAF: 'MIIBqDCCAU6gAwIBAgIUL2LQL8qDz0241gCzVsYTN5J4L90wCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTTm9uLUNBIEludGVybWVkaWF0ZTAeFw0yNjA3MDExNTQ5MzlaFw0zNDA5MTcxNTQ5MzlaMBYxFDASBgNVBAMMC0ZvcmdlZCBMZWFmMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENqkKHa1pv7ZT0Lr6FjhiMXLET93GkH7H87oUoyRUumni7FXcNoO+8U1S5RZqk/sX2T5Clzv3vcxaFfYcXnv69aNyMHAwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwQwHQYDVR0OBBYEFJKhpgB8VDw1ueUizMaGcB65WYi/MB8GA1UdIwQYMBaAFMlKfrrZGHbRY2soAGOpx5roCzdxMAoGCCqGSM49BAMCA0gAMEUCIFpWqMUwfGMH5+BNm+mQmN2dXJFqgSbkleAFHewDnD1mAiEA1T3NSX2WsVrRLcoKPq3HXf5LjrOE/2kgEVWbU/WaPWw=',
    R521: 'MIICGzCCAXygAwIBAgIUYb/0Qcgc1JZGBG1kjPcAwXiQWjswCgYIKoZIzj0EAwQwFzEVMBMGA1UEAwwMUDUyMSBSb290IENBMB4XDTI2MDcwMTE1NDkzOVoXDTQwMDMwOTE1NDkzOVowFzEVMBMGA1UEAwwMUDUyMSBSb290IENBMIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAhqXwcEFw9hVD+++0af524gnPTuoqVVZhImadIQNeES9GqfJ7tuWQrB5+SYdLS5/6CJsC8F3aIDD7Y2K7FuLg4G4BlDgD7NiMpXc23yBHQ127HNTev2bjQjuUjZVJfSTwPykfOhlsyKMKEDPxo62VSoUuIF2EmbPVu1OX13GTrjCRibujYzBhMB8GA1UdIwQYMBaAFBQ6yIUyzM02EragKrOj49e9GoBwMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMB0GA1UdDgQWBBQUOsiFMszNNhK2oCqzo+PXvRqAcDAKBggqhkjOPQQDBAOBjAAwgYgCQgGuUY3gnp7YvZ7N8TQugQa8bdp7D+W3p24WQTpVE2WIdc0DlX/lhfKt/rtraWLpHKQviYBwKYtRhbe2fhRkS9GvqwJCAOzke0be5QfCXzKMyjMmYnpu3DjfUsXEWYn7a7fo8/85AVoih4ZVA1PftLWjQFpcJk3WHequmOYaPvEvZRXJ2gay',
    CHILD: 'MIIB7DCCAU2gAwIBAgIUV7ZqpLmKkhlSC2bmBGTpdBYhQxUwCgYIKoZIzj0EAwQwFzEVMBMGA1UEAwwMUDUyMSBSb290IENBMB4XDTI2MDcwMTE1NDkzOVoXDTM3MDYxMzE1NDkzOVowHDEaMBgGA1UEAwwRUDUyMS1zaWduZWQgQ2hpbGQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR/7HqWd8kic3GS4oGYh37yxiQUnjjbiDyHzIAisiqqDgbjv/9swHvWVURHyH8BWZvHzUW+s38iRLpU0rIrM+bKo3IwcDAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDBDAdBgNVHQ4EFgQUsOxCgiyr/DgWRqLT99OrV+Qn+qcwHwYDVR0jBBgwFoAUFDrIhTLMzTYStqAqs6Pj170agHAwCgYIKoZIzj0EAwQDgYwAMIGIAkIBKf2pWeHsq4LqJz9NxKiMNGtJzyQ94To4q97aME7+xY/FCz2ClmF51C2Vp+x2T3ojt9dKAPzEGYbLP70la1GMH2gCQgFXOpRqt6bKGUy1SUzIw7qMEF7egIDxLOBaxme4vq7jllMjbQVwkQfZq64x/b70KR273AuYfmKwzelQA0Ss03A2cg=='
}
const der = (k: keyof typeof B64): Uint8Array => Uint8Array.from(Buffer.from(B64[k], 'base64'))
const pem = (k: keyof typeof B64): string => `-----BEGIN CERTIFICATE-----\n${B64[k]}\n-----END CERTIFICATE-----\n`
const AT = '2026-08-01T00:00:00+00:00'

// ── A. RFC 5280 basic-constraints: a non-CA cert cannot act as an issuer ─────────
test('A: chain through a non-CA intermediate is rejected (issuer-not-ca)', async () => {
    const store = buildTrustStore(pem('ROOT'), '', '')
    const r = await evaluateTrust([der('LEAF'), der('INTER')], store, AT)
    assert.equal(r.trusted, false)
    assert.equal(r.reason, 'issuer-not-ca')
})

// ── B. P-521 ECDSA signature (long-form SEQUENCE length) parses + verifies ───────
test('B: ecdsaDerToRaw handles a P-521 (long-form) signature → 132 raw bytes', () => {
    const sig = parseCertificate(der('CHILD')).signature // ecdsa-with-SHA512 DER sig
    assert.ok(sig[1] === 0x81, 'expected a long-form SEQUENCE length (0x81 ..)')
    const raw = ecdsaDerToRaw(sig, 66)
    assert.equal(raw.length, 132)
    assert.ok(raw.slice(0, 66).some(b => b !== 0) && raw.slice(66).some(b => b !== 0), 'both r and s populated')
})

test('B: a P-521-signed CA link verifies (end-to-end)', async () => {
    assert.equal(await verifyCertSignedBy(parseCertificate(der('CHILD')), parseCertificate(der('R521'))), true)
    const store = buildTrustStore(pem('R521'), '', '')
    assert.equal((await evaluateTrust([der('CHILD')], store, AT)).trusted, true)
})

// ── C. x5chain protected-header precedence ───────────────────────────────────────
function sign1 (protectedH: Map<number | string, unknown>, unprotectedH: Map<number | string, unknown>): CoseSign1 {
    return { protectedRaw: new Uint8Array(0), protectedHeader: protectedH, unprotectedHeader: unprotectedH, payload: null, signature: new Uint8Array(0) }
}
test('C: x5chain prefers the protected header over the unprotected', () => {
    const protectedCert = der('LEAF'); const unprotectedCert = der('CHILD')
    const chain = x5chain(sign1(new Map([[33, [protectedCert]]]), new Map([[33, [unprotectedCert]]])))
    assert.equal(chain.length, 1)
    assert.deepEqual(chain[0], protectedCert, 'protected label 33 wins')
})
test('C: two credentials in the protected header (int 33 + text) → rejected (§14.2, COSE-2)', () => {
    // §14.2: exactly one credential across the union of both header buckets. Integer
    // 33 and the text label together are two instances → reject rather than pick one.
    const chain = x5chain(sign1(new Map<number | string, unknown>([[33, [der('LEAF')]], ['x5chain', [der('CHILD')]]]), new Map()))
    assert.deepEqual(chain, [])
})
test('C: falls back to the unprotected TEXT x5chain when protected has none (COSE-2)', () => {
    // c2pa-rs matches only the text label "x5chain" in the unprotected bucket — never
    // integer 33 there. A single unprotected text credential resolves.
    const chain = x5chain(sign1(new Map(), new Map([['x5chain', [der('CHILD')]]])))
    assert.deepEqual(chain[0], der('CHILD'))
})
test('C: an unprotected integer-33 x5chain is NOT accepted (§14.5.1.2, COSE-2)', () => {
    const chain = x5chain(sign1(new Map(), new Map([[33, [der('CHILD')]]])))
    assert.deepEqual(chain, [])
})

// ── D. EKU gate: an EKU-less cert must NOT bypass an active EKU constraint ────────
// §14.5.1.1 (l.2477/2481). ROOT is a self-signed CA with NO EKU extension; used as
// its own anchor it would chain, but with a constrained EKU set it must be rejected
// (previously an EKU-less leaf silently skipped the gate — the S1 soundness hole,
// where an EKU-less/CA cert could mint trusted timestamps on the TSA path).
const TS_OID = '1.3.6.1.5.5.7.3.8' // id-kp-timeStamping
test('D: EKU-less cert is rejected when the store constrains EKUs (no bypass)', async () => {
    const constrained = buildTrustStore(pem('ROOT'), TS_OID, '')
    const r = await evaluateTrust([der('ROOT')], constrained, AT)
    assert.equal(r.trusted, false)
    assert.equal(r.reason, 'eku', 'EKU-less leaf fails the EKU gate rather than skipping it')
})
test('D: the built-in C2PA EKU set applies even without a configured trustConfig (c2pa-rs #2755)', async () => {
    const unconfigured = buildTrustStore(pem('ROOT'), '', '')
    const r = await evaluateTrust([der('ROOT')], unconfigured, AT)
    assert.equal(r.trusted, false)
    assert.equal(r.reason, 'eku')
})

// ── D2. Every CA certificate must be valid at the reference time (c2pa-rs #2480) ──
test('D2: an expired intermediate fails trust as expired-in-chain; a valid one anchors', async () => {
    const fx = (f: string): string => readFileSync(`test/fixtures/upstream/${f}`, 'utf8')
    const store = buildTrustStore(fx('chain_trust_root.pub'), '', '')
    const now = new Date().toISOString()
    const valid = parsePemCertificates(fx('chain_trust_valid.pub'))
    assert.equal((await evaluateTrust(valid, store, now)).trusted, true, 'valid chain anchors')
    const expired = parsePemCertificates(fx('chain_trust_expired_intermediate.pub'))
    const r = await evaluateTrust(expired, store, now)
    assert.equal(r.trusted, false)
    assert.equal(r.reason, 'expired-in-chain')
})

// ── E. TSA trust store drops the private-credential (allow-list) store ────────────
// §14.4.3 (l.2353): the allow-list "shall not apply to validating time-stamps".
// An allow-listed end-entity is trusted for claim signing, but tsaTrustStore() must
// strip it (the S2 soundness hole — an allow-listed signer accepted as a trusted TSA).
test('E: an allow-listed end-entity is trusted for claim signing', async () => {
    const leafHash = Buffer.from(await crypto.subtle.digest('SHA-256', der('LEAF'))).toString('base64')
    const store = buildTrustStore(pem('ROOT'), '', leafHash)
    assert.equal((await evaluateTrust([der('LEAF')], store, AT)).trusted, true)
})
test('E: tsaTrustStore strips the allow-list and pins the timeStamping EKU', async () => {
    const leafHash = Buffer.from(await crypto.subtle.digest('SHA-256', der('LEAF'))).toString('base64')
    const store = buildTrustStore(pem('ROOT'), '', leafHash)
    const tsa = tsaTrustStore(store)
    assert.equal(tsa.allowedEndEntities.size, 0, 'allow-list removed for TSA trust')
    assert.deepEqual([...tsa.allowedEku], [TS_OID], 'only id-kp-timeStamping is allowed')
    // The formerly allow-listed leaf now fails (no timeStamping EKU, no anchor path).
    assert.equal((await evaluateTrust([der('LEAF')], tsa, AT)).trusted, false)
})
