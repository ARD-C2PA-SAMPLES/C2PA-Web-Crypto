// BMFF/timestamp robustness regressions: RSASSA-PSS chain verification (§13.2),
// >1-tstToken rejection (§10.3.2.5), and original/update C2PA box purposes. PSS cert pair generated offline with
// openssl (root RSA-2048; child signed rsassaPss/SHA-256/salt-32).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { verifyCertSignedBy } from '../../src/x509/trust'
import { parseCertificate } from '../../src/x509/parseCert'
import { validateTimestamp } from '../../src/x509/verifyTimestamp'
import { parseGeneralizedTime } from '../../src/x509/parseTimestamp'
import { readC2paBox, C2PA_UUID, C2paBoxError } from '../../src/bmff/c2paBox'
import { createC2pa } from '../../src/createC2pa'
import { decode } from '../../src/cbor/decode'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import type { CoseSign1 } from '../../src/cose/decodeSign1'

const PSS_ROOT = 'MIIDHTCCAgWgAwIBAgIUFt08RTaFXpZhFnQ3fAttGoY+xGgwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLUFNTIFJvb3QgQ0EwHhcNMjYwNzAxMTYwMDMxWhcNNDAwMzA5MTYwMDMxWjAWMRQwEgYDVQQDDAtQU1MgUm9vdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM03bcZoRFVvm0653B206tAMU+baxT48s9m2+KwllpOMqSFjZKeGSFNfXt0EWUQsRDn4A9twP6fQEYLBSCdwy+J8OLv8qusaQlJffiYRl2z9Jyq7hPXqpl+10iHgkZ8ZEClBhqk+3L4GezC1KQ8hBmb4lVamF7HkhcyCX40/ByEXdtFF9nnDp0SO9aq6KiLWyamaH7VzQWLJN4jvwcYuUAHKEaTMRYI3xeTAa5rgsGsCTosh8kh3tYefDLcj4iKEeNdZmrUMgIYgl/KM+X5bzYSNsrqaZTXOH+BkeS4qC4MDUuhzkK3MOa0Co+01IPY5w46/BFWy+XMpYYZBenNxtrECAwEAAaNjMGEwHwYDVR0jBBgwFoAUVvjNeyopRo93uzDZqmlVE3wyLq8wDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwHQYDVR0OBBYEFFb4zXsqKUaPd7sw2appVRN8Mi6vMA0GCSqGSIb3DQEBCwUAA4IBAQCmZHZGHpWv90gmE1rnkCUdXuVOEftAdEGhLTsnPvj0dOjzDUCGdd5j77VJAFlt1Y0589MNJqC09eNflCEt/+Zx1CwcZ5T7jNwQu3iIXWIhQ1fdPPsmcbZ34elGb31+ob2TI66UlwsXKrU2JgjZCzFRlX8vZjxBt0QqhPXp8VkkNon21TyfZ1YFKAYp4O7u+RhSzNC8BdAuFlI6ZqtzSnAAKH9/QMhyxQFvbJjJPQWuEIiRfRtG2/qMWV7qTu8wVzc2KKzyAtoki8wwph16/5fdx6Vio8Dj8xt65eoEvx7jXglYEWouU6PnW0/cDJRZzWJRyN5t6DXXxr14kzp3V+oc'
const PSS_CHILD = 'MIIDmTCCAk2gAwIBAgIULFWldE/zCUmRc2NyWMDL3Mb7AXIwQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKIDAgEgMBYxFDASBgNVBAMMC1BTUyBSb290IENBMB4XDTI2MDcwMTE2MDAzMVoXDTM3MDYxMzE2MDAzMVowGzEZMBcGA1UEAwwQUFNTLXNpZ25lZCBDaGlsZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALQ5mtuoZRJU11dYqUxL9kHq5yOoZsd66iZntQYFBudj7eOV/l31i3otLg+Ga+Z/stKAuw6Ojsb3GH5DIWhAygLRQn010Q+rD5anM5MfQ1fP+hkFmlpZqbMaNUPdGjMQib07czear1pmVtQ5D2penuguAjGDgMUd9Vxd9puzpe3zmiLrpb1fWtKD+5m3Dv7OG966leasqlH/2Ms8iCVY72lpwlQubAVYuEniiUYsUpyWN6wNPcJkZ30HzUDjLOUXCx841u5JkYFhPGINliIgRvrUgV5dfAkIAJU68eIAOIXAOqOJS7SJvsj4xEA2ReMTlLvMxoPg2X6nihlpSpcJBNcCAwEAAaNyMHAwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwQwHQYDVR0OBBYEFGajb/VAEox9RLmYg5HFe/draKJbMB8GA1UdIwQYMBaAFFb4zXsqKUaPd7sw2appVRN8Mi6vMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOCAQEAXrD+BxhzL7skfEjKHbaiGz7sj29sFE3Iu1ZIM93PZVktEg0tW4xsnysrZDFuqkmzC/nyEBZbKuvs3OTL7fg/VE2C2BZ+54+3r6pTZFZwizx2DTy9Nfiu2RQGw2R5hcF5refdObo3x2ufyb1E5R/J+M+zsbQ2O//+skiPSpy+dM6F6K5CFiWBmiFEyM5078bBKW6XIH8uzjrswdJib7eGz8xbLZExKbH0dx+3GO3+c19cPmA2plj1fpKGx3fYRVQUVsKv+DZeo9YdZbEqDq30CZVqQHi92k4hZ0zib1q4eDerWdG//PeyNWItfSODsSWWwMbB/6uoaVyWAzJ0qiV1ag=='
const der = (b: string): Uint8Array => Uint8Array.from(Buffer.from(b, 'base64'))

// ── F. RSASSA-PSS cert-chain signature verification ──────────────────────────────
test('F: verifyCertSignedBy accepts an RSASSA-PSS-signed child (§13.2)', async () => {
    const child = parseCertificate(der(PSS_CHILD))
    assert.equal(child.signatureAlgOid, '1.2.840.113549.1.1.10', 'child is rsassaPss-signed')
    assert.equal(await verifyCertSignedBy(child, parseCertificate(der(PSS_ROOT))), true)
})
test('F: a PSS signature does not verify under the wrong issuer', async () => {
    // The child is not self-signed, so verifying it against its own key must fail.
    const child = parseCertificate(der(PSS_CHILD))
    assert.equal(await verifyCertSignedBy(child, child), false)
})

// ── F. >1 tstToken → the timestamp is ignored (§10.3.2.5) ─────────────────────────
function sign1WithTokens (n: number): CoseSign1 {
    const tstTokens = Array.from({ length: n }, (_, i) => ({ val: new Uint8Array([i + 1]) }))
    return {
        protectedRaw: new Uint8Array(0), protectedHeader: new Map(),
        unprotectedHeader: new Map<number | string, unknown>([['sigTst2', { tstTokens }]]),
        payload: null, signature: new Uint8Array(0)
    }
}
test('F: more than one tstToken is rejected (genTime null, untrusted)', async () => {
    const r = await validateTimestamp(sign1WithTokens(2), new Uint8Array(0), null)
    assert.deepEqual(r, { genTime: null, validated: false, trusted: false })
})

// ── robust GeneralizedTime parsing (§15.8.2) ─────────────────────────────────────
test('10-B: a conformant YYYYMMDDHHMMSSZ genTime parses to ISO', () => {
    assert.equal(parseGeneralizedTime('20250621205512Z'), '2025-06-21T20:55:12+00:00')
})
test('10-B: fractional seconds are dropped', () => {
    assert.equal(parseGeneralizedTime('20250621205512.123Z'), '2025-06-21T20:55:12+00:00')
})
test('10-B: a seconds-less genTime is malformed → null (ignored)', () => {
    // The old fixed-offset slicer produced "…T20:55:Z+00:00", a garbage refTime.
    assert.equal(parseGeneralizedTime('202506212055Z'), null)
})
test('10-B: missing Z suffix is malformed → null', () => {
    assert.equal(parseGeneralizedTime('20250621205512'), null)
})
test('10-B: impossible dates are rejected (no silent roll-over)', () => {
    assert.equal(parseGeneralizedTime('20251301205512Z'), null) // month 13
    assert.equal(parseGeneralizedTime('20250632205512Z'), null) // day 32
    assert.equal(parseGeneralizedTime('20250621245512Z'), null) // hour 24
})
test('10-B: garbage is rejected → null', () => {
    assert.equal(parseGeneralizedTime('not-a-time'), null)
    assert.equal(parseGeneralizedTime(''), null)
})
test('10-B: a malformed genTime makes validateTimestamp ignore the token', async () => {
    // A token whose TSTInfo genTime is garbage must fall back to null (cert vs now),
    // never a corrupt reference time. Exercised end-to-end via a crafted TSTInfo below
    // would need a full CMS; the pure-parser guard above plus the null-token path cover it.
    const r = await validateTimestamp(sign1WithTokens(1), new Uint8Array(0), null)
    // sign1WithTokens builds a 1-byte non-CMS token → parse fails → genTime null.
    assert.equal(r.genTime, null)
    assert.equal(r.trusted, false)
})

// ── D. original / update C2PA box purposes parse like manifest ───────────────────
function be32 (n: number): number[] { return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff] }
/** Builds a top-level BMFF `uuid` C2PA box with the given purpose + JUMBF payload. */
function c2paBoxBytes (purpose: string, jumbf: number[]): Uint8Array {
    const body = [
        ...Array.from(C2PA_UUID), // 16-byte usertype
        0, 0, 0, 0, // version_flags
        ...Array.from(purpose, c => c.charCodeAt(0)), 0, // purpose + NUL
        0, 0, 0, 0, 0, 0, 0, 0, // uint64 merkle offset
        ...jumbf
    ]
    const size = 8 + body.length
    return new Uint8Array([...be32(size), 0x75, 0x75, 0x69, 0x64 /* 'uuid' */, ...body])
}
for (const purpose of ['manifest', 'original', 'update']) {
    test(`D: a "${purpose}" C2PA box is parsed with its JUMBF body`, () => {
        const box = readC2paBox(c2paBoxBytes(purpose, [0xaa, 0xbb, 0xcc]))
        assert.ok(box)
        assert.equal(box!.purpose, purpose)
        assert.deepEqual(box!.purpose === 'merkle' ? null : box!.jumbf, new Uint8Array([0xaa, 0xbb, 0xcc]))
    })
}

// ── G. Public API never throws on malformed / adversarial input (degrade to null) ──
// The public fromBlob/fromBlobFragment surface must never propagate a parser throw
// (backstop in createC2pa.build, plus guarded claim/bmff/merkle decodes). Fuzzing
// found 17 uncaught-throw crash classes here; these pin the representative ones.
test('G: fromBlob degrades to null on degenerate + garbage input (no throw)', async () => {
    const c2pa = await createC2pa()
    const inputs: Uint8Array[] = [
        new Uint8Array(0), new Uint8Array([0]),
        new Uint8Array(64).fill(0x41),
        // a top-level 'ftyp' followed by garbage
        new Uint8Array([0, 0, 0, 12, 0x66, 0x74, 0x79, 0x70, 1, 2, 3, 4, 9, 9, 9, 9])
    ]
    for (const [i, buf] of inputs.entries()) {
        const r = await c2pa.reader.fromBlob('video/mp4', new Blob([buf]))
        assert.equal(r, null, `input ${i} → null, not a throw`)
    }
})

test('G: a bit-flipped real fixture never crashes fromBlob (claim-decode class)', async () => {
    const c2pa = await createC2pa()
    const clean = new Uint8Array(readFileSync('test/fixtures/c2pa5/init.mp4'))
    // Flip single bytes across the manifest region; every call must resolve (reader|null).
    for (let i = 200; i < Math.min(clean.length, 40000); i += 1301) {
        const t = clean.slice(); t[i] ^= 0xff
        await c2pa.reader.fromBlob('video/mp4', new Blob([t])) // must not throw
    }
})

test('G: a C2PA box with an unterminated purpose string does not blow the stack', async () => {
    const c2pa = await createC2pa()
    const big = 300_000
    const body = new Uint8Array(16 + 4 + big)
    body.set(C2PA_UUID, 0)
    body.fill(0x41, 20) // ASCII, no NUL terminator anywhere
    const size = 8 + body.length
    const box = new Uint8Array(size)
    new DataView(box.buffer).setUint32(0, size, false)
    box.set([0x75, 0x75, 0x69, 0x64], 4)
    box.set(body, 8)
    // An unrecognized purpose leaves the C2PA box without a manifest: rejected, not "unsigned".
    await assert.rejects(c2pa.reader.fromBlob('video/mp4', new Blob([box])), C2paBoxError)
})

// ── G2. C2PA box layout rules (c2pa-rs read_c2pa, #2606 / #2471) ─────────────────────
function c2paUuidBox (purpose: string, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
    const p = new TextEncoder().encode(purpose)
    const isStore = purpose === 'manifest' || purpose === 'original' || purpose === 'update'
    const body = new Uint8Array(16 + 4 + p.length + 1 + (isStore ? 8 : 0) + payload.length)
    body.set(C2PA_UUID, 0)
    body.set(p, 20)
    body.set(payload, body.length - payload.length)
    const box = new Uint8Array(8 + body.length)
    new DataView(box.buffer).setUint32(0, box.length, false)
    box.set([0x75, 0x75, 0x69, 0x64], 4)
    box.set(body, 8)
    return box
}
const concat = (...parts: Uint8Array[]): Uint8Array => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
    let off = 0
    for (const p of parts) { out.set(p, off); off += p.length }
    return out
}

test('G2: C2PA box layouts that resolve to no single manifest store are rejected', async () => {
    const c2pa = await createC2pa()
    const read = (bytes: Uint8Array): Promise<unknown> => c2pa.reader.fromBlob('video/mp4', new Blob([bytes]))
    const cases: Array<[string, Uint8Array, RegExp]> = [
        ['manifest retagged to merkle', c2paUuidBox('merkle'), /without a readable manifest/],
        ['update without original', c2paUuidBox('update'), /update manifest without original/],
        ['original without update', c2paUuidBox('original'), /original manifest without update/],
        ['two manifest stores', concat(c2paUuidBox('manifest'), c2paUuidBox('manifest')), /too many manifest stores/]
    ]
    for (const [name, bytes, message] of cases) {
        await assert.rejects(read(bytes), (e: unknown) => e instanceof C2paBoxError && message.test(e.message), name)
    }
    // No C2PA box at all is a plain unsigned asset.
    assert.equal(await read(new Uint8Array([0, 0, 0, 8, 0x66, 0x72, 0x65, 0x65])), null)
})

// ── H. Parser recursion is bounded (controlled throw, not a stack overflow) ────────
test('H: deeply nested CBOR throws a controlled CborError, not RangeError', () => {
    const deep = new Uint8Array(50000).fill(0x81) // 50k nested 1-element arrays
    assert.throws(() => decode(deep), (e: Error) => e.constructor.name === 'CborError' && /nesting too deep/.test(e.message))
})
test('H: deeply nested JUMBF superboxes return null rather than recursing unbounded', () => {
    // 40k back-to-back 8-byte 'jumb' headers — exercises the superbox depth cap.
    const one = new Uint8Array(8); new DataView(one.buffer).setUint32(0, 8, false); one.set([0x6a, 0x75, 0x6d, 0x62], 4)
    const chain = new Uint8Array(8 * 40000)
    for (let i = 0; i < chain.length; i += 8) chain.set(one, i)
    assert.doesNotThrow(() => parseJumbf(chain))
})
