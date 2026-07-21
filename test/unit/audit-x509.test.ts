// Audit-remediation regressions — X.509 parsing robustness & pathLen (X509-1
// bounds-checked DER reader, X509-6 sign-aware pathLen decode).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readTlv, readChildren, DerError, decodeSmallNonNegInt } from '../../src/x509/der'
import { parseCertificate } from '../../src/x509/parseCert'

// ── X509-1: readTlv is bounds-checked (deterministic reject, not NaN mis-parse) ──
test('X509-1: a TLV whose content runs past the buffer throws DerError', () => {
    // tag=0x30, length=0x05, but only 2 content bytes present.
    const buf = new Uint8Array([0x30, 0x05, 0x01, 0x02])
    assert.throws(() => readTlv(buf, 0), (e: Error) => e instanceof DerError)
})

test('X509-1: an indefinite length (0x80) is rejected (not valid DER)', () => {
    const buf = new Uint8Array([0x30, 0x80, 0x00, 0x00])
    assert.throws(() => readTlv(buf, 0), (e: Error) => e instanceof DerError && /indefinite/.test(e.message))
})

test('X509-1: an absurd long-form length byte-count is rejected', () => {
    // 0x88 → 8 length bytes claimed; unsupported (> 4).
    const buf = new Uint8Array([0x30, 0x88, 0, 0, 0, 0, 0, 0, 0, 0])
    assert.throws(() => readTlv(buf, 0), (e: Error) => e instanceof DerError && /long-form/.test(e.message))
})

test('X509-1: a truncated header throws rather than reading undefined', () => {
    assert.throws(() => readTlv(new Uint8Array([0x30]), 0), (e: Error) => e instanceof DerError)
})

test('X509-1: a valid short-form TLV still reads (guard is a no-op)', () => {
    const t = readTlv(new Uint8Array([0x02, 0x01, 0x07]), 0)
    assert.equal(t.tag, 0x02); assert.equal(t.contentStart, 2); assert.equal(t.contentEnd, 3)
})

test('X509-1: garbage DER fed to parseCertificate throws (deterministic), never a silent mis-parse', () => {
    const garbage = new Uint8Array([0x30, 0x82, 0xff, 0xff, 0x02, 0x01, 0x01]) // declares ~64KB, has 3 bytes
    assert.throws(() => parseCertificate(garbage), (e: Error) => e instanceof DerError)
})

// ── X509-6: pathLen / small INTEGER decoding (full-width, non-negative) ──────────
test('X509-6: decodeSmallNonNegInt reads a multi-byte value (not just the first byte)', () => {
    assert.equal(decodeSmallNonNegInt(new Uint8Array([0x01, 0x00])), 256)
    assert.equal(decodeSmallNonNegInt(new Uint8Array([0x00])), 0)
    assert.equal(decodeSmallNonNegInt(new Uint8Array([0x05])), 5)
    assert.equal(decodeSmallNonNegInt(new Uint8Array([0x00, 0x80])), 128) // sign-pad stripped
})

test('X509-6: a negative (high-bit-set) INTEGER is rejected as undefined', () => {
    assert.equal(decodeSmallNonNegInt(new Uint8Array([0xff])), undefined) // -1
    assert.equal(decodeSmallNonNegInt(new Uint8Array([0x80])), undefined) // negative
})

test('X509-6: an absurdly wide INTEGER is rejected', () => {
    assert.equal(decodeSmallNonNegInt(new Uint8Array([0x01, 0, 0, 0, 0])), undefined)
})

// A valid child walk still works over a small constructed value.
test('readChildren walks a two-element SEQUENCE', () => {
    // SEQUENCE { INTEGER 1, INTEGER 2 }
    const buf = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02])
    const seq = readTlv(buf, 0)
    const kids = readChildren(buf, seq.contentStart, seq.contentEnd)
    assert.equal(kids.length, 2)
})
