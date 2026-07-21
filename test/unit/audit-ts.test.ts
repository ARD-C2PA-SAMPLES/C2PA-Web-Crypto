// Audit-remediation regressions — timestamp handling (TS-1: an ingredient token
// must validate before its genTime is honored; §15.8.2).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { validateTimestamp } from '../../src/x509/verifyTimestamp'
import type { CoseSign1 } from '../../src/cose/decodeSign1'

function sign1WithToken (bytes: Uint8Array): CoseSign1 {
    return {
        protectedRaw: new Uint8Array(0), protectedHeader: new Map(),
        unprotectedHeader: new Map<number | string, unknown>([['sigTst2', { tstTokens: [{ val: bytes }] }]]),
        payload: null, signature: new Uint8Array(0)
    }
}

// ── TS-1: a token that does not validate is never honored (validated:false) ──────
// The ingredient reference-time path keys on `validated`, so a forged/garbage token
// falls back to `now` and cannot suppress signingCredential.expired.
test('TS-1: a non-CMS/garbage token → validated:false (genTime not honored)', async () => {
    const r = await validateTimestamp(sign1WithToken(new Uint8Array([1, 2, 3])), new Uint8Array(0), null)
    assert.equal(r.validated, false)
    assert.equal(r.trusted, false)
})

test('TS-1: an empty token → validated:false', async () => {
    const r = await validateTimestamp(sign1WithToken(new Uint8Array(0)), new Uint8Array(0), null)
    assert.equal(r.validated, false)
})

test('TS-1: no timestamp header at all → validated:false', async () => {
    const sign1: CoseSign1 = {
        protectedRaw: new Uint8Array(0), protectedHeader: new Map(), unprotectedHeader: new Map(),
        payload: null, signature: new Uint8Array(0)
    }
    const r = await validateTimestamp(sign1, new Uint8Array(0), null)
    assert.deepEqual(r, { genTime: null, validated: false, trusted: false })
})
