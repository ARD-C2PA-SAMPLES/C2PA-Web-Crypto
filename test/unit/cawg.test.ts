// CAWG identity validation (CAWG Identity 1.2 §7–§8) regressions:
//  A — the identity COSE signature is verified over signer_payload; a tampered
//      signer_payload flips signatureValid → false and withholds the summary.
//  B — referenced_assertions binding (mismatch / duplicate / hard_binding_missing).
//  C — unknown sig_type / malformed CBOR diagnostics.
// All non-gating for validation_state. The clean fixtures stay a no-op (green).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import { parseManifestStore, assertionByLabel, type ParsedManifest, type ParsedAssertion } from '../../src/model/parseManifestStore'
import { validateCawgIdentity, checkReferencedAssertions } from '../../src/cawg/validateIdentity'
import { transformCawgIdentity } from '../../src/cawg/transformIdentity'
import { decodeFirst } from '../../src/cbor/decode'
import type { HashedUriRef } from '../../src/claim/parseClaim'

function activeManifest (rel: string): ParsedManifest {
    const box = readC2paBox(new Uint8Array(readFileSync(`test/fixtures/${rel}`)))!
    const store = parseManifestStore(parseJumbf(box.jumbf)!, box.jumbf)
    return store.byLabel.get(store.activeLabel!)!
}

/** Locates the byte span of the `signer_payload` member inside a CBOR map's raw bytes. */
function signerPayloadSpan (bytes: Uint8Array): [number, number] {
    const ai = bytes[0] & 0x1f
    let pos = ai < 24 ? 1 : ai === 24 ? 2 : 3
    const n = ai < 24 ? ai : ai === 24 ? bytes[1] : (bytes[1] << 8) | bytes[2]
    for (let i = 0; i < n; i++) {
        const k = decodeFirst(bytes, pos); pos = k.offset
        const start = pos
        const v = decodeFirst(bytes, pos); pos = v.offset
        if (k.value === 'signer_payload') return [start, pos]
    }
    throw new Error('signer_payload not found')
}

/** Shallow-clones a manifest, replacing its cawg.identity assertion. */
function withCawgAssertion (m: ParsedManifest, mut: (a: ParsedAssertion) => ParsedAssertion): ParsedManifest {
    return { ...m, assertions: m.assertions.map(a => (a.label === 'cawg.identity' ? mut(a) : a)) }
}

// ── A. identity COSE signature verification ──────────────────────────────────────
test('11-A: a clean x509.cose identity verifies → signatureValid, no codes (no-op)', async () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const r = await validateCawgIdentity(m)
    assert.equal(r.present, true)
    assert.equal(r.sigType, 'cawg.x509.cose')
    assert.equal(r.signatureValid, true, 'clean identity COSE signature verifies')
    assert.deepEqual(r.codes, [], 'no failure codes for a clean identity')
})

test('11-A: a tampered signer_payload makes the identity signature invalid', async () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const a = assertionByLabel(m, 'cawg.identity')!
    const [start] = signerPayloadSpan(a.raw)
    const tampered = a.raw.slice()
    tampered[start + 5] ^= 0xff // flip a byte inside signer_payload; COSE was signed over the original
    const m2 = withCawgAssertion(m, x => ({ ...x, raw: tampered }))
    const r = await validateCawgIdentity(m2)
    assert.equal(r.signatureValid, false, 'signature no longer covers the tampered signer_payload')
})

test('11-A: the mapper withholds signature_info for a signature-invalid identity', () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const decoded = assertionByLabel(m, 'cawg.identity')!.decoded
    const shown = transformCawgIdentity(decoded, false)
    assert.ok(shown?.signature_info, 'signature_info surfaced when the signature is valid')
    const withheld = transformCawgIdentity(decoded, true)
    assert.ok(withheld && !('signature_info' in withheld), 'signature_info withheld when invalid')
    assert.ok(withheld?.signer_payload, 'signer_payload is still reported')
})

// ── B. referenced_assertions binding ─────────────────────────────────────────────
const HB: HashedUriRef = { url: 'self#jumbf=c2pa.assertions/c2pa.hash.bmff.v3', label: 'c2pa.hash.bmff.v3', hash: new Uint8Array([1, 2, 3]) }
const ACT: HashedUriRef = { url: 'self#jumbf=c2pa.assertions/c2pa.actions.v2', label: 'c2pa.actions.v2', hash: new Uint8Array([4, 5, 6]) }

test('11-B: a well-formed binding (hard binding referenced, all present) → no codes', () => {
    assert.deepEqual(checkReferencedAssertions([ACT, HB], [ACT, HB]), [])
})
test('11-B: a referenced assertion absent from the claim → assertion.mismatch', () => {
    const codes = checkReferencedAssertions([HB, { url: 'self#jumbf=c2pa.assertions/c2pa.actions.v2', label: 'c2pa.actions.v2' }], [HB])
    assert.ok(codes.includes('cawg.identity.assertion.mismatch'))
})
test('11-B: a referenced assertion hash differing from the claim → assertion.mismatch', () => {
    const claim: HashedUriRef = { url: ACT.url, label: 'c2pa.actions.v2', hash: new Uint8Array([9, 9, 9]) }
    const codes = checkReferencedAssertions([HB, ACT], [HB, claim])
    assert.ok(codes.includes('cawg.identity.assertion.mismatch'))
})
test('11-B: no hard-binding reference → hard_binding_missing', () => {
    assert.deepEqual(checkReferencedAssertions([ACT], [ACT]), ['cawg.identity.hard_binding_missing'])
})
test('11-B: a duplicated reference → assertion.duplicate', () => {
    const codes = checkReferencedAssertions([HB, ACT, ACT], [HB, ACT])
    assert.ok(codes.includes('cawg.identity.assertion.duplicate'))
})

// ── C. sig_type / CBOR diagnostics ───────────────────────────────────────────────
test('11-C: an unknown sig_type → cawg.identity.sig_type.unknown', async () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const m2 = withCawgAssertion(m, a => {
        const d = a.decoded as { signer_payload?: Record<string, unknown> }
        return { ...a, decoded: { ...d, signer_payload: { ...d.signer_payload, sig_type: 'cawg.bogus' } } }
    })
    const r = await validateCawgIdentity(m2)
    assert.ok(r.codes.includes('cawg.identity.sig_type.unknown'))
})
test('11-C: a malformed identity assertion → cawg.identity.cbor.invalid', async () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const m2 = withCawgAssertion(m, a => ({ ...a, decodeError: 'cbor', decoded: null }))
    const r = await validateCawgIdentity(m2)
    assert.deepEqual(r.codes, ['cawg.identity.cbor.invalid'])
})

// ── D. pad1/pad2 zero-fill (§7.1 l.996-997) ──────────────────────────────────────
test('11-D: a nonzero pad1 → cawg.identity.pad.invalid', async () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const m2 = withCawgAssertion(m, a => {
        const d = a.decoded as Record<string, unknown>
        return { ...a, decoded: { ...d, pad1: new Uint8Array([0, 0, 1]) } }
    })
    const r = await validateCawgIdentity(m2)
    assert.ok(r.codes.includes('cawg.identity.pad.invalid'), 'nonzero pad flagged')
})
test('11-D: clean all-zero pads emit no pad code (no-op)', async () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const r = await validateCawgIdentity(m)
    assert.ok(!r.codes.includes('cawg.identity.pad.invalid'), 'zero pads accepted')
})

// ── E. x509.cose signature is REQUIRED — an unverifiable one withholds the summary ─
test('11-E: an x509.cose identity with the signature removed → signatureValid false', async () => {
    const m = activeManifest('genai_v1/AVC540/init.mp4')
    const m2 = withCawgAssertion(m, a => {
        const d = a.decoded as Record<string, unknown>
        const { signature, ...rest } = d // drop the COSE signature
        return { ...a, decoded: rest }
    })
    const r = await validateCawgIdentity(m2)
    assert.equal(r.sigType, 'cawg.x509.cose')
    assert.equal(r.signatureValid, false, 'no signature ⇒ not an unverified pass')
})
