// Assertion-validation regression (§15.10): prove the checks actually fire.
// The fixtures are all clean, so these synthesize failures by manipulating valid
// data (flip an assertion byte) or by feeding validateAssertions crafted manifests.
// Without the Plan-06 fix, the tampered-assertion cases below reported `Valid`.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import { parseManifestStore, type ParsedAssertion, type ParsedManifest } from '../../src/model/parseManifestStore'
import { validateAssertions } from '../../src/verify/validateAssertions'
import type { HashedUriRef, ParsedClaim } from '../../src/claim/parseClaim'
import type { JumbfBox } from '../../src/jumbf/parseJumbf'
import { decode } from '../../src/cbor/decode'

function initBytes (stream: string, rel = 'AVC540/init.mp4'): Uint8Array {
    return new Uint8Array(readFileSync(`test/fixtures/${stream}/${rel}`))
}

function parseStore (init: Uint8Array) {
    const box = readC2paBox(init)
    if (!box || box.purpose !== 'manifest') throw new Error('no manifest box')
    return parseManifestStore(parseJumbf(box.jumbf)!, box.jumbf)
}

// ── A. Assertion tamper → hashedURI.mismatch (deterministic, via validateAssertions) ──
test('A: flipping an assertion content byte → assertion.hashedURI.mismatch', async () => {
    const store = parseStore(initBytes('genai_v1'))
    const active = store.byLabel.get(store.activeLabel!)!
    const target = active.assertions.find(a => a.label === 'c2pa.actions.v2')!
    assert.ok(target, 'c2pa.actions.v2 present')

    // Clean must produce zero issues (mandatory known-good recon gate, promoted).
    assert.deepEqual(await validateAssertions(active, store.buffer), [])

    // Tamper one byte well inside the assertion's hashed range, in a copy of the buffer.
    const tampered = new Uint8Array(store.buffer)
    const at = target.box.range.end - 4
    tampered[at] ^= 0xff
    const issues = await validateAssertions(active, tampered)
    assert.deepEqual(issues, [{ code: 'assertion.hashedURI.mismatch', label: 'c2pa.actions.v2' }])
})

// ── A end-to-end: a tampered assertion byte in the init makes the manifest Invalid ──
test('A e2e: tampering an assertion in the init → validation_state Invalid', async () => {
    const stream = 'genai_v1'
    const init = initBytes(stream)
    const store = parseStore(init)
    const active = store.byLabel.get(store.activeLabel!)!
    const target = active.assertions.find(a => a.label === 'c2pa.actions.v2')!
    // Absolute offset in the init buffer = the JUMBF subarray's byteOffset + range offset.
    const box = readC2paBox(init) as { jumbf: Uint8Array }
    const absolute = box.jumbf.byteOffset + target.box.range.end - 4
    const tamperedInit = new Uint8Array(init)
    tamperedInit[absolute] ^= 0xff

    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlobFragment(
        'video/mp4', new Blob([tamperedInit]), new Blob([initBytes(stream, 'AVC540/seg-00001.m4s')]))
    const ms = await reader!.manifestStore()
    assert.equal(ms.validation_state, 'Invalid', 'tampered assertion must be Invalid')
    // The COSE signature still verifies (claim CBOR untouched) — the failure is the
    // assertion hash. Accept mismatch, or cbor.invalid if the flip broke CBOR framing.
    const codes = (ms.validation_status ?? []).map(s => s.code)
    assert.ok(
        codes.includes('assertion.hashedURI.mismatch') || codes.includes('assertion.cbor.invalid'),
        `expected an assertion failure, got ${JSON.stringify(codes)}`)
    // The claim signature itself must NOT be the reason (that would be a different hole).
    assert.ok(!codes.includes('claimSignature.mismatch'), 'claim signature must still verify')
})

// ── crafted-manifest unit tests for B / C / D / E ──────────────────────────────
function ref (url: string, extra: Partial<HashedUriRef> = {}): HashedUriRef {
    return { url, label: url.slice(url.lastIndexOf('/') + 1), ...extra }
}
function emptyBox (): JumbfBox {
    return { type: '', typeUuid: new Uint8Array(0), children: [], range: { start: 0, end: 0 } }
}
function mkAssertion (label: string, extra: Partial<ParsedAssertion> = {}): ParsedAssertion {
    return { label, dataType: 'cbor', raw: new Uint8Array(0), decoded: {}, box: emptyBox(), ...extra }
}
function mkManifest (claim: Partial<ParsedClaim>, assertions: ParsedAssertion[], label = 'urn:c2pa:M'): ParsedManifest {
    const full: ParsedClaim = {
        version: 2, alg: 'sha256', createdAssertions: [], gatheredAssertions: [],
        redactedAssertions: [], raw: {}, ...claim
    }
    const labelCounts = new Map<string, number>()
    for (const a of assertions) labelCounts.set(a.label, (labelCounts.get(a.label) ?? 0) + 1)
    const duplicateAssertionLabels = new Set([...labelCounts].filter(([, n]) => n > 1).map(([l]) => l))
    return {
        label, claimVersion: 2, claim: full, claimRaw: new Uint8Array(0),
        assertions, duplicateAssertionLabels,
        box: emptyBox(), claimBox: emptyBox(), assertionStoreBox: emptyBox(), signatureBox: undefined
    }
}
const NO_BUF = new Uint8Array(0)

test('B: a store assertion the claim does not reference → assertion.undeclared', async () => {
    const m = mkManifest({ createdAssertions: [] }, [mkAssertion('c2pa.actions.v2')])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.undeclared', label: 'c2pa.actions.v2' }])
})

test('C: a claim ref with no matching store assertion → assertion.missing', async () => {
    const m = mkManifest({ createdAssertions: [ref('self#jumbf=c2pa.assertions/c2pa.actions.v2')] }, [])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.missing', label: 'c2pa.actions.v2' }])
})

test('C: a claim ref naming another manifest → assertion.outsideManifest', async () => {
    const m = mkManifest({ createdAssertions: [ref('self#jumbf=/c2pa/urn:c2pa:OTHER/c2pa.assertions/x')] }, [])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.outsideManifest', label: 'x' }])
})

test('D: a referenced assertion that is not well-formed CBOR → assertion.cbor.invalid', async () => {
    const m = mkManifest(
        { createdAssertions: [ref('self#jumbf=c2pa.assertions/c2pa.actions.v2')] },
        [mkAssertion('c2pa.actions.v2', { decodeError: 'cbor' })])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.cbor.invalid', label: 'c2pa.actions.v2' }])
})

test('D: a referenced assertion that is not conforming JSON → assertion.json.invalid', async () => {
    const m = mkManifest(
        { createdAssertions: [ref('self#jumbf=c2pa.assertions/some.metadata')] },
        [mkAssertion('some.metadata', { dataType: 'json', decodeError: 'json' })])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.json.invalid', label: 'some.metadata' }])
})

test('E: a claim redacting one of its own assertions → assertion.selfRedacted', async () => {
    const m = mkManifest({ redactedAssertions: ['self#jumbf=c2pa.assertions/some.metadata'] }, [])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.selfRedacted', label: 'some.metadata' }])
})

test('E: a redacted c2pa.actions → assertion.action.redacted', async () => {
    // Points at another manifest so it is not also flagged self-redaction.
    const m = mkManifest({ redactedAssertions: ['self#jumbf=/c2pa/urn:c2pa:OTHER/c2pa.assertions/c2pa.actions'] }, [])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.action.redacted', label: 'c2pa.actions' }])
})

test('E: a redacted hard binding → assertion.hardBinding.redacted (C2PA 2.3+)', async () => {
    const m = mkManifest({ redactedAssertions: ['self#jumbf=/c2pa/urn:c2pa:OTHER/c2pa.assertions/c2pa.hash.bmff.v3'] }, [])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'assertion.hardBinding.redacted', label: 'c2pa.hash.bmff.v3' }])
})

test('PARSE-1: a claim ref to a duplicated assertion label → unresolved (hashedURI.mismatch)', async () => {
    // Two store boxes share the label the claim references once. §8.4: the reference
    // is ambiguous → unresolved. Pre-fix, validateAssertions hashed the first box
    // (benign) while toManifestStore surfaced the last (malicious) → Valid.
    const m = mkManifest(
        { createdAssertions: [ref('self#jumbf=c2pa.assertions/c2pa.actions.v2')] },
        [mkAssertion('c2pa.actions.v2'), mkAssertion('c2pa.actions.v2')])
    assert.deepEqual(await validateAssertions(m, NO_BUF),
        [{ code: 'assertion.hashedURI.mismatch', label: 'c2pa.actions.v2' }])
})

test('PARSE-1: an unreferenced duplicated label is still caught (undeclared, one per box)', async () => {
    const m = mkManifest({ createdAssertions: [] },
        [mkAssertion('some.metadata'), mkAssertion('some.metadata')])
    const issues = await validateAssertions(m, NO_BUF)
    assert.deepEqual(issues, [
        { code: 'assertion.undeclared', label: 'some.metadata' },
        { code: 'assertion.undeclared', label: 'some.metadata' }
    ])
})

test('C: an unsupported hashed-URI alg → algorithm.unsupported (§15.4)', async () => {
    // A referenced assertion whose hashed-URI declares a non-§13.1 alg must be rejected
    // rather than silently validated against SHA-256.
    const m = mkManifest(
        { createdAssertions: [ref('self#jumbf=c2pa.assertions/c2pa.actions.v2', { alg: 'sha1' })] },
        [mkAssertion('c2pa.actions.v2')])
    assert.deepEqual(await validateAssertions(m, NO_BUF), [{ code: 'algorithm.unsupported', label: 'c2pa.actions.v2' }])
})

// ── claimSignature.missing: the active manifest must carry a resolvable signature ──
test('claimSignature.missing when the active signature cannot be decoded → Invalid', async () => {
    const stream = 'genai_v1'
    const init = initBytes(stream)
    const store = parseStore(init)
    const active = store.byLabel.get(store.activeLabel!)!
    // Locate the active COSE signature's CBOR data box and corrupt its first byte so
    // decodeSign1 fails → no signing cert → claimSignature.missing (the assertion and
    // BMFF hashes are unaffected; the signature box is outside both).
    const sigCbor = active.signatureBox?.children.find(c => c.dataType === 'cbor')
    assert.ok(sigCbor, 'active manifest has a COSE signature data box')
    const box = readC2paBox(init) as { jumbf: Uint8Array }
    const absolute = box.jumbf.byteOffset + sigCbor!.range.start
    const tamperedInit = new Uint8Array(init)
    tamperedInit[absolute] = 0x00 // int 0 + trailing bytes → decode throws → no cert
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlobFragment(
        'video/mp4', new Blob([tamperedInit]), new Blob([initBytes(stream, 'AVC540/seg-00001.m4s')]))
    const ms = await reader!.manifestStore()
    assert.equal(ms.validation_state, 'Invalid')
    assert.ok((ms.validation_status ?? []).some(s => s.code === 'claimSignature.missing'),
        `expected claimSignature.missing, got ${JSON.stringify((ms.validation_status ?? []).map(s => s.code))}`)
})

// ── F. CBOR decoder honors its well-formedness contract ────────────────────────
test('F: decode() throws on trailing bytes after the item', () => {
    // 0x01 (int 1) followed by a stray byte.
    assert.throws(() => decode(new Uint8Array([0x01, 0x00])), /trailing bytes/)
})

test('F: decode() rejects duplicate map keys', () => {
    // {1: 1, 1: 2} → a2 01 01 01 02 (map of 2 with repeated integer key 1).
    assert.throws(() => decode(new Uint8Array([0xa2, 0x01, 0x01, 0x01, 0x02])), /duplicate map key/)
})
