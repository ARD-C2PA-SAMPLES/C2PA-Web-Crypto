// Audit-remediation regressions — malformed-input hardening (PARSE-2/4/6, PARSE-3).
// Each of these shapes is absent from the conformant fixtures, so the checks are
// exercised with hand-built adversarial input.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { decode, CborError } from '../../src/cbor/decode'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import { parseManifestStore } from '../../src/model/parseManifestStore'
import type { JumbfBox } from '../../src/jumbf/parseJumbf'

function be32 (n: number): number[] { return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff] }
const JUMB = [0x6a, 0x75, 0x6d, 0x62]
const JUMD = [0x6a, 0x75, 0x6d, 0x64]
const UUID16 = new Array(16).fill(0)

// ── PARSE-2 / PARSE-4: an oversized/unterminated jumd label scan must not hang ──
test('PARSE-2: a jumd with an oversized LBox + label toggle + no NUL returns null (no hang)', () => {
    // jumd: LBox declares a size far larger than the containing superbox, label
    // toggle set (0x02), and no 0x00 byte follows. Pre-fix this spun ~4e9 iterations.
    const jumdSize = 0x7fffffff // ~2 GB, far past the buffer
    const jumd = [...be32(jumdSize), ...JUMD, ...UUID16, 0x02 /* label toggle */, 0x41, 0x41, 0x41 /* no NUL */]
    const buf = new Uint8Array([...be32(8 + jumd.length), ...JUMB, ...jumd])
    let result: JumbfBox | null = null
    // A hang would never return; the assertion below only runs if parsing terminated.
    assert.doesNotThrow(() => { result = parseJumbf(buf) })
    assert.equal(result, null, 'oversized jumd → null, and it returned (no hang)')
})

test('PARSE-4: a jumd shorter than the 24-byte minimum returns null', () => {
    const jumdSize = 20 // < 24: cannot hold LBox+TBox+UUID
    const jumd = [...be32(jumdSize), ...JUMD, ...UUID16.slice(0, 12)]
    const buf = new Uint8Array([...be32(8 + jumd.length), ...JUMB, ...jumd])
    assert.equal(parseJumbf(buf), null)
})

test('PARSE-2: a well-formed minimal jumb still parses (guard is a no-op for valid input)', () => {
    // jumd: 24-byte minimum (LBox 24, TBox jumd, 16-byte UUID), no label toggle.
    const jumd = [...be32(24), ...JUMD, ...UUID16]
    const buf = new Uint8Array([...be32(8 + jumd.length), ...JUMB, ...jumd])
    const box = parseJumbf(buf)
    assert.ok(box, 'a conformant minimal jumb parses')
    assert.equal(box!.children.length, 0)
})

// ── PARSE-6: nested indefinite-length CBOR string chunks → controlled CborError ──
test('PARSE-6: a run of nested indefinite byte-string markers throws CborError, not RangeError', () => {
    // 0x5f = indefinite byte string; a chunk starting with 0x5f (minor 31) is a
    // nested indefinite marker — ill-formed per RFC 8949 §3.2.3.
    const bytes = new Uint8Array(300_000).fill(0x5f)
    assert.throws(() => decode(bytes), (e: Error) =>
        e instanceof CborError && /indefinite byte string chunk/.test(e.message))
})

test('PARSE-6: a run of nested indefinite text-string markers throws CborError, not RangeError', () => {
    const bytes = new Uint8Array(300_000).fill(0x7f) // 0x7f = indefinite text string
    assert.throws(() => decode(bytes), (e: Error) =>
        e instanceof CborError && /indefinite text string chunk/.test(e.message))
})

test('PARSE-6: a legitimate indefinite-length byte string (definite chunks) still decodes', () => {
    // 0x5f (indef bstr) | 0x42 aa bb (2-byte chunk) | 0x41 cc (1-byte chunk) | 0xff (break)
    const bytes = new Uint8Array([0x5f, 0x42, 0xaa, 0xbb, 0x41, 0xcc, 0xff])
    const out = decode(bytes)
    assert.ok(out instanceof Uint8Array)
    assert.deepEqual(Array.from(out as Uint8Array), [0xaa, 0xbb, 0xcc])
})

// ── PARSE-3: assertion / manifest count caps (fail-closed) ──────────────────────
/** Builds a minimal jumd description box with the given 4CC role + optional label. */
function jumdBox (role: string, label?: string): number[] {
    const suffix = [0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71]
    const uuid = [...Array.from(role, c => c.charCodeAt(0)), ...suffix]
    const labelBytes = label !== undefined ? [...Array.from(label, c => c.charCodeAt(0)), 0] : []
    const toggle = label !== undefined ? 0x02 : 0x00
    const content = [...uuid, toggle, ...labelBytes]
    const size = 8 + content.length
    return [...be32(size), ...JUMD, ...content]
}
/** Wraps children bytes in a jumb superbox with the given jumd role/label. */
function superbox (role: string, label: string | undefined, children: number[]): number[] {
    const jumd = jumdBox(role, label)
    const body = [...jumd, ...children]
    const size = 8 + body.length
    return [...be32(size), ...JUMB, ...body]
}

test('PARSE-3: an assertion store exceeding MAX_ASSERTIONS drops the manifest (fail-closed)', () => {
    // Build a c2ma manifest whose c2as store holds > 2048 tiny assertion superboxes,
    // plus the mandatory c2cl claim box. The over-large store must make the manifest
    // unparseable (dropped), not trigger 2049 digest passes downstream.
    const oneAssertion = superbox('cbor', 'x', []) // tiny labelled assertion superbox
    const many: number[] = []
    for (let i = 0; i < 2049; i++) many.push(...oneAssertion)
    const claim = superbox('c2cl', 'c2pa.claim.v2', [])
    const assertionStore = superbox('c2as', 'c2pa.assertions', many)
    const manifest = superbox('c2ma', 'urn:c2pa:M', [...claim, ...assertionStore])
    const root = new Uint8Array(superbox('c2pa', 'c2pa', manifest))
    const store = parseManifestStore(parseJumbf(root)!, root)
    assert.equal(store.manifests.length, 0, 'over-large assertion store → manifest dropped')
    assert.equal(store.activeLabel, null)
})

test('PARSE-3: a store exceeding MAX_MANIFESTS yields an empty (fail-closed) store', () => {
    const claim = superbox('c2cl', 'c2pa.claim.v2', [])
    const assertionStore = superbox('c2as', 'c2pa.assertions', [])
    const oneManifest = superbox('c2ma', 'urn:c2pa:M', [...claim, ...assertionStore])
    const many: number[] = []
    for (let i = 0; i < 257; i++) many.push(...oneManifest)
    const root = new Uint8Array(superbox('c2pa', 'c2pa', many))
    const store = parseManifestStore(parseJumbf(root)!, root)
    assert.equal(store.manifests.length, 0, 'over-many manifests → empty store')
    assert.equal(store.activeLabel, null)
})

test('PARSE-3: a normal small store parses fine (caps are a no-op for real shapes)', () => {
    const a1 = superbox('cbor', 'c2pa.actions.v2', [])
    const a2 = superbox('cbor', 'c2pa.hash.bmff.v3', [])
    const claim = superbox('c2cl', 'c2pa.claim.v2', [])
    const assertionStore = superbox('c2as', 'c2pa.assertions', [...a1, ...a2])
    const manifest = superbox('c2ma', 'urn:c2pa:M', [...claim, ...assertionStore])
    const root = new Uint8Array(superbox('c2pa', 'c2pa', manifest))
    const store = parseManifestStore(parseJumbf(root)!, root)
    assert.equal(store.manifests.length, 1)
    assert.equal(store.manifests[0].assertions.length, 2)
})
