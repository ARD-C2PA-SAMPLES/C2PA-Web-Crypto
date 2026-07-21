// Audit-remediation regressions — BMFF hashing & fragmented Merkle (BMFF-1
// multi-track, BMFF-2 subset validation, BMFF-4 offset marker under a head subset).
// Ported to match the c2pa-rs reference (verify_stream_segment); see STATUS.md.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildBmffHashInput, subsetsAreWellFormed, type BmffExclusion } from '../../src/bmff/bmffHash'
import { verifyFragment, type MerkleMap } from '../../src/bmff/merkle'
import { C2PA_UUID } from '../../src/bmff/c2paBox'

// ── tiny BMFF/CBOR builders ──────────────────────────────────────────────────────
function be32 (n: number): number[] { return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff] }
function box (type: string, payload: number[]): number[] {
    const size = 8 + payload.length
    return [...be32(size), ...Array.from(type, c => c.charCodeAt(0)), ...payload]
}
function cText (s: string): number[] { return [0x60 | s.length, ...Array.from(s, c => c.charCodeAt(0))] }
function cUint (n: number): number[] { return n < 24 ? [n] : [0x18, n] }
// A CBOR map for a fragment merkle box: { uniqueId, localId, location, hashes:[] }.
function merkleCbor (uniqueId: number, localId: number, location: number): number[] {
    return [
        0xa4,
        ...cText('uniqueId'), ...cUint(uniqueId),
        ...cText('localId'), ...cUint(localId),
        ...cText('location'), ...cUint(location),
        ...cText('hashes'), 0x80 // empty array (single-leaf tree, count 1)
    ]
}
// A top-level C2PA `uuid` box with purpose "merkle" carrying the given CBOR.
function c2paMerkleBox (cbor: number[]): number[] {
    const body = [...Array.from(C2PA_UUID), 0, 0, 0, 0, ...Array.from('merkle', c => c.charCodeAt(0)), 0, ...cbor]
    return box('uuid', body)
}

// ── BMFF-2: subset range validation ──────────────────────────────────────────────
test('BMFF-2: well-formed / single / empty subsets pass', () => {
    assert.equal(subsetsAreWellFormed([{ xpath: '/mdat', subset: [{ offset: 0, length: 8 }] }] as BmffExclusion[]), true)
    assert.equal(subsetsAreWellFormed([{ xpath: '/mdat', subset: [{ offset: 0, length: 8 }, { offset: 16, length: 4 }] }] as BmffExclusion[]), true)
    assert.equal(subsetsAreWellFormed([{ xpath: '/mdat' }] as BmffExclusion[]), true)
})
test('BMFF-2: out-of-order subsets are malformed', () => {
    assert.equal(subsetsAreWellFormed([{ xpath: '/mdat', subset: [{ offset: 16, length: 4 }, { offset: 0, length: 8 }] }] as BmffExclusion[]), false)
})
test('BMFF-2: overlapping subsets are malformed', () => {
    assert.equal(subsetsAreWellFormed([{ xpath: '/mdat', subset: [{ offset: 0, length: 10 }, { offset: 8, length: 4 }] }] as BmffExclusion[]), false)
})
test('BMFF-2: negative offset/length is malformed', () => {
    assert.equal(subsetsAreWellFormed([{ xpath: '/mdat', subset: [{ offset: -1, length: 4 }] }] as BmffExclusion[]), false)
    assert.equal(subsetsAreWellFormed([{ xpath: '/mdat', subset: [{ offset: 0, length: -4 }] }] as BmffExclusion[]), false)
})

// ── BMFF-4: the V2 offset marker survives a subset that excludes a box's head ─────
test('BMFF-4: a subset excluding a top-level box start still emits its offset marker', () => {
    // free(16) at offset 0, mdat(24) at offset 16. Exclude the mdat header [16,24).
    const u8 = new Uint8Array([...box('free', new Array(8).fill(0xaa)), ...box('mdat', new Array(16).fill(0xbb))])
    const ex: BmffExclusion[] = [{ xpath: '/mdat', subset: [{ offset: 0, length: 8 }] }]
    const out = buildBmffHashInput(u8, { exclusions: ex, bmffV2: true })
    // The 8-byte big-endian marker for the mdat box start (offset 16) must be present.
    const marker16 = [0, 0, 0, 0, 0, 0, 0, 16]
    const hay = Array.from(out)
    const found = hay.some((_, i) => marker16.every((b, j) => hay[i + j] === b))
    assert.ok(found, 'be64(16) offset marker emitted even though the box head was subset-excluded')
})

// ── BMFF-1: every per-track Merkle box in a multi-track fragment is verified ──────
const EX: BmffExclusion[] = [{ xpath: '/uuid', data: [{ offset: 8, value: Array.from(C2PA_UUID) }] }]

async function buildTwoTrackFragment (): Promise<Uint8Array> {
    // A plausible fragment: ftyp + two C2PA merkle boxes (track 0 and track 1).
    return new Uint8Array([
        ...box('ftyp', new Array(8).fill(0x11)),
        ...c2paMerkleBox(merkleCbor(1, 0, 0)),
        ...c2paMerkleBox(merkleCbor(1, 1, 0))
    ])
}

test('BMFF-1: a two-track fragment verifies when BOTH boxes match a map (no-op for legit)', async () => {
    const frag = await buildTwoTrackFragment()
    const { computeBmffHash } = await import('../../src/bmff/bmffHash')
    const leaf = await computeBmffHash(frag, { exclusions: EX, alg: 'SHA-256', bmffV2: true })
    const maps: MerkleMap[] = [
        { uniqueId: 1, localId: 0, count: 1, hashes: [leaf] },
        { uniqueId: 1, localId: 1, count: 1, hashes: [leaf] }
    ]
    assert.equal(await verifyFragment(frag, maps, EX, undefined, 'sha256'), true)
})

test('BMFF-1: a second-track box with NO matching map fails the fragment (was silently ignored)', async () => {
    const frag = await buildTwoTrackFragment()
    const { computeBmffHash } = await import('../../src/bmff/bmffHash')
    const leaf = await computeBmffHash(frag, { exclusions: EX, alg: 'SHA-256', bmffV2: true })
    // Only track 0 has a map; the track-1 merkle box is unmatched. Pre-fix, the reader
    // verified only the first box and reported the fragment authentic.
    const maps: MerkleMap[] = [{ uniqueId: 1, localId: 0, count: 1, hashes: [leaf] }]
    assert.equal(await verifyFragment(frag, maps, EX, undefined, 'sha256'), false)
})

test('BMFF-1: a fragment with no merkle box cannot be verified', async () => {
    const frag = new Uint8Array(box('ftyp', new Array(8).fill(0x11)))
    assert.equal(await verifyFragment(frag, [{ uniqueId: 1, localId: 0, count: 1, hashes: [new Uint8Array(32)] }], EX, undefined, 'sha256'), false)
})
