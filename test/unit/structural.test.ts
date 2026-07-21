// Structural hard-fails regression (§15.10.1 hard-binding count,
// §15.11 ingredient manifest hash). Fixtures are clean, so the checks are no-ops;
// these synthesize failures via crafted manifests and a tampered ingredient box.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf } from '../../src/jumbf/parseJumbf'
import { parseManifestStore, type ParsedAssertion, type ParsedManifest, type ParsedStore } from '../../src/model/parseManifestStore'
import {
    isHardBinding, hardBindingCountIssues, ingredientManifestIssues, resolveBindingManifest, redactionIssues
} from '../../src/verify/structuralChecks'
import type { ParsedClaim } from '../../src/claim/parseClaim'
import type { JumbfBox } from '../../src/jumbf/parseJumbf'

function initBytes (stream: string, rel = 'AVC540/init.mp4'): Uint8Array {
    return new Uint8Array(readFileSync(`test/fixtures/${stream}/${rel}`))
}
function parseStore (init: Uint8Array): ParsedStore {
    const box = readC2paBox(init)
    if (!box || box.purpose !== 'manifest') throw new Error('no manifest box')
    return parseManifestStore(parseJumbf(box.jumbf)!, box.jumbf)
}

// ── isHardBinding filter (mirrors c2pa-rs hash_assertions exact-root match) ──────
test('isHardBinding matches the c2pa-rs hash-assertion set exactly', () => {
    // §15.10.1.2 hard-binding-to-content set (incl. c2pa.hash.collection.data per spec).
    for (const yes of ['c2pa.hash.data', 'c2pa.hash.bmff.v2', 'c2pa.hash.bmff.v3',
        'c2pa.hash.boxes', 'c2pa.hash.collection.data']) {
        assert.equal(isHardBinding(yes), true, yes)
    }
    // multipart (.part), multi-asset, and the UNVERSIONED v1 c2pa.hash.bmff (§18.6.1:
    // validators shall ignore it) are NOT hard bindings to content.
    for (const no of ['c2pa.hash.data.part', 'c2pa.hash.data.part__1', 'c2pa.hash.multi-asset',
        'c2pa.hash.bmff', 'c2pa.actions.v2', 'c2pa.ingredient.v3']) {
        assert.equal(isHardBinding(no), false, no)
    }
})

test('v1 c2pa.hash.bmff as the sole binding → claim.hardBindings.missing (§18.6.1 ignore)', () => {
    // A manifest whose only hard binding is the unversioned (v1) bmff assertion has no
    // hard binding a validator will honor → fail-closed, rather than counting a binding
    // the Merkle/standalone path (keyed on .v2/.v3) never verifies.
    const issues = hardBindingCountIssues(mkManifest(['c2pa.hash.bmff', 'c2pa.actions.v2']))
    assert.deepEqual(issues, [{ code: 'claim.hardBindings.missing', manifestLabel: 'urn:c2pa:M', suffix: 'c2pa.claim' }])
})

// ── Known-good gate: every fixture manifest is clean (mandatory before hard-fail) ──
for (const stream of ['genai_v1', 'real_v1', 'schattenflotte_v3', 'gaza_v1']) {
    test(`${stream}: hard-binding count + ingredient hashes are clean (no-op)`, async () => {
        const store = parseStore(initBytes(stream))
        const active = store.byLabel.get(store.activeLabel!)!
        assert.deepEqual(hardBindingCountIssues(active), [], 'active hard-binding count')
        for (const m of store.manifests) {
            assert.deepEqual(await ingredientManifestIssues(m, store, []), [], `${m.label} ingredient hashes`)
        }
    })
}

// ── Ingredient manifest hash mismatch (deterministic, tampered target box) ───────
test('ingredient.manifest.mismatch when the referenced manifest box is tampered', async () => {
    const store = parseStore(initBytes('genai_v1'))
    // Find a manifest with an ingredient referencing another manifest in the store.
    let owner: ParsedManifest | undefined
    let targetLabel: string | undefined
    for (const m of store.manifests) {
        for (const a of m.assertions) {
            if (!a.label.startsWith('c2pa.ingredient')) continue
            const d = a.decoded as { activeManifest?: { url?: string }, c2pa_manifest?: { url?: string } }
            const url = d?.activeManifest?.url ?? d?.c2pa_manifest?.url
            const urn = url?.match(/\/c2pa\/([^/]+)/)?.[1]
            if (urn && store.byLabel.has(urn)) { owner = m; targetLabel = urn; break }
        }
        if (owner) break
    }
    assert.ok(owner && targetLabel, 'found an ingredient→manifest reference')
    const target = store.byLabel.get(targetLabel!)!
    // Tamper one byte inside the referenced manifest's box in a copy of the buffer.
    const tampered = new Uint8Array(store.buffer)
    tampered[target.box.range.start + 16] ^= 0xff
    const tamperedStore = { ...store, buffer: tampered }
    const issues = await ingredientManifestIssues(owner!, tamperedStore, [])
    assert.ok(issues.some(i => i.code === 'ingredient.manifest.mismatch'), `expected mismatch, got ${JSON.stringify(issues)}`)
})

// ── Ingredient manifest hash mismatch tolerated by a redaction ───────────────────
test('a redaction of the referenced manifest suppresses ingredient.manifest.mismatch', async () => {
    const store = parseStore(initBytes('genai_v1'))
    let owner: ParsedManifest | undefined, targetLabel: string | undefined
    for (const m of store.manifests) {
        for (const a of m.assertions) {
            if (!a.label.startsWith('c2pa.ingredient')) continue
            const d = a.decoded as { activeManifest?: { url?: string }, c2pa_manifest?: { url?: string } }
            const urn = (d?.activeManifest?.url ?? d?.c2pa_manifest?.url)?.match(/\/c2pa\/([^/]+)/)?.[1]
            if (urn && store.byLabel.has(urn)) { owner = m; targetLabel = urn; break }
        }
        if (owner) break
    }
    const target = store.byLabel.get(targetLabel!)!
    const tampered = new Uint8Array(store.buffer)
    tampered[target.box.range.start + 16] ^= 0xff
    const tamperedStore = { ...store, buffer: tampered }
    const redactionUri = `self#jumbf=/c2pa/${targetLabel}/c2pa.assertions/c2pa.actions.v2`
    const issues = await ingredientManifestIssues(owner!, tamperedStore, [redactionUri])
    assert.deepEqual(issues, [], 'redaction suppresses the mismatch')
})

// ── crafted-manifest unit tests: hard-binding count + missing ────────────────────
function emptyBox (): JumbfBox {
    return { type: '', typeUuid: new Uint8Array(0), children: [], range: { start: 0, end: 0 } }
}
function mkAssertion (label: string): ParsedAssertion {
    return { label, dataType: 'cbor', raw: new Uint8Array(0), decoded: {}, box: emptyBox() }
}
function mkManifest (labels: string[], opts: { update?: boolean } = {}): ParsedManifest {
    const claim: ParsedClaim = {
        version: 2, alg: 'sha256', createdAssertions: [], gatheredAssertions: [],
        redactedAssertions: [], raw: {}
    }
    return {
        label: 'urn:c2pa:M', claimVersion: 2, isUpdateManifest: opts.update ?? false,
        claim, claimRaw: new Uint8Array(0), assertions: labels.map(mkAssertion),
        duplicateAssertionLabels: new Set(),
        box: emptyBox(), claimBox: emptyBox(), assertionStoreBox: emptyBox(), signatureBox: undefined
    }
}

// ── STATE-1: update-manifest binding resolution via the parentOf ingredient chain ──
/** A manifest with the given label, update flag, and optional parentOf target URN. */
function mkNode (label: string, opts: { update?: boolean, parentOf?: string, bindings?: string[] } = {}): ParsedManifest {
    const m = mkManifest(opts.bindings ?? [], { update: opts.update })
    m.label = label
    if (opts.parentOf) {
        const ing = mkAssertion('c2pa.ingredient.v3')
        ing.decoded = { relationship: 'parentOf', c2pa_manifest: { url: `self#jumbf=/c2pa/${opts.parentOf}`, hash: new Uint8Array([1]) } }
        m.assertions.push(ing)
    }
    return m
}
function mkStore (nodes: ParsedManifest[]): ParsedStore {
    return { box: emptyBox(), manifests: nodes, byLabel: new Map(nodes.map(n => [n.label, n])), activeLabel: nodes[nodes.length - 1].label, buffer: new Uint8Array(0) }
}

test('STATE-1: a standard active manifest resolves to itself', () => {
    const a = mkNode('urn:c2pa:A', { bindings: ['c2pa.hash.bmff.v3'] })
    assert.equal(resolveBindingManifest(a, mkStore([a])), a)
})

test('STATE-1: an update-active manifest resolves to its standard parent via parentOf', () => {
    const parent = mkNode('urn:c2pa:P', { bindings: ['c2pa.hash.bmff.v3'] })
    const upd = mkNode('urn:c2pa:U', { update: true, parentOf: 'urn:c2pa:P' })
    assert.equal(resolveBindingManifest(upd, mkStore([parent, upd])), parent)
})

test('STATE-1: a chain of update manifests walks to the first standard manifest', () => {
    const parent = mkNode('urn:c2pa:P', { bindings: ['c2pa.hash.bmff.v3'] })
    const mid = mkNode('urn:c2pa:M2', { update: true, parentOf: 'urn:c2pa:P' })
    const top = mkNode('urn:c2pa:U', { update: true, parentOf: 'urn:c2pa:M2' })
    assert.equal(resolveBindingManifest(top, mkStore([parent, mid, top])), parent)
})

test('STATE-1: an update-active manifest with NO parentOf ingredient is unresolved (null)', () => {
    const upd = mkNode('urn:c2pa:U', { update: true })
    assert.equal(resolveBindingManifest(upd, mkStore([upd])), null)
})

test('STATE-1: an update-active manifest whose parentOf points at an absent manifest is unresolved', () => {
    const upd = mkNode('urn:c2pa:U', { update: true, parentOf: 'urn:c2pa:GONE' })
    assert.equal(resolveBindingManifest(upd, mkStore([upd])), null)
})

test('STATE-1: a parentOf cycle is unresolved (no infinite loop)', () => {
    const u1 = mkNode('urn:c2pa:U1', { update: true, parentOf: 'urn:c2pa:U2' })
    const u2 = mkNode('urn:c2pa:U2', { update: true, parentOf: 'urn:c2pa:U1' })
    assert.equal(resolveBindingManifest(u1, mkStore([u1, u2])), null)
})

// ── STATE-3: a redacted assertion still present must have zeroed content ──────────
/** An ingredient assertion whose superbox carries one content box with the given bytes. */
function ingredientWith (label: string, content: number[]): ParsedAssertion {
    return {
        label, dataType: 'cbor', raw: new Uint8Array(content), decoded: null,
        box: {
            type: '', typeUuid: new Uint8Array(0), range: { start: 0, end: 0 },
            children: [{ type: '', typeUuid: new Uint8Array(0), children: [], dataType: 'cbor', data: new Uint8Array(content), range: { start: 0, end: content.length } }]
        }
    }
}
function redactingStore (content: number[] | null): { active: ParsedManifest, store: ParsedStore } {
    const ingredient = mkNode('urn:c2pa:N')
    ingredient.assertions = content === null ? [] : [ingredientWith('some.metadata', content)]
    const active = mkNode('urn:c2pa:M', { bindings: ['c2pa.hash.bmff.v3'] })
    active.claim.redactedAssertions = ['self#jumbf=/c2pa/urn:c2pa:N/c2pa.assertions/some.metadata']
    return { active, store: mkStore([ingredient, active]) }
}

test('STATE-3: a redacted ingredient assertion with non-zero content → assertion.notRedacted', () => {
    const { active, store } = redactingStore([1, 2, 3])
    assert.deepEqual(redactionIssues(active, store),
        [{ code: 'assertion.notRedacted', manifestLabel: 'urn:c2pa:M', suffix: 'c2pa.assertions/some.metadata' }])
})

test('STATE-3: a properly-zeroed redacted assertion → no issue (no-op)', () => {
    const { active, store } = redactingStore([0, 0, 0])
    assert.deepEqual(redactionIssues(active, store), [])
})

test('STATE-3: a redaction by removal (assertion absent) → no issue', () => {
    const { active, store } = redactingStore(null)
    assert.deepEqual(redactionIssues(active, store), [])
})

test('standard manifest with zero hard bindings → claim.hardBindings.missing', () => {
    const issues = hardBindingCountIssues(mkManifest(['c2pa.actions.v2']))
    assert.deepEqual(issues, [{ code: 'claim.hardBindings.missing', manifestLabel: 'urn:c2pa:M', suffix: 'c2pa.claim' }])
})

test('standard manifest with two hard bindings → assertion.multipleHardBindings', () => {
    const issues = hardBindingCountIssues(mkManifest(['c2pa.hash.bmff.v3', 'c2pa.hash.data']))
    assert.deepEqual(issues, [{ code: 'assertion.multipleHardBindings', manifestLabel: 'urn:c2pa:M' }])
})

test('update manifest carrying a hash assertion → manifest.update.invalid', () => {
    const issues = hardBindingCountIssues(mkManifest(['c2pa.hash.bmff.v3'], { update: true }))
    assert.deepEqual(issues, [{ code: 'manifest.update.invalid', manifestLabel: 'urn:c2pa:M', suffix: 'c2pa.claim' }])
})

test('update manifest with no hash assertion is valid (no issue)', () => {
    assert.deepEqual(hardBindingCountIssues(mkManifest(['c2pa.actions.v2'], { update: true })), [])
})

test('ingredient.manifest.missing when the referenced manifest is absent from the store', async () => {
    const owner = mkManifest(['c2pa.ingredient.v3'])
    owner.assertions[0].decoded = { activeManifest: { url: 'self#jumbf=/c2pa/urn:c2pa:GONE', hash: new Uint8Array([1, 2, 3]) } }
    const store: ParsedStore = { box: emptyBox(), manifests: [owner], byLabel: new Map([[owner.label, owner]]), activeLabel: owner.label, buffer: new Uint8Array(0) }
    const issues = await ingredientManifestIssues(owner, store, [])
    assert.deepEqual(issues, [{ code: 'ingredient.manifest.missing', manifestLabel: 'urn:c2pa:M', suffix: 'c2pa.assertions/c2pa.ingredient.v3' }])
})

// ── e2e: tampering an ingredient manifest box in the init → Invalid ──────────────
test('e2e: tampering a referenced ingredient manifest box → validation_state Invalid', async () => {
    const stream = 'genai_v1'
    const init = initBytes(stream)
    const store = parseStore(init)
    // genai active (d1faedb6) references feb97aa3 via c2pa.ingredient.v3.
    const target = store.byLabel.get('urn:c2pa:feb97aa3-b2b9-4d95-bb47-0aaa5c73d64a')!
    const box = readC2paBox(init) as { jumbf: Uint8Array }
    const tamperedInit = new Uint8Array(init)
    tamperedInit[box.jumbf.byteOffset + target.box.range.start + 16] ^= 0xff
    const c2pa = await createC2pa()
    const reader = await c2pa.reader.fromBlobFragment(
        'video/mp4', new Blob([tamperedInit]), new Blob([initBytes(stream, 'AVC540/seg-00001.m4s')]))
    const ms = await reader!.manifestStore()
    assert.equal(ms.validation_state, 'Invalid')
    const codes = (ms.validation_status ?? []).map(s => s.code)
    assert.ok(codes.includes('ingredient.manifest.mismatch'), `expected ingredient.manifest.mismatch, got ${JSON.stringify(codes)}`)
})
