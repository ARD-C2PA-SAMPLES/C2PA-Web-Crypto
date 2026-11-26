// Actions-assertion validation (§18.15.4.5, line 7112): a `c2pa.created` action must
// record a `digitalSourceType`. Mirrors c2pa-rs `verify_actions` ("2.b.v"), which is
// the gating source of `assertion.action.malformed`.
//
// This closed the one known FALSE-ACCEPT divergence: before it, a manifest whose
// `c2pa.created` action omits the field reached `Trusted` here while the reference
// reported `Invalid`. The cases below pin each deliberate parity decision, so a
// well-meant "improvement" (validating the value, covering v1, covering `__N`
// instances) fails the suite instead of silently diverging.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { ORACLE_SETTINGS } from '../oracleSettings'
import { readC2paBox } from '../../src/bmff/c2paBox'
import { parseJumbf, type JumbfBox } from '../../src/jumbf/parseJumbf'
import { parseManifestStore, type ParsedAssertion, type ParsedManifest } from '../../src/model/parseManifestStore'
import type { HashedUriRef, ParsedClaim } from '../../src/claim/parseClaim'
import { actionIssues, ingredientAssertionIssues } from '../../src/verify/structuralChecks'

const MALFORMED = 'assertion.action.malformed'

function emptyBox (): JumbfBox {
    return { type: '', label: undefined, range: { start: 0, end: 0 }, children: [], dataRange: undefined } as unknown as JumbfBox
}

function ref (label: string): HashedUriRef {
    return { label, url: `self#jumbf=c2pa.assertions/${label}`, hash: new Uint8Array(0) } as HashedUriRef
}

/** An ingredient assertion with the given relationship. */
function ingredient (label: string, relationship: string): ParsedAssertion {
    return { label, dataType: 'cbor', raw: new Uint8Array(0), decoded: { relationship }, box: emptyBox() }
}

/** An actions assertion whose `actions` array is exactly `actions`. */
function actionsAssertion (label: string, actions: Array<Record<string, unknown>>): ParsedAssertion {
    return { label, dataType: 'cbor', raw: new Uint8Array(0), decoded: { actions }, box: emptyBox() }
}

function mkManifest (
    assertions: ParsedAssertion[],
    opts: { claimVersion?: 1 | 2, gathered?: string[], created?: string[] } = {}
): ParsedManifest {
    const created = opts.created ?? assertions.map(a => a.label).filter(l => !(opts.gathered ?? []).includes(l))
    const claim: ParsedClaim = {
        version: opts.claimVersion ?? 2,
        alg: 'sha256',
        createdAssertions: created.map(ref),
        gatheredAssertions: (opts.gathered ?? []).map(ref),
        redactedAssertions: [],
        raw: {}
    }
    return {
        label: 'urn:c2pa:M',
        claimVersion: opts.claimVersion ?? 2,
        claim,
        claimRaw: new Uint8Array(0),
        assertions,
        duplicateAssertionLabels: new Set(),
        box: emptyBox(),
        claimBox: emptyBox(),
        assertionStoreBox: emptyBox(),
        signatureBox: undefined
    }
}

const codes = (m: ParsedManifest): string[] => actionIssues(m).map(i => i.code)

test('c2pa.created without digitalSourceType → assertion.action.malformed on the assertion URL', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions.v2', [{ action: 'c2pa.created' }])])
    const issues = actionIssues(m)
    assert.deepEqual(issues, [{
        code: MALFORMED,
        manifestLabel: 'urn:c2pa:M',
        suffix: 'c2pa.assertions/c2pa.actions.v2'
    }])
})

test('c2pa.created with digitalSourceType → no issue', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions.v2', [
        { action: 'c2pa.created', digitalSourceType: 'http://c2pa.org/digitalsourcetype/empty' }
    ])])
    assert.deepEqual(codes(m), [])
})

test('presence only: an empty digitalSourceType still passes (c2pa-rs checks is_none)', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions.v2', [{ action: 'c2pa.created', digitalSourceType: '' }])])
    assert.deepEqual(codes(m), [])
})

test('v1 claims are exempt (verify_actions returns early without strict_v1_validation)', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions', [{ action: 'c2pa.created' }])], { claimVersion: 1 })
    assert.deepEqual(codes(m), [])
})

test('c2pa.opened needs no digitalSourceType (line 7118)', () => {
    const m = mkManifest([
        actionsAssertion('c2pa.actions.v2', [{ action: 'c2pa.opened', parameters: { ingredients: [ref('c2pa.ingredient.v3')] } }, { action: 'c2pa.published' }]),
        ingredient('c2pa.ingredient.v3', 'parentOf')
    ])
    assert.deepEqual(codes(m), [])
})

test('the unversioned c2pa.actions label is covered too (the cloudfront shape)', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions', [{ action: 'c2pa.created' }])])
    assert.deepEqual(codes(m), [MALFORMED])
})

test('a __N duplicate-instance label is NOT covered (c2pa-rs label_root strips .vN only)', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions.v2__1', [{ action: 'c2pa.created' }])])
    assert.deepEqual(codes(m), [])
})

test('gathered actions assertions are in scope', () => {
    const m = mkManifest(
        [actionsAssertion('c2pa.actions.v2', [{ action: 'c2pa.created' }])],
        { created: [], gathered: ['c2pa.actions.v2'] }
    )
    assert.deepEqual(codes(m), [MALFORMED])
})

test('an actions assertion the claim does not reference is out of scope', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions.v2', [{ action: 'c2pa.created' }])], { created: [] })
    assert.deepEqual(codes(m), [])
})

test('one issue per offending action, matching the per-action log_item', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions.v2', [
        { action: 'c2pa.created' },
        { action: 'c2pa.edited', digitalSourceType: 'x' },
        { action: 'c2pa.created' }
    ])])
    // two inception actions (claim URL), the second one not first, and two missing digitalSourceTypes
    assert.deepEqual(actionIssues(m).map(i => i.url ?? i.suffix), [
        'urn:c2pa:M',
        'c2pa.assertions/c2pa.actions.v2',
        'c2pa.assertions/c2pa.actions.v2',
        'c2pa.assertions/c2pa.actions.v2'
    ])
    assert.deepEqual(codes(m), [MALFORMED, MALFORMED, MALFORMED, MALFORMED])
})

test('a missing or non-array actions array is malformed and does not throw', () => {
    for (const decoded of [{}, { actions: null }, { actions: 'nope' }, null, 42]) {
        const m = mkManifest([{
            label: 'c2pa.actions.v2', dataType: 'cbor', raw: new Uint8Array(0), decoded, box: emptyBox()
        }])
        assert.deepEqual(codes(m), [MALFORMED], `decoded=${JSON.stringify(decoded)}`)
    }
})

// ── Full c2pa-rs verify_actions / ingredient_checks rule set (C2PA 2.4) ─────────────

const MISMATCH = 'assertion.action.ingredientMismatch'
const created = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({ action: 'c2pa.created', digitalSourceType: 'x', ...extra })

test('a standard manifest must start with c2pa.created or c2pa.opened; an update manifest need not', () => {
    const m = mkManifest([actionsAssertion('c2pa.actions.v2', [{ action: 'c2pa.edited' }])])
    assert.deepEqual(actionIssues(m), [{ code: MALFORMED, manifestLabel: 'urn:c2pa:M', url: 'urn:c2pa:M' }])
    assert.deepEqual(codes({ ...m, isUpdateManifest: true }), [])
})

test('an inception action outside the first actions assertion is malformed', () => {
    const m = mkManifest([
        actionsAssertion('c2pa.actions.v2', [created()]),
        actionsAssertion('c2pa.actions.v2__1', [{ action: 'c2pa.edited' }])
    ])
    assert.deepEqual(codes(m), [])
    const m2 = mkManifest([actionsAssertion('c2pa.actions', [created()]), actionsAssertion('c2pa.actions.v2', [created()])])
    assert.deepEqual(codes(m2), [MALFORMED, MALFORMED])
})

test('opened needs exactly one parentOf ingredient; placed/removed a componentOf one', () => {
    const opened = (params?: Record<string, unknown>): ParsedManifest => mkManifest([
        actionsAssertion('c2pa.actions.v2', [{ action: 'c2pa.opened', ...(params ? { parameters: params } : {}) }]),
        ingredient('c2pa.ingredient.v3', 'componentOf')
    ])
    assert.deepEqual(codes(opened()), [MISMATCH], 'no parameters')
    assert.deepEqual(codes(opened({})), [MISMATCH], 'no ingredient(s)')
    assert.deepEqual(codes(opened({ ingredients: [] })), [MISMATCH, MISMATCH], 'empty array')
    assert.deepEqual(codes(opened({ ingredients: [ref('c2pa.ingredient.v3')] })), [MISMATCH], 'wrong relationship')

    const placed = mkManifest([
        actionsAssertion('c2pa.actions.v2', [created(), { action: 'c2pa.placed', parameters: { ingredients: [ref('c2pa.ingredient.v3')] } }]),
        ingredient('c2pa.ingredient.v3', 'componentOf')
    ])
    assert.deepEqual(codes(placed), [])
})

test('transcoded/repackaged ingredients must be parentOf', () => {
    const m = (rel: string): ParsedManifest => mkManifest([
        actionsAssertion('c2pa.actions.v2', [created(), { action: 'c2pa.transcoded', parameters: { ingredients: [ref('c2pa.ingredient.v3')] } }]),
        ingredient('c2pa.ingredient.v3', rel)
    ])
    assert.deepEqual(codes(m('parentOf')), [])
    assert.deepEqual(codes(m('componentOf')), [MISMATCH])
})

test('translated needs both language parameters', () => {
    const m = (parameters: Record<string, unknown>): ParsedManifest =>
        mkManifest([actionsAssertion('c2pa.actions.v2', [created(), { action: 'c2pa.translated', parameters }])])
    assert.deepEqual(codes(m({ sourceLanguage: 'de', targetLanguage: 'en' })), [])
    assert.deepEqual(codes(m({ sourceLanguage: 'de' })), [MALFORMED])
})

test('relatedAssertions: non-empty, resolvable in this manifest, never actions or ingredients', () => {
    const m = (related: unknown[]): ParsedManifest => mkManifest([
        actionsAssertion('c2pa.actions.v2', [created({ parameters: { relatedAssertions: related } })]),
        ingredient('c2pa.ingredient.v3', 'parentOf'),
        { label: 'c2pa.soft-binding', dataType: 'cbor', raw: new Uint8Array(0), decoded: {}, box: emptyBox() }
    ])
    assert.deepEqual(codes(m([ref('c2pa.soft-binding')])), [])
    assert.deepEqual(codes(m([])), [MALFORMED])
    assert.deepEqual(codes(m([ref('c2pa.unknown')])), [MALFORMED])
    assert.deepEqual(codes(m([ref('c2pa.ingredient.v3')])), [MALFORMED])
})

test('a watermark action needs a soft-binding assertion', () => {
    const m = (withBinding: boolean): ParsedManifest => mkManifest([
        actionsAssertion('c2pa.actions.v2', [created(), { action: 'c2pa.watermarked.bound' }]),
        ...(withBinding ? [{ label: 'c2pa.soft-binding', dataType: 'cbor' as const, raw: new Uint8Array(0), decoded: {}, box: emptyBox() }] : [])
    ])
    assert.deepEqual(codes(m(true)), [])
    assert.deepEqual(codes(m(false)), ['assertion.action.softBindingMissing'])
})

test('icons must resolve to a claim assertion with the same hash', () => {
    const icon = { url: 'self#jumbf=c2pa.assertions/c2pa.icon', hash: new Uint8Array(0) }
    const m = (iconAssertion: boolean, hash = new Uint8Array(0)): ParsedManifest => mkManifest([
        actionsAssertion('c2pa.actions.v2', [created({ softwareAgent: { name: 'x', icon: { ...icon, hash } } })]),
        ...(iconAssertion ? [{ label: 'c2pa.icon', dataType: 'cbor' as const, raw: new Uint8Array(0), decoded: {}, box: emptyBox() }] : [])
    ])
    assert.deepEqual(codes(m(true)), [])
    assert.deepEqual(codes(m(true, new Uint8Array([1]))), ['assertion.hashedURI.mismatch'])
    assert.deepEqual(codes(m(false)), ['assertion.missing'])
})

test('ingredient assertions: not both activeManifest and digitalSourceType; v3 with a manifest records validationResults', () => {
    const m = (decoded: Record<string, unknown>): string[] =>
        ingredientAssertionIssues(mkManifest([{ label: 'c2pa.ingredient.v3', dataType: 'cbor', raw: new Uint8Array(0), decoded, box: emptyBox() }])).map(i => i.code)
    const manifest = { url: 'self#jumbf=/c2pa/urn:c2pa:X', hash: new Uint8Array(0) }
    assert.deepEqual(m({ relationship: 'parentOf', activeManifest: manifest, validationResults: {} }), [])
    assert.deepEqual(m({ relationship: 'parentOf', activeManifest: manifest }), ['assertion.ingredient.malformed'])
    assert.deepEqual(m({ relationship: 'parentOf', activeManifest: manifest, validationResults: {}, digitalSourceType: 'x' }), ['assertion.ingredient.malformed'])
})

// ── End-to-end against real fixtures, at parity with c2pa-web 0.17.2 ──

function parseStore (rel: string) {
    const box = readC2paBox(new Uint8Array(readFileSync(`test/fixtures/${rel}`)))
    if (!box || box.purpose !== 'manifest') throw new Error('no manifest box')
    return parseManifestStore(parseJumbf(box.jumbf)!, box.jumbf)
}

// The check runs over every manifest in the validation set, not just the active one
// (c2pa-rs calls verify_actions from verify_internal, once per claim). In real_v1 the
// offender is an INGREDIENT manifest; c2pa-web 0.17.2 reports the same URL.
test('real_v1 fixture: exactly the ingredient manifest 5c73ed0c is flagged', () => {
    const store = parseStore('real_v1/AVC540/init.mp4')
    const flagged = store.manifests.filter(m => actionIssues(m).length > 0).map(m => m.label)
    assert.deepEqual(flagged, ['urn:c2pa:5c73ed0c-cbea-4e95-8519-9feb118d6f6e'])
    assert.notEqual(store.activeLabel, 'urn:c2pa:5c73ed0c-cbea-4e95-8519-9feb118d6f6e', 'offender is not the active manifest')
})

test('genai_v1 + firefly_meta fixtures stay clean (no over-firing)', () => {
    for (const rel of ['genai_v1/AVC540/init.mp4', 'firefly_meta/init.mp4']) {
        const store = parseStore(rel)
        for (const m of store.manifests) {
            assert.deepEqual(actionIssues(m), [], `${rel} / ${m.label}`)
        }
    }
})

test('end-to-end: real_v1 reports the code and is Invalid; genai_v1 unaffected', async () => {
    const c2pa = await createC2pa({ settings: ORACLE_SETTINGS })
    const bad = await c2pa.reader.fromBlobFragment(
        'video/mp4',
        new Blob([new Uint8Array(readFileSync('test/fixtures/real_v1/AVC540/init.mp4'))]),
        new Blob([new Uint8Array(readFileSync('test/fixtures/real_v1/AVC540/seg-00001.m4s'))])
    )
    const badStore = await bad!.manifestStore()
    assert.ok((badStore.validation_status ?? []).some(s => s.code === MALFORMED), 'code present')
    assert.equal(badStore.validation_state, 'Invalid')

    const good = await c2pa.reader.fromBlobFragment(
        'video/mp4',
        new Blob([new Uint8Array(readFileSync('test/fixtures/genai_v1/AVC540/init.mp4'))]),
        new Blob([new Uint8Array(readFileSync('test/fixtures/genai_v1/AVC540/seg-00001.m4s'))])
    )
    const goodStore = await good!.manifestStore()
    assert.ok(!(goodStore.validation_status ?? []).some(s => s.code === MALFORMED), 'no code on a conformant stream')
})
