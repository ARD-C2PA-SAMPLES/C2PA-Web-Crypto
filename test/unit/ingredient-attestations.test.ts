// Reconciliation of ingredient findings with what the ingredient recorded at ingestion
// (c2pa-rs >= 0.92 ValidationResults::from_store, incl. #2535). real_v1 covers the
// attested-expiry case end to end (status-codes.test.ts); these pin the edge rules.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { dropAttestedIngredientStatuses } from '../../src/verify/ingredientAttestations'
import type { ParsedStore, ParsedManifest } from '../../src/model/parseManifestStore'
import type { ValidationStatus } from '../../src/types'

const ACTIVE = 'urn:c2pa:active'
const ING = 'urn:c2pa:ingredient'
const sig = (label: string): string => `self#jumbf=/c2pa/${label}/c2pa.signature`

function store (recorded: Array<{ code: string, url: string }>, referenced = true): ParsedStore {
    const ingredientAssertion = {
        label: 'c2pa.ingredient.v3',
        decoded: {
            relationship: 'parentOf',
            activeManifest: { url: `self#jumbf=/c2pa/${ING}` },
            validationResults: { activeManifest: { success: recorded, informational: [], failure: [] } }
        }
    }
    const manifests = [
        { label: ACTIVE, assertions: referenced ? [ingredientAssertion] : [] },
        { label: ING, assertions: [] }
    ] as unknown as ParsedManifest[]
    return { activeLabel: ACTIVE, manifests, byLabel: new Map(manifests.map(m => [m.label, m])) } as unknown as ParsedStore
}
const st = (code: string, url: string): ValidationStatus => ({ code, url, explanation: code })

test('an attested insideValidity drops the ingredient expiry; the active manifest keeps its own', () => {
    const s = store([{ code: 'claimSignature.insideValidity', url: 'self#jumbf=c2pa.signature' }])
    const kept = dropAttestedIngredientStatuses([st('signingCredential.expired', sig(ING)), st('signingCredential.expired', sig(ACTIVE))], s)
    assert.deepEqual(kept.map(k => k.url), [sig(ACTIVE)])
})

test('an ingredient cannot cancel a claim-level failure logged under the bare active label', () => {
    const s = store([{ code: 'assertion.action.malformed', url: ACTIVE }])
    const kept = dropAttestedIngredientStatuses([st('assertion.action.malformed', ACTIVE)], s)
    assert.equal(kept.length, 1)
})

test('only ingredient assertions of referenced claims attest', () => {
    const s = store([{ code: 'claimSignature.insideValidity', url: 'self#jumbf=c2pa.signature' }], false)
    const kept = dropAttestedIngredientStatuses([st('signingCredential.expired', sig(ING))], s)
    assert.equal(kept.length, 1)
})

test('a recorded identical finding is not reported again', () => {
    const s = store([{ code: 'signingCredential.untrusted', url: 'self#jumbf=c2pa.signature' }])
    assert.deepEqual(dropAttestedIngredientStatuses([st('signingCredential.untrusted', sig(ING))], s), [])
})
