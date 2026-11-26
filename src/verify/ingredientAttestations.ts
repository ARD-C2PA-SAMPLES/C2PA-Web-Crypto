/**
 * @copyright
 * (c) 2026 netTrek GmbH & Co. KG
 *
 * Reconciles ingredient-scoped findings with the validation results an ingredient
 * assertion recorded when the ingredient was ingested (§15.8.2 / ingredient v3
 * `validationResults`), mirroring c2pa-rs >= 0.92 `ValidationResults::from_store`:
 *
 *  - a finding about a non-active manifest that a referenced ingredient assertion
 *    already recorded (same code and absolute URL) is not reported again;
 *  - `signingCredential.expired` about a non-active manifest is dropped when an
 *    ingredient assertion attests `claimSignature.insideValidity` for that same
 *    manifest, i.e. the credential was valid when the manifest was ingested.
 *
 * Findings about the active manifest are always kept, so no ingredient can cancel them.
 */

import type { ValidationStatus } from '../types'
import type { ParsedStore } from '../model/parseManifestStore'

const PREFIX = 'self#jumbf='

/**
 * Manifest label from an absolute JUMBF URI (`self#jumbf=/c2pa/<label>/...`) or a bare
 * manifest label (claim-level statuses), else null (c2pa-rs #2535).
 */
function manifestLabelFromUri (uri: unknown): string | null {
    if (typeof uri !== 'string') return null
    if (uri.startsWith('urn:') && !uri.includes('/')) return uri
    const raw = uri.startsWith(PREFIX) ? uri.slice(PREFIX.length) : uri
    const parts = raw.split('/')
    return parts.length > 2 && parts[1] === 'c2pa' ? parts[2] : null
}

/** c2pa-rs `make_absolute`: relative `self#jumbf=` URIs are resolved against the ingredient's manifest. */
function makeAbsolute (uri: unknown, label: string | null): unknown {
    if (typeof uri !== 'string' || !uri.startsWith(PREFIX) || !label) return uri
    if (manifestLabelFromUri(uri) !== null) return uri
    const raw = uri.slice(PREFIX.length).replace(/^\//, '')
    return `${PREFIX}/c2pa/${label}/${raw}`
}

type Rec = Record<string, unknown>
const asArray = (v: unknown): Rec[] => Array.isArray(v) ? v.filter((x): x is Rec => !!x && typeof x === 'object') : []

function codesOf (group: unknown): Rec[] {
    const g = (group && typeof group === 'object' ? group : {}) as Rec
    return [...asArray(g.success), ...asArray(g.informational), ...asArray(g.failure)]
}

/** The statuses an ingredient assertion recorded, flattened like c2pa-rs `validation_status()`. */
function recordedStatuses (ingredient: Rec): Rec[] {
    const vr = ingredient.validationResults as Rec | undefined
    if (vr && typeof vr === 'object') {
        return [
            ...codesOf(vr.activeManifest),
            ...asArray(vr.ingredientDeltas).flatMap(d => codesOf(d.validationDeltas))
        ]
    }
    return asArray(ingredient.validationStatus)
}

function ingredientRef (ingredient: Rec): string | null {
    const ref = (ingredient.activeManifest ?? ingredient.c2pa_manifest) as Rec | undefined
    return manifestLabelFromUri(ref?.url)
}

function decodedIngredients (store: ParsedStore, label: string): Rec[] {
    const m = store.byLabel.get(label)
    if (!m) return []
    return m.assertions
        .filter(a => a.label.startsWith('c2pa.ingredient'))
        .map(a => a.decoded)
        .filter((d): d is Rec => !!d && typeof d === 'object')
}

/** Labels of the manifests reachable from the active manifest through ingredient references. */
function referencedClaims (store: ParsedStore): Set<string> {
    const seen = new Set<string>()
    const queue = store.activeLabel ? [store.activeLabel] : []
    while (queue.length > 0) {
        const label = queue.shift()!
        if (seen.has(label)) continue
        seen.add(label)
        for (const ing of decodedIngredients(store, label)) {
            const ref = ingredientRef(ing)
            if (ref && !seen.has(ref)) queue.push(ref)
        }
    }
    return seen
}

export function dropAttestedIngredientStatuses (statuses: ValidationStatus[], store: ParsedStore): ValidationStatus[] {
    const active = store.activeLabel
    const isActive = (s: ValidationStatus): boolean => manifestLabelFromUri(s.url) === active
    if (!statuses.some(s => !isActive(s))) return statuses

    const recorded = new Set<string>()
    const attestedInsideValidity = new Set<string>()
    for (const label of referencedClaims(store)) {
        for (const ing of decodedIngredients(store, label)) {
            const own = ingredientRef(ing)
            for (const s of recordedStatuses(ing)) {
                if (typeof s.code !== 'string') continue
                const url = makeAbsolute(s.url, own)
                recorded.add(`${s.code} @ ${String(url)}`)
                if (s.code === 'claimSignature.insideValidity' && own && manifestLabelFromUri(url) === own) {
                    attestedInsideValidity.add(own)
                }
            }
        }
    }

    return statuses.filter(s => {
        if (isActive(s)) return true
        if (recorded.has(`${s.code} @ ${String(s.url)}`)) return false
        const label = manifestLabelFromUri(s.url)
        return !(s.code === 'signingCredential.expired' && label !== null && attestedInsideValidity.has(label))
    })
}
