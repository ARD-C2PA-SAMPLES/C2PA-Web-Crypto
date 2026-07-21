// Flat validation_status[] code-set parity vs the (trust-off) WASM oracle (§14).
// Cosmetic — validation_state is asserted elsewhere and is unchanged by this. We
// compare the store-level validation_status as a normalized {code, url} MULTISET
// (order- and explanation-independent). c2pa-rs reports every signer as untrusted
// under a trust-off policy (plus a present CAWG identity on its own URL); this test
// guards that we emit exactly that set — no missing, no extra.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'

interface Spec { init?: string, segments?: string[], mp4?: string }
const STREAMS: Record<string, Spec> = JSON.parse(readFileSync('test/fixtures/streams.json', 'utf8'))
const buf = (rel: string): Uint8Array => new Uint8Array(readFileSync(`test/fixtures/${rel}`))
const key = (v: { code: string, url?: string }): string => `${v.code} @ ${v.url ?? ''}`

function multisetDiff (ours: string[], theirs: string[]): { missing: string[], extra: string[] } {
    const count = (arr: string[]): Map<string, number> => { const m = new Map<string, number>(); for (const k of arr) m.set(k, (m.get(k) ?? 0) + 1); return m }
    const o = count(ours); const t = count(theirs)
    const missing: string[] = []; const extra: string[] = []
    for (const [k, n] of t) for (let i = 0; i < n - (o.get(k) ?? 0); i++) missing.push(k)
    for (const [k, n] of o) for (let i = 0; i < n - (t.get(k) ?? 0); i++) extra.push(k)
    return { missing: missing.sort(), extra: extra.sort() }
}

// Documented, deferred delta (KNOWN-DELTAS): real_v1's three oldest ingredient
// signers are reported `signingCredential.expired` by the stock oracle but not by
// us — we honor each ingredient's embedded timestamp genTime unconditionally (the
// deliberate design that keeps genai Valid), at which these certs were still valid.
// real_v1 is Invalid either way, so this is cosmetic. Guarded exactly so a
// regression that changes the set is caught.
const KNOWN_MISSING: Record<string, string[]> = {
    real_v1: [
        'signingCredential.expired @ self#jumbf=/c2pa/urn:c2pa:746a8f2a-8f4c-d0bb-ade1-485da14bd395/c2pa.signature',
        'signingCredential.expired @ self#jumbf=/c2pa/urn:c2pa:7c83ac03-9994-f504-fc28-4cbd71568c31/c2pa.signature',
        'signingCredential.expired @ self#jumbf=/c2pa/urn:c2pa:d39cb23f-9267-00ef-f389-4a94d646c88b/c2pa.signature'
    ].sort()
}

for (const [stream, spec] of Object.entries(STREAMS)) {
    test(`${stream}: trust-off validation_status[] multiset matches the oracle`, async () => {
        const p = `test/fixtures/${stream}/oracle.json`
        if (!existsSync(p)) return
        const o = JSON.parse(readFileSync(p, 'utf8'))
        const c2pa = await createC2pa({})
        let ours: { code: string, url?: string }[] = []
        let theirs: { code: string, url?: string }[] = []
        if (spec.mp4) {
            const r = await c2pa.reader.fromBlob('video/mp4', new Blob([buf(spec.mp4)]))
            ours = (await r!.manifestStore()).validation_status ?? []
            theirs = o.blob?.manifestStore?.validation_status ?? o.initBlob?.manifestStore?.validation_status ?? []
        } else {
            const seg = spec.segments![0]; const segName = seg.split('/').pop()!
            const r = await c2pa.reader.fromBlobFragment('video/mp4', new Blob([buf(spec.init!)]), new Blob([buf(seg)]))
            ours = (await r!.manifestStore()).validation_status ?? []
            theirs = o.byStep?.[segName]?.manifestStore?.validation_status ?? []
        }
        const { missing, extra } = multisetDiff(ours.map(key), theirs.map(key))
        assert.deepEqual(extra, [], `${stream}: we must not emit codes the oracle lacks`)
        assert.deepEqual(missing, KNOWN_MISSING[stream] ?? [], `${stream}: missing codes vs oracle`)
    })
}
