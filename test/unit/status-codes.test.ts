// Flat validation_status[] code-set parity vs the (trust-off) WASM oracle (§14).
// Cosmetic — validation_state is asserted elsewhere and is unchanged by this. We
// compare the store-level validation_status as a normalized {code, url} MULTISET
// (order- and explanation-independent). c2pa-rs reports every signer as untrusted
// under a trust-off policy (plus a present CAWG identity on its own URL), and drops
// ingredient findings the ingredient already recorded at ingestion; this test guards
// that we emit exactly that set — no missing, no extra.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { createC2pa } from '../../src/createC2pa'
import { ORACLE_SETTINGS } from '../oracleSettings'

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

for (const [stream, spec] of Object.entries(STREAMS)) {
    test(`${stream}: trust-off validation_status[] multiset matches the oracle`, async () => {
        const p = `test/fixtures/${stream}/oracle.json`
        if (!existsSync(p)) return
        const o = JSON.parse(readFileSync(p, 'utf8'))
        const c2pa = await createC2pa({ settings: ORACLE_SETTINGS })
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
        assert.deepEqual(missing, [], `${stream}: missing codes vs oracle`)
    })
}
