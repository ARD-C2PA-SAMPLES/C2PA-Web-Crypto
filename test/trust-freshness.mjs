// Trust-list drift guard (opt-in, network) — NOT part of the hermetic `npm test`.
//
// Our parity suite validates trust against the pinned local fixtures in
// test/fixtures/trust/* (and the bundled roots in src/x509/c2paTrustAnchors.ts are
// the self-signed subset of those). Production (the c2pa-hls-bridge default path)
// fetches the live C2PA trust list from verify.contentauthenticity.org/trust/*.
//
// This check fetches that live list and asserts it still matches our pinned fixtures.
// - identical  → production trust == what the parity suite validates; nothing to do.
// - drift      → exit 1. Deliberately re-capture test/fixtures/trust/*, regenerate the
//                bundled roots (`npm run gen:roots`), and re-run
//                the WASM oracle harness so the fixtures/oracles reflect the new list.
// - offline    → exit 0 with a notice (don't fail CI when there's no network).
//
// The host MUST match c2pa-hls-bridge/src/C2paBridge.ts::loadTrustResource.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'

const HOST = 'https://verify.contentauthenticity.org/trust'
const FILES = ['anchors.pem', 'allowed.sha256.txt', 'store.cfg']
const sha = (b) => createHash('sha256').update(b).digest('hex')

let drift = 0
for (const f of FILES) {
    let live
    try {
        const res = await fetch(`${HOST}/${f}`)
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        live = Buffer.from(await res.arrayBuffer())
    } catch (e) {
        console.log(`~ ${f}: could not fetch live list (${String(e.message || e)}) — skipping drift check`)
        process.exit(0)
    }
    const local = readFileSync(`test/fixtures/trust/${f}`)
    if (sha(live) === sha(local)) {
        console.log(`✓ ${f}: live matches pinned fixture`)
    } else {
        drift++
        const certs = (b) => (b.toString().match(/BEGIN CERTIFICATE/g) || []).length
        console.log(`✗ ${f}: DRIFT — live (${live.length}B, ${certs(live)} certs) != fixture (${local.length}B, ${certs(local)} certs)`)
    }
}

if (drift) {
    console.log(`\n${drift} trust resource(s) drifted from the live C2PA list. Re-capture fixtures, regenerate bundled roots, and re-run the oracle harness.`)
    process.exit(1)
}
console.log('\nTrust list is current — parity fixtures match the live C2PA trust store.')
