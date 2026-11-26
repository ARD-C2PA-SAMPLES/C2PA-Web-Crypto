// The settings the WASM oracle was captured with (see test/fixtures/PARITY.md): the pinned
// trust list as TSA anchors in every mode. The library ships no anchors, so parity
// tests pass these explicitly.
import { readFileSync } from 'node:fs'
import type { Settings } from '../src/createC2pa'

const anchors = readFileSync('test/fixtures/trust/anchors.pem', 'utf8')

/** Trust off, TSA anchors as in `oracle.json`. */
export const ORACLE_SETTINGS: Settings = { tsaTrust: { trustAnchors: anchors } }

/** Trust on, as in `oracle-trust.json`. */
export const ORACLE_TRUST_SETTINGS: Settings = {
    trust: {
        trustAnchors: anchors,
        allowedList: readFileSync('test/fixtures/trust/allowed.sha256.txt', 'utf8'),
        trustConfig: readFileSync('test/fixtures/trust/store.cfg', 'utf8')
    },
    tsaTrust: { trustAnchors: anchors },
    verify: { verifyTrust: true }
}
