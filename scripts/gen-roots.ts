// Maintenance generator: extract the self-signed roots from the C2PA production trust
// list (test/fixtures/trust/anchors.pem, byte-identical to
// contentcredentials.org/trust/anchors.pem) and emit src/x509/c2paTrustAnchors.ts.
// These roots are the library's default timestamp-trust anchors (trust-off mode).
// Re-run when the trust list changes: `npm run gen:roots`. Run from the repo root.
import { readFileSync, writeFileSync } from 'node:fs'
import { parsePemCertificates } from '../src/x509/trust'
import { parseCertificate } from '../src/x509/parseCert'

const hex = (b: Uint8Array): string => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const pem = readFileSync('test/fixtures/trust/anchors.pem', 'utf8')
const cfg = readFileSync('test/fixtures/trust/store.cfg', 'utf8')

const re = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g
const roots: string[] = []
const names: string[] = []
let m: RegExpExecArray | null
while ((m = re.exec(pem)) !== null) {
    const der = parsePemCertificates(m[0])[0]
    const c = parseCertificate(der)
    if (hex(c.subjectDer) === hex(c.issuerDer)) {
        roots.push(m[0].trim())
        names.push(c.subject.O ? `${c.subject.O} — ${c.subject.CN ?? ''}` : (c.subject.CN ?? '?'))
    }
}

const header = `/**
 * @copyright
 * (c) 2026 netTrek GmbH & Co. KG
 *
 * Default C2PA timestamp-trust anchors: the self-signed root certificates of the
 * official C2PA trust list (https://contentcredentials.org/trust/anchors.pem).
 * Used to evaluate RFC 3161 TSA-chain trust when no trust anchors are supplied
 * (trust verification off), mirroring c2pa-rs's built-in timestamp trust: an
 * untrusted-TSA timestamp is not honored for certificate-validity, so an expired
 * signing certificate is judged against \`now\`. Trust-on uses the caller-supplied
 * anchors instead (which may add intermediate TSA CAs).
 *
 * Roots (${roots.length}):
${names.map(n => ` *  - ${n}`).join('\n')}
 *
 * The matching EKU policy (id-kp-timeStamping etc.) is in DEFAULT_TRUST_CONFIG.
 * Regenerate via: npm run gen:roots  (scripts/gen-roots.ts).
 */

export const DEFAULT_C2PA_TRUST_ANCHORS = \`
${roots.join('\n')}
\`

export const DEFAULT_TRUST_CONFIG = \`${cfg.trim()}\`
`

writeFileSync('src/x509/c2paTrustAnchors.ts', header)
console.log(`wrote src/x509/c2paTrustAnchors.ts with ${roots.length} roots`)
