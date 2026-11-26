/**
 * @copyright
 * (c) 2026 netTrek GmbH & Co. KG
 *
 * The built-in C2PA EKU set (c2pa-rs `valid_eku_oids.cfg`). It always applies to
 * trust evaluation; a caller's `trustConfig` adds to it. The library ships no trust
 * anchors: without `trust` / `tsaTrust` nothing is trusted, as in c2pa-rs.
 */

export const DEFAULT_TRUST_CONFIG = `//id-kp-emailProtection
1.3.6.1.5.5.7.3.4
//id-kp-documentSigning
1.3.6.1.5.5.7.3.36
//id-kp-timeStamping
1.3.6.1.5.5.7.3.8
//id-kp-OCSPSigning
1.3.6.1.5.5.7.3.9
// MS C2PA Signing
1.3.6.1.4.1.311.76.59.1.9
// c2pa-claim_signing OID
1.3.6.1.4.1.62558.2.1`
