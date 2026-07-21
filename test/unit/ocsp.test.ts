// Stapled/offline OCSP revocation regressions (§15.9.1). The responses
// below were generated offline with openssl (a self-signed "Test OCSP CA" that
// signs its own OCSP responses — the RFC 6960 §4.2.2.2 "issuer is the responder"
// case) for a leaf with serial 4660, thisUpdate 2026-07-02, nextUpdate 2027-07-02:
//   good.der     → certStatus good
//   revoked.der  → certStatus revoked, reason keyCompromise
//   removed.der  → certStatus revoked, reason removeFromCRL (NOT an actual revocation)
// checkStapledOcsp must return 'revoked' only for a genuine revocation within the
// window, and 'notRevoked'/'none' otherwise — proving the soundness check fires
// with the right verdict while staying safe.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseCertificate } from '../../src/x509/parseCert'
import { checkStapledOcsp } from '../../src/x509/verifyOcsp'

const GOOD = 'MIIE8woBAKCCBOwwggToBgkrBgEFBQcwAQEEggTZMIIE1TCBk6EZMBcxFTATBgNVBAMMDFRlc3QgT0NTUCBDQRgPMjAyNjA3MDIwNzQ2MDZaMGUwYzA7MAkGBSsOAwIaBQAEFL80VXV6afWPKzdsr1OV9nBqIQTHBBQ6YeEUvI2936Xu0HbDSDszsUolpgICEjSAABgPMjAyNjA3MDIwNzQ2MDZaoBEYDzIwMjcwNzAyMDc0NjA2WjANBgkqhkiG9w0BAQsFAAOCAQEAIw5CIrvR+Z4l4J/tK+5/FOATCbCDyBuRG0CvZiLGGkVIdfIhob3UJXhG+Y042lZ+KTqFbMKQn6p0qGcdzBhI4UDFEq02asNvEPlp1SLa3q0cCeSvhvAHrNXrnUFRg8ellQW6CE9DP6WW3N961ALf1u1gOO6JJpS7kW6dF3jsqzVh8IBdFzWlAQ92eIZ0EPE2Mny3I3YA4CRlHy5xYi8N4xXDxyGUm5zCS40+5LgNRw02i/NmoHpvft9C+gOH0zYjTQHX9JYREOSdaFDLYmkU+wIgdVXq8+q7+URpcXmGeJnbf5ZL+IWopPeIKxRNiu0W2FkGC1ARA/SEAAmbc96ul6CCAycwggMjMIIDHzCCAgegAwIBAgIUGxJaiJPNKUcUEoCGDd7rdooQaPQwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMVGVzdCBPQ1NQIENBMB4XDTI2MDcwMjA3NDUzNloXDTM2MDYyOTA3NDUzNlowFzEVMBMGA1UEAwwMVGVzdCBPQ1NQIENBMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0SSsy5L3seRMJaKQC2tDmudkwWA2p6ZK3JPtVxTNIf7g/hFzcoa9er6L72C6lU6NEZfyWpXVu49jFeGoYS6Yw94E1GJGPnKd0QPFRXhTV4/5JaJMCEccZXqKUvQWbWIBbEv8ZXEaHYkrMoGWH7zOK+BtC5RhWUjX9e4cYioq8DlMHHCASDZdoIjV+y0g04SMnLcF3DaNGsTmuUJpKX1y3To7k33kP+AxxGgyhftaqfbaf3vrQHCzx4DP86V3QtZ/FrgqVVyBKqgxV9f/aohMWbkSfXIsigvGIblCaFxx+X0vUdT2tUV5MEP3QYE72PokMOpmx8+7tXE4/x0YtvmBLwIDAQABo2MwYTAdBgNVHQ4EFgQUOmHhFLyNvd+l7tB2w0g7M7FKJaYwHwYDVR0jBBgwFoAUOmHhFLyNvd+l7tB2w0g7M7FKJaYwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBAKu0Wfm+g/zRDijK5mc5avJMSp3a/h9WYCl31VQmLv6xp6Jo9a7qXjnRTbFH0Mg450/pyZO/GtIpYPtrhciW011gh3PgMuvXVjkWnT8czK4H8F2DQoeFzjn5jc57gVrqhqzJeb7WqyeWw7gzaI6knjjxdkaLznvAdt2k6qNHnTc/3U33ipFdXVXZqmxb1hNiBjWtF0XjrI3EI9efX9aPLwL7jxmoJ5XyEWEkbNfOlHF0W3CR0fAagfaZuz8goMtkn7ZPZcZ9M40nPPqiL1qGN28R+5Q93Z240D0gFbbUYrX+4uKNf6CSkDQatgKhVpsYvVJdG14c7ZMukQsUFDygF2o='
const REVOKED = 'MIIFCQoBAKCCBQIwggT+BgkrBgEFBQcwAQEEggTvMIIE6zCBqaEZMBcxFTATBgNVBAMMDFRlc3QgT0NTUCBDQRgPMjAyNjA3MDIwNzQ2MDZaMHsweTA7MAkGBSsOAwIaBQAEFL80VXV6afWPKzdsr1OV9nBqIQTHBBQ6YeEUvI2936Xu0HbDSDszsUolpgICEjShFhgPMjAyNjAxMDEwMDAwMDBaoAMKAQEYDzIwMjYwNzAyMDc0NjA2WqARGA8yMDI3MDcwMjA3NDYwNlowDQYJKoZIhvcNAQELBQADggEBAHVlfr1ZtA+HJPZvMuGGaZccuxVz/VeXpmrhTvHPYIBz4v1fmjSfGMjJ76NVMKviMKazpSC9ENuo0x/4nTNnuzJJHxmWfSEHXjC8b18UDh/wKez4JHEx+WzMnfzqNPqaVBTj6wQwbfXzCGc6TS1Ak2spwT0BlHP/0VTjy3gZuPt3pH7nWLyfhOOB7qpL2e8ZldksC6X8oNghkgVdYe/CNDMnCmknh5xfg/+hRrAPWzIwmDxN8zbo70Ozrd6Mw3mmAkTFXrwdfRBl46vdWyEJdnjSF2lGk3iBt3X1qsYCh7gPV2RKeVB5rvMtAMhmsKBjlUfba7mjSMr6tdYukWA8SeGgggMnMIIDIzCCAx8wggIHoAMCAQICFBsSWoiTzSlHFBKAhg3e63aKEGj0MA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDFRlc3QgT0NTUCBDQTAeFw0yNjA3MDIwNzQ1MzZaFw0zNjA2MjkwNzQ1MzZaMBcxFTATBgNVBAMMDFRlc3QgT0NTUCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANEkrMuS97HkTCWikAtrQ5rnZMFgNqemStyT7VcUzSH+4P4Rc3KGvXq+i+9gupVOjRGX8lqV1buPYxXhqGEumMPeBNRiRj5yndEDxUV4U1eP+SWiTAhHHGV6ilL0Fm1iAWxL/GVxGh2JKzKBlh+8zivgbQuUYVlI1/XuHGIqKvA5TBxwgEg2XaCI1fstINOEjJy3Bdw2jRrE5rlCaSl9ct06O5N95D/gMcRoMoX7Wqn22n9760Bws8eAz/Old0LWfxa4KlVcgSqoMVfX/2qITFm5En1yLIoLxiG5Qmhccfl9L1HU9rVFeTBD90GBO9j6JDDqZsfPu7VxOP8dGLb5gS8CAwEAAaNjMGEwHQYDVR0OBBYEFDph4RS8jb3fpe7QdsNIOzOxSiWmMB8GA1UdIwQYMBaAFDph4RS8jb3fpe7QdsNIOzOxSiWmMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBCwUAA4IBAQCrtFn5voP80Q4oyuZnOWryTEqd2v4fVmApd9VUJi7+saeiaPWu6l450U2xR9DIOOdP6cmTvxrSKWD7a4XIltNdYIdz4DLr11Y5Fp0/HMyuB/Bdg0KHhc45+Y3Oe4Fa6oasyXm+1qsnlsO4M2iOpJ448XZGi857wHbdpOqjR503P91N94qRXV1V2apsW9YTYgY1rRdF46yNxCPXn1/Wjy8C+48ZqCeV8hFhJGzXzpRxdFtwkdHwGoH2mbs/IKDLZJ+2T2XGfTONJzz6oi9ahjdvEfuUPd2duNA9IBW21GK1/uLijX+gkpA0GrYCoVabGL1SXRteHO2TLpELFBQ8oBdq'
const REMOVED = 'MIIFCQoBAKCCBQIwggT+BgkrBgEFBQcwAQEEggTvMIIE6zCBqaEZMBcxFTATBgNVBAMMDFRlc3QgT0NTUCBDQRgPMjAyNjA3MDIwNzQ2MDZaMHsweTA7MAkGBSsOAwIaBQAEFL80VXV6afWPKzdsr1OV9nBqIQTHBBQ6YeEUvI2936Xu0HbDSDszsUolpgICEjShFhgPMjAyNjAxMDEwMDAwMDBaoAMKAQgYDzIwMjYwNzAyMDc0NjA2WqARGA8yMDI3MDcwMjA3NDYwNlowDQYJKoZIhvcNAQELBQADggEBAB7MTqM7fTHVwTKWMGzX500xaV6bP3JetR7DZV69DN20CZFm8oX7SCwxJxR+4VGKBc6NKKUSsTXVE7tcisFg+maFCAk+qVE1JxWRWv7yAMZiDOd6CLDpwYRkeQ+FBwLOBNBb66aClz/C/A4POcyoFvXxGxcBqugQgCvbf03Z/fCFi1vvfJpVNui6st40VOhIauzVUT04i37Q5x/chh6u6lDPO2bIO44Kvzca/LlrU2lr3iDqXm8zDEsae+F2zMOynZopUvrGrCzKrimT+EWkiRTA9HB4JJPNiMou1EGXBH2csRiitodiVCHmoTi5dC0jTVGsfSSZSMAbkZZtgcBH/6CgggMnMIIDIzCCAx8wggIHoAMCAQICFBsSWoiTzSlHFBKAhg3e63aKEGj0MA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDFRlc3QgT0NTUCBDQTAeFw0yNjA3MDIwNzQ1MzZaFw0zNjA2MjkwNzQ1MzZaMBcxFTATBgNVBAMMDFRlc3QgT0NTUCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANEkrMuS97HkTCWikAtrQ5rnZMFgNqemStyT7VcUzSH+4P4Rc3KGvXq+i+9gupVOjRGX8lqV1buPYxXhqGEumMPeBNRiRj5yndEDxUV4U1eP+SWiTAhHHGV6ilL0Fm1iAWxL/GVxGh2JKzKBlh+8zivgbQuUYVlI1/XuHGIqKvA5TBxwgEg2XaCI1fstINOEjJy3Bdw2jRrE5rlCaSl9ct06O5N95D/gMcRoMoX7Wqn22n9760Bws8eAz/Old0LWfxa4KlVcgSqoMVfX/2qITFm5En1yLIoLxiG5Qmhccfl9L1HU9rVFeTBD90GBO9j6JDDqZsfPu7VxOP8dGLb5gS8CAwEAAaNjMGEwHQYDVR0OBBYEFDph4RS8jb3fpe7QdsNIOzOxSiWmMB8GA1UdIwQYMBaAFDph4RS8jb3fpe7QdsNIOzOxSiWmMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBCwUAA4IBAQCrtFn5voP80Q4oyuZnOWryTEqd2v4fVmApd9VUJi7+saeiaPWu6l450U2xR9DIOOdP6cmTvxrSKWD7a4XIltNdYIdz4DLr11Y5Fp0/HMyuB/Bdg0KHhc45+Y3Oe4Fa6oasyXm+1qsnlsO4M2iOpJ448XZGi857wHbdpOqjR503P91N94qRXV1V2apsW9YTYgY1rRdF46yNxCPXn1/Wjy8C+48ZqCeV8hFhJGzXzpRxdFtwkdHwGoH2mbs/IKDLZJ+2T2XGfTONJzz6oi9ahjdvEfuUPd2duNA9IBW21GK1/uLijX+gkpA0GrYCoVabGL1SXRteHO2TLpELFBQ8oBdq'
const LEAF = 'MIIDFTCCAf2gAwIBAgICEjQwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMVGVzdCBPQ1NQIENBMB4XDTI2MDcwMjA3NDU1MloXDTMxMDcwMTA3NDU1MlowGzEZMBcGA1UEAwwQVGVzdCBMZWFmIFNpZ25lcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAOPvE717bwHJpxUMvRxM+0l362uOREAKrRCFW/6BzaWUPWEcN+ZeHv9ROiP0Lz+TaPjX2zSr9c+r36gUxTb6I3mA8Z8gc5pLj4/Ah68dIjorabLe72lnbhR5MQclGFZjDZJIOBdOTUSi96MYtEcAUyFCuMsj6FxBDxKCaNs/ZeMyucKonHhfciZWs5tm9S1YCDf6viY23JaqWaKf3RdK8lnqj+hUKcyOcPch7NjDfSBp8qSneyVzrHn1L5tUDOTyMm9+iA6meD5pMK9UKI1GUV6BFbabDqc4f9E2C3wbnrfs3YdfuQK/R9QV8q/SL0WTumlU6r8uyqZRKvtHfBI4U4kCAwEAAaNnMGUwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMEMB0GA1UdDgQWBBRKPXc+HSf/CzH3TokMnLz1aD+9dTAfBgNVHSMEGDAWgBQ6YeEUvI2936Xu0HbDSDszsUolpjANBgkqhkiG9w0BAQsFAAOCAQEAhQRqNYDEjIB8Urenw4D/lYvoOBCKrDcYMaVgHUmKPOi8yJW0LvvRVX4G1ZSvux2jm1Ik0aLK7ESZQAo1277UE2in9irqAEZoLqi0T8HcAg+ioLbJ/sIZ+ahag9FbsMmJsaBA5iD9uwHRWhMZlkzQtlqa7ehDkvFGleFWHKnP5qHspnfh2sYgTq/LkfJSz58kW6yAezlFHiALJ6NLV7ddwp0tMfvmdAUWDAj9RYU03doXQrHrlm69jbmplf5wG6GNXyxz136igzNacciVHge/uLO+A+mDozs/GTZYAVtWk7Ok5GJtEE5ssKWI1QU+6yLKXnlGo57nMkqYQV9PcbleqQ=='
const CA = 'MIIDHzCCAgegAwIBAgIUGxJaiJPNKUcUEoCGDd7rdooQaPQwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMVGVzdCBPQ1NQIENBMB4XDTI2MDcwMjA3NDUzNloXDTM2MDYyOTA3NDUzNlowFzEVMBMGA1UEAwwMVGVzdCBPQ1NQIENBMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0SSsy5L3seRMJaKQC2tDmudkwWA2p6ZK3JPtVxTNIf7g/hFzcoa9er6L72C6lU6NEZfyWpXVu49jFeGoYS6Yw94E1GJGPnKd0QPFRXhTV4/5JaJMCEccZXqKUvQWbWIBbEv8ZXEaHYkrMoGWH7zOK+BtC5RhWUjX9e4cYioq8DlMHHCASDZdoIjV+y0g04SMnLcF3DaNGsTmuUJpKX1y3To7k33kP+AxxGgyhftaqfbaf3vrQHCzx4DP86V3QtZ/FrgqVVyBKqgxV9f/aohMWbkSfXIsigvGIblCaFxx+X0vUdT2tUV5MEP3QYE72PokMOpmx8+7tXE4/x0YtvmBLwIDAQABo2MwYTAdBgNVHQ4EFgQUOmHhFLyNvd+l7tB2w0g7M7FKJaYwHwYDVR0jBBgwFoAUOmHhFLyNvd+l7tB2w0g7M7FKJaYwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBAKu0Wfm+g/zRDijK5mc5avJMSp3a/h9WYCl31VQmLv6xp6Jo9a7qXjnRTbFH0Mg450/pyZO/GtIpYPtrhciW011gh3PgMuvXVjkWnT8czK4H8F2DQoeFzjn5jc57gVrqhqzJeb7WqyeWw7gzaI6knjjxdkaLznvAdt2k6qNHnTc/3U33ipFdXVXZqmxb1hNiBjWtF0XjrI3EI9efX9aPLwL7jxmoJ5XyEWEkbNfOlHF0W3CR0fAagfaZuz8goMtkn7ZPZcZ9M40nPPqiL1qGN28R+5Q93Z240D0gFbbUYrX+4uKNf6CSkDQatgKhVpsYvVJdG14c7ZMukQsUFDygF2o='

const der = (b: string): Uint8Array => Uint8Array.from(Buffer.from(b, 'base64'))
const chain = [parseCertificate(der(LEAF)), parseCertificate(der(CA))]
// Attested time inside the response window (thisUpdate 2026-07-02 … nextUpdate 2027-07-02).
const ATTESTED = '2026-08-01T00:00:00+00:00'
const NOW = '2026-08-01T00:00:00.000Z'

test('08: a stapled `good` OCSP response → notRevoked', async () => {
    assert.equal(await checkStapledOcsp([der(GOOD)], chain, ATTESTED, NOW), 'notRevoked')
})

test('08: a stapled `revoked` (keyCompromise) response → revoked', async () => {
    assert.equal(await checkStapledOcsp([der(REVOKED)], chain, ATTESTED, NOW), 'revoked')
})

test('08: `revoked` with reason removeFromCRL is NOT an actual revocation → notRevoked', async () => {
    assert.equal(await checkStapledOcsp([der(REMOVED)], chain, ATTESTED, NOW), 'notRevoked')
})

test('08: §15.9.1 precondition — no attested time → none (offline check cannot establish)', async () => {
    assert.equal(await checkStapledOcsp([der(REVOKED)], chain, null, NOW), 'none')
})

test('08: no issuer in the chain → CertID cannot match → none', async () => {
    assert.equal(await checkStapledOcsp([der(REVOKED)], [chain[0]], ATTESTED, NOW), 'none')
})

test('08: a serial that does not match the response → none (not a false revoke)', async () => {
    // A chain whose leaf is the CA (serial ≠ 4660) never matches the response CertID.
    assert.equal(await checkStapledOcsp([der(REVOKED)], [chain[1], chain[1]], ATTESTED, NOW), 'none')
})

test('08: current time earlier than thisUpdate → window fails → not revoked', async () => {
    // now before thisUpdate (2026-07-02) → §15.9.1 "current time no earlier than thisUpdate" fails.
    assert.equal(await checkStapledOcsp([der(REVOKED)], chain, ATTESTED, '2020-01-01T00:00:00.000Z'), 'none')
})

test('08: garbage OCSP bytes are ignored → none (treated as absent)', async () => {
    assert.equal(await checkStapledOcsp([new Uint8Array([1, 2, 3, 4])], chain, ATTESTED, NOW), 'none')
})
