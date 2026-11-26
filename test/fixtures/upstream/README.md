# Upstream c2pa-rs test certificates

Copied unchanged from [contentauth/c2pa-rs](https://github.com/contentauth/c2pa-rs) `c2pa-v0.92.2`,
`sdk/tests/fixtures/crypto/cose/` (Apache-2.0 / MIT), for the regressions that mirror c2pa-rs rules:

| File | Used by |
|---|---|
| `chain_trust_root.pub` | trust anchor for both chains below |
| `chain_trust_valid.pub` | leaf + currently valid intermediate (positive control) |
| `chain_trust_expired_intermediate.pub` | leaf valid, intermediate expired → `claimSignature.outsideValidity` (c2pa-rs #2480 / #2819) |
