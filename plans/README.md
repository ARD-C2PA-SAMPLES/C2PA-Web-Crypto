# Implementation plans — what's left

All soundness plans from the three 2026-06/07 audits have landed (the third being the pre-release
preview audit — see `../STATUS.md` "Landed in the pre-release-preview audit"). What remains here is
**product-gated or cosmetic** — one file per open task, each self-contained and forward-only.
Documented verification-surface limitations and settled parity calls (e.g. the §13.2 TSA sig-alg
decision) live in `../STATUS.md` and `../test/fixtures/KNOWN-DELTAS.md` (the trees are
self-contained; nothing relies on git history, which is squashed).

| File | Task | Nature |
|---|---|---|
| [`online-ocsp-revocation.md`](online-ocsp-revocation.md) | Online OCSP query (§15.9.2) — stapled/offline §15.9.1 already done | Product/privacy-gated (network fetch) |
| [`cawg-ica-signature.md`](cawg-ica-signature.md) | Verify the CAWG **ICA** credential signature (did:jwk/web) — x509.cose already done | Reported-data; non-gating; did:web needs a fetch |
| [`validation-results-v2.md`](validation-results-v2.md) | v2 `validation_results` success codes + full trust-on flat parity — trust-off flat parity already done | Cosmetic; arrays not consumed by bridge/player |

## Cross-cutting rules (still apply)

- **All tests must stay green.** Fixtures are conformant/untampered, so any new check must be a
  **no-op** for them — recon-gate first (a throwaway TS script that recomputes the value for the
  known-good fixtures, run via `node test/_run.mjs <file.ts>`) before wiring a behavior change.
- **Synthetic regression required** for any new soundness check — prefer unit-testing the pure
  helper when an end-to-end tamper would trip a different check first (e.g. crafted certs/OCSP
  responses generated offline with openssl).
- **Spec compliance outranks c2pa-rs/oracle parity**, except where a settled judgment call is
  documented in `KNOWN-DELTAS.md`.
