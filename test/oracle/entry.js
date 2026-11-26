// Oracle harness entry: runs the @contentauth/c2pa-web WASM reader on the local
// fixtures and exposes the result on window so a headless browser can snapshot
// it as the parity baseline. NOT shipped — dev/test only.
import { createC2pa, Reader, Context } from '@contentauth/c2pa-web'
import wasmSrc from '@contentauth/c2pa-web/resources/c2pa.wasm'

let sdkPromise = null
function sdk () {
  sdkPromise ??= createC2pa({ wasmSrc })
  return sdkPromise
}

// c2pa-rs >= 0.92 keeps TSA anchors apart from the claim-signer anchors: without
// `tsaTrust` every timestamp is untrusted and signer validity falls back to "now".
// The C2PA anchors serve as TSA anchors in every mode, as the bridge configures it.
let tsaContext = null
window.__initTsa = function (trustAnchors) {
  tsaContext = new Context({ tsaTrust: { trustAnchors } })
}

// Trust-enabled context (built once the trust lists are provided). With `withCawg`
// the C2PA trust list doubles as the CAWG identity trust list, mirroring the bridge's
// `enableCawgIdentityTrustVerification`.
let trustContext = null
window.__initTrust = function (trustAnchors, allowedList, trustConfig, withCawg = false) {
  const trust = { trustAnchors, allowedList, trustConfig }
  trustContext = new Context({
    trust,
    tsaTrust: { trustAnchors },
    ...(withCawg ? { cawgTrust: trust } : {}),
    verify: { verifyTrust: true }
  })
}

async function readReader (reader) {
  if (!reader) return null
  try {
    const [manifestStore, crJson, activeLabel] = await Promise.all([
      reader.manifestStore().catch(e => ({ __error: String(e) })),
      reader.crJson().catch(() => null),
      reader.activeLabel().catch(() => null)
    ])
    return { manifestStore, crJson, activeLabel }
  } finally {
    await reader.free().catch(() => {})
  }
}

// fromBlobFragment(format, initBlob, fragmentBlob)
window.__oracleFragment = async function (format, initBuf, fragBuf) {
  const reader = await Reader.fromBlobFragment(await sdk(), format, new Blob([initBuf]), new Blob([fragBuf]), tsaContext)
  return await readReader(reader)
}

// fromBlob(format, blob) — whole asset (init only, or standalone mp4)
window.__oracleBlob = async function (format, buf) {
  const reader = await Reader.fromBlob(await sdk(), format, new Blob([buf]), tsaContext)
  return await readReader(reader)
}

// Trust-on captures: only the validation result changes with trust, so keep it small.
async function trustResult (reader) {
  if (!reader) return null
  try {
    const store = await reader.manifestStore().catch(e => ({ __error: String(e) }))
    return {
      validation_state: store.validation_state,
      validation_status: (store.validation_status || []).map(s => ({ code: s.code, url: s.url, success: s.success }))
    }
  } finally {
    await reader.free().catch(() => {})
  }
}
window.__trustFragment = async function (format, initBuf, fragBuf) {
  const r = await Reader.fromBlobFragment(await sdk(), format, new Blob([initBuf]), new Blob([fragBuf]), trustContext)
  return await trustResult(r)
}
window.__trustBlob = async function (format, buf) {
  const r = await Reader.fromBlob(await sdk(), format, new Blob([buf]), trustContext)
  return await trustResult(r)
}

// Raw handles for ad-hoc inspection from the devtools console.
window.__raw = { sdk, Reader, Context }

window.__oracleReady = true
console.log('[oracle] ready')
