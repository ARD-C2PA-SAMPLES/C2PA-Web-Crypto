// Oracle harness entry: runs the @contentauth/c2pa-web WASM reader on the local
// fixtures and exposes the result on window so a headless browser can snapshot
// it as the parity baseline. NOT shipped — dev/test only.
import { createC2pa } from '@contentauth/c2pa-web'
import wasmSrc from '@contentauth/c2pa-web/resources/c2pa.wasm'

let sdkPromise = null
function sdk () {
  sdkPromise ??= createC2pa({ wasmSrc })
  return sdkPromise
}

// Trust-enabled SDK (lazily built once the trust lists are provided).
let trustSdkPromise = null
window.__initTrust = function (trustAnchors, allowedList, trustConfig) {
  trustSdkPromise = createC2pa({
    wasmSrc,
    settings: { trust: { trustAnchors, allowedList, trustConfig }, verify: { verifyTrust: true } }
  })
}
function trustSdk () { return trustSdkPromise }

async function readReader (reader) {
  if (!reader) return null
  const [manifestStore, crJson, activeLabel] = await Promise.all([
    reader.manifestStore().catch(e => ({ __error: String(e) })),
    reader.crJson().catch(() => null),
    reader.activeLabel().catch(() => null)
  ])
  return { manifestStore, crJson, activeLabel }
}

// fromBlobFragment(format, initBlob, fragmentBlob)
window.__oracleFragment = async function (format, initBuf, fragBuf) {
  const c2pa = await sdk()
  const reader = await c2pa.reader.fromBlobFragment(format, new Blob([initBuf]), new Blob([fragBuf]))
  return await readReader(reader)
}

// fromBlob(format, blob) — whole asset (init only, or standalone mp4)
window.__oracleBlob = async function (format, buf) {
  const c2pa = await sdk()
  const reader = await c2pa.reader.fromBlob(format, new Blob([buf]))
  return await readReader(reader)
}

// Trust-on captures: only the validation result changes with trust, so keep it small.
async function trustResult (reader) {
  if (!reader) return null
  const store = await reader.manifestStore().catch(e => ({ __error: String(e) }))
  return {
    validation_state: store.validation_state,
    validation_status: (store.validation_status || []).map(s => ({ code: s.code, url: s.url, success: s.success }))
  }
}
window.__trustFragment = async function (format, initBuf, fragBuf) {
  const r = await (await trustSdk()).reader.fromBlobFragment(format, new Blob([initBuf]), new Blob([fragBuf]))
  return await trustResult(r)
}
window.__trustBlob = async function (format, buf) {
  const r = await (await trustSdk()).reader.fromBlob(format, new Blob([buf]))
  return await trustResult(r)
}

window.__oracleReady = true
console.log('[oracle] ready')
