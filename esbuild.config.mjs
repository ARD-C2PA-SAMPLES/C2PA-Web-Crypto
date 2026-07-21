import { build } from 'esbuild'
import { readFileSync } from 'node:fs'

// The exported VERSION constant is a literal (so tests can import src/ without
// a define step) — fail the build if it drifts from package.json on a bump.
const pkgVersion = JSON.parse(readFileSync('package.json', 'utf8')).version
if (!readFileSync('src/index.ts', 'utf8').includes(`VERSION = '${pkgVersion}'`)) {
  throw new Error(`src/index.ts VERSION does not match package.json version ${pkgVersion}`)
}

// Pure-JS / WebCrypto library — no wasm, no worker. Bundles to a single ESM
// module that downstream bundlers (the c2pa-hls-bridge esbuild build) inline.
await build({
  entryPoints: ['src/index.ts'],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: ['es2020'],
  outdir: 'dist',
  sourcemap: true
})

console.log('✓ c2pa-web-crypto build done')
