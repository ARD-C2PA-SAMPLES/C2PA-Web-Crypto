import { build } from 'esbuild'
import wasmUrlLiteralPlugin from './wasm-url-literal.plugin.mjs'

await build({
  entryPoints: ['test/oracle/entry.js'],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: ['es2020'],
  outdir: 'test/oracle/dist',
  sourcemap: true,
  plugins: [wasmUrlLiteralPlugin({ outSub: 'resources' })]
})

console.log('✓ oracle bundle built → test/oracle/dist/entry.js')
