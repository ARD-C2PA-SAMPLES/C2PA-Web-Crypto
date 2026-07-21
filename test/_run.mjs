// Reusable runner: esbuild-bundle a TS entry (so it can import ../src/*.ts
// without a separate build) and execute it. Usage: node test/_run.mjs <entry.ts> [args…]
import { build } from 'esbuild'
import { pathToFileURL } from 'node:url'
import { rmSync } from 'node:fs'

const entry = process.argv[2]
if (!entry) { console.error('usage: node test/_run.mjs <entry.ts>'); process.exit(2) }
const out = entry.replace(/\.ts$/, '.built.mjs')

await build({
  entryPoints: [entry],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'es2022',
  outfile: out,
  sourcemap: 'inline',
  treeShaking: false,
  ignoreAnnotations: true,
  logLevel: 'warning'
})

process.argv.splice(1, 1) // drop runner path so the entry sees its own argv[1]
try {
  await import(pathToFileURL(out))
} finally {
  try { rmSync(out) } catch {}
}
