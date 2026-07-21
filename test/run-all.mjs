// Bundles every test/unit/*.test.ts together (via a temp barrel) and runs them
// under node:test.
import { build } from 'esbuild'
import { pathToFileURL } from 'node:url'
import { readdirSync, rmSync, writeFileSync } from 'node:fs'

const dir = 'test/unit'
const entries = readdirSync(dir).filter(f => f.endsWith('.test.ts'))
if (entries.length === 0) { console.log('no tests'); process.exit(0) }

const barrel = 'test/.barrel.mjs'
writeFileSync(barrel, entries.map(f => `import './unit/${f}'`).join('\n') + '\n')

const out = 'test/.all.built.mjs'
try {
  await build({
    entryPoints: [barrel],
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
  await import(pathToFileURL(out))
} finally {
  try { rmSync(barrel) } catch {}
  try { rmSync(out) } catch {}
}
