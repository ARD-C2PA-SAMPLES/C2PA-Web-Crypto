// One-off write-back server: lets the browser oracle POST each stream's baseline
// JSON straight to disk (keeps multi-hundred-KB payloads out of the agent context).
import { createServer } from 'node:http'
import { writeFileSync, mkdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const fixtures = join(here, '..', 'fixtures')

createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*')
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS')
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type')
  if (req.method === 'OPTIONS') { res.writeHead(204).end(); return }
  const url = new URL(req.url, 'http://localhost')
  const name = url.searchParams.get('name')
  const fileName = url.searchParams.get('file') ?? 'oracle.json'
  if (req.method !== 'POST' || !name || !/^[\w-]+$/.test(name) || !/^[\w.-]+$/.test(fileName)) { res.writeHead(400).end('bad'); return }
  const chunks = []
  req.on('data', c => chunks.push(c))
  req.on('end', () => {
    const dir = join(fixtures, name)
    mkdirSync(dir, { recursive: true })
    const file = join(dir, fileName)
    writeFileSync(file, Buffer.concat(chunks))
    console.log(`saved ${name} (${Buffer.concat(chunks).length} bytes)`)
    res.writeHead(200).end('ok')
  })
}).listen(8794, () => console.log('save-server on http://127.0.0.1:8794'))
