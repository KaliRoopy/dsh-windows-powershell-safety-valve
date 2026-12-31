#!/usr/bin/env node
/**
 * Build the clean release ZIP of dsh-windows-powershell-safety-valve.
 *
 * The repository keeps everything (docs, CHANGELOG, SECURITY, CI, dev scripts, tests).
 * The release ZIP follows package.json `files` (plus the files npm always packs:
 * package.json, README.md, LICENSE) so people who download the release get only:
 *   - the runtime code needed to load and run the plugin
 *   - the tests and the helpers those tests import
 *   - the README
 *
 * Zero dependencies; writes a standards-compliant ZIP itself (deflate + CRC32).
 *
 * Usage:
 *   node scripts/pack-release.mjs                  # writes ../dsh-windows-powershell-safety-valve-v<version>.zip
 *   node scripts/pack-release.mjs --out <file.zip> # custom output path
 *   node scripts/pack-release.mjs --verify <file.zip>  # only check an existing ZIP against the whitelist
 */
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))

/** npm always packs these, whatever `files` says. */
const ALWAYS = ['package.json', 'README.md', 'LICENSE']
/** Never part of a release package, even if a stale `files` entry would match them. */
const NEVER = ['.git', 'node_modules', '.runtime', '.github']

function walk(relDir, out) {
  const abs = path.join(root, relDir)
  let entries
  try { entries = fs.readdirSync(abs, { withFileTypes: true }) } catch { return }
  for (const e of entries) {
    const rel = path.join(relDir, e.name).split(path.sep).join('/')
    if (e.isDirectory()) {
      if (NEVER.includes(e.name)) continue
      walk(rel, out)
    } else if (e.isFile()) {
      out.add(rel)
    }
  }
}

/** Expand package.json `files` into the sorted list of files that go into the ZIP. */
export function collectReleaseFiles() {
  const files = new Set()
  for (const entry of [...ALWAYS, ...(pkg.files ?? [])]) {
    const clean = String(entry).replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
    if (clean === '' || clean.split('/').includes('..')) continue
    const abs = path.join(root, clean)
    let st
    try { st = fs.statSync(abs) } catch { continue }
    if (st.isDirectory()) walk(clean, files)
    else if (st.isFile()) files.add(clean)
  }
  return [...files].sort()
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
    table[n] = c >>> 0
  }
  return table
})()

function crc32(buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

function dosDateTime(date = new Date()) {
  const time = ((date.getHours() & 0x1f) << 11) | ((date.getMinutes() & 0x3f) << 5) | ((Math.floor(date.getSeconds() / 2)) & 0x1f)
  const day = (((date.getFullYear() - 1980) & 0x7f) << 9) | (((date.getMonth() + 1) & 0x0f) << 5) | (date.getDate() & 0x1f)
  return { time, day }
}

/** Create a ZIP buffer from [{ name, data }]. */
function buildZip(entries) {
  const { time, day } = dosDateTime()
  const chunks = []
  const central = []
  let offset = 0
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8')
    const crc = crc32(data)
    const compressed = zlib.deflateRawSync(data, { level: 9 })
    const useDeflate = compressed.length < data.length
    const payload = useDeflate ? compressed : data
    const method = useDeflate ? 8 : 0

    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4) // version needed
    local.writeUInt16LE(0x0800, 6) // UTF-8 names
    local.writeUInt16LE(method, 8)
    local.writeUInt16LE(time, 10)
    local.writeUInt16LE(day, 12)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(payload.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(nameBuf.length, 26)
    local.writeUInt16LE(0, 28)
    chunks.push(local, nameBuf, payload)

    const cd = Buffer.alloc(46)
    cd.writeUInt32LE(0x02014b50, 0)
    cd.writeUInt16LE(20, 4) // version made by
    cd.writeUInt16LE(20, 6) // version needed
    cd.writeUInt16LE(0x0800, 8)
    cd.writeUInt16LE(method, 10)
    cd.writeUInt16LE(time, 12)
    cd.writeUInt16LE(day, 14)
    cd.writeUInt32LE(crc, 16)
    cd.writeUInt32LE(payload.length, 20)
    cd.writeUInt32LE(data.length, 24)
    cd.writeUInt16LE(nameBuf.length, 28)
    cd.writeUInt16LE(0, 30) // extra
    cd.writeUInt16LE(0, 32) // comment
    cd.writeUInt16LE(0, 34) // disk
    cd.writeUInt16LE(0, 36) // internal attrs
    cd.writeUInt32LE(0, 38) // external attrs
    cd.writeUInt32LE(offset, 42)
    central.push(cd, nameBuf)

    offset += local.length + nameBuf.length + payload.length
  }
  const centralBuf = Buffer.concat(central)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralBuf.length, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(0, 20)
  return Buffer.concat([...chunks, centralBuf, eocd])
}

/** Read entry names from the central directory of a ZIP buffer. */
export function listZipEntries(buf) {
  let eocd = buf.length - 22
  while (eocd >= 0 && buf.readUInt32LE(eocd) !== 0x06054b50) eocd--
  if (eocd < 0) throw new Error('not a ZIP file (no end of central directory)')
  const count = buf.readUInt16LE(eocd + 10)
  let p = buf.readUInt32LE(eocd + 16)
  const names = []
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('corrupt central directory')
    const nameLen = buf.readUInt16LE(p + 28)
    const extraLen = buf.readUInt16LE(p + 30)
    const commentLen = buf.readUInt16LE(p + 32)
    const size = buf.readUInt32LE(p + 24)
    names.push({ name: buf.toString('utf8', p + 46, p + 46 + nameLen), size })
    p += 46 + nameLen + extraLen + commentLen
  }
  return names
}

function parseArgs(argv) {
  const out = { out: null, verify: null }
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--out' && argv[i + 1]) out.out = argv[++i]
    else if (argv[i] === '--verify' && argv[i + 1]) out.verify = argv[++i]
  }
  return out
}

function main() {
  const args = parseArgs(process.argv.slice(2))
  const expected = collectReleaseFiles()
  const expectedSet = new Set(expected)

  if (args.verify) {
    const buf = fs.readFileSync(path.resolve(args.verify))
    const actual = listZipEntries(buf).map(e => e.name)
    const missing = expected.filter(f => !actual.includes(f))
    const extra = actual.filter(f => !expectedSet.has(f))
    if (missing.length || extra.length) {
      console.error('release ZIP does not match package.json files whitelist')
      for (const f of missing) console.error('  missing:', f)
      for (const f of extra) console.error('  extra:  ', f)
      process.exit(1)
    }
    console.log(`verify OK: ${actual.length} entries match the whitelist`)
    return
  }

  const outPath = path.resolve(args.out ?? path.join(root, '..', `dsh-windows-powershell-safety-valve-v${pkg.version}.zip`))
  const entries = expected.map(rel => ({ name: rel, data: fs.readFileSync(path.join(root, rel)) }))
  const buf = buildZip(entries)
  fs.writeFileSync(outPath, buf)

  const totalRaw = entries.reduce((n, e) => n + e.data.length, 0)
  console.log(`packed ${entries.length} files → ${outPath}`)
  console.log(`  raw ${totalRaw} bytes, zip ${buf.length} bytes`)
  const top = new Map()
  for (const rel of expected) {
    const head = rel.includes('/') ? rel.split('/')[0] + '/' : rel
    top.set(head, (top.get(head) ?? 0) + 1)
  }
  console.log('  included: ' + [...top.entries()].map(([k, n]) => `${k}(${n})`).join(' '))
  const excluded = fs.readdirSync(root).filter(n => {
    if (expectedSet.has(n)) return false
    if (expected.some(f => f.startsWith(n + '/'))) return false
    return true
  })
  console.log('  excluded: ' + excluded.join(' '))
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main()
