/**
 * Test-only helper: extract the minimal real DSH runtime packages (cordis, dsh-tools, ...)
 * from the installed DeepSeek Harness app.asar into test/.runtime so the integration test can
 * mount the plugin on the genuine tool-execution pipeline without modifying the DSH install.
 *
 * Read-only with respect to the DSH installation; writes only under test/.runtime.
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
export const RUNTIME_DIR = path.join(here, '..', 'test', '.runtime', 'node_modules', '@deepseek-ai')

const PACKAGES = [
  'cordis', 'cosmokit', 'dsh-scope', 'dsh-tools', 'dsh-llm', 'dsh-util-values', 'dsh-brand',
  'schemastery', 'dsh-typert-protocol', 'dsh-util-crypto', 'dsh-error', 'dsh-timeout', 'dsh-tool-registry-native',
]

export function locateAsar() {
  const candidates = []
  if (process.env.DSH_INSTALL_DIR) {
    const idx = process.env.DSH_INSTALL_DIR.toLowerCase().indexOf('app.asar')
    if (idx > 0) candidates.push(path.join(process.env.DSH_INSTALL_DIR.slice(0, idx), 'app.asar'))
  }
  candidates.push(path.join(process.env.LOCALAPPDATA ?? '', 'Programs', 'DeepSeek Harness', 'resources', 'app.asar'))
  for (const c of candidates) {
    try { if (c && fs.statSync(c).isFile()) return c } catch { /* next */ }
  }
  return null
}

function readAsarHeader(file) {
  const fd = fs.openSync(file, 'r')
  const sizeBuf = Buffer.alloc(8)
  fs.readSync(fd, sizeBuf, 0, 8, 0)
  const headerSize = sizeBuf.readUInt32LE(4)
  const headerBuf = Buffer.alloc(headerSize)
  fs.readSync(fd, headerBuf, 0, headerSize, 8)
  const jsonLen = headerBuf.readUInt32LE(4)
  const header = JSON.parse(headerBuf.toString('utf8', 8, 8 + jsonLen))
  return { fd, header, base: 8 + headerSize }
}

function collect(node, prefix, out) {
  for (const [name, child] of Object.entries(node.files || {})) {
    const p = prefix ? prefix + '/' + name : name
    if (child.files) collect(child, p, out)
    else out.push({ path: p, size: Number(child.size || 0), offset: Number(child.offset || 0), unpacked: !!child.unpacked })
  }
}

/**
 * Ensure the runtime packages exist in RUNTIME_DIR.
 * @returns {{ dir: string, source: 'env'|'extracted'|'none', asar?: string }}
 */
export function ensureTestRuntime() {
  if (process.env.DSH_RUNTIME_LIB) {
    const dir = path.join(process.env.DSH_RUNTIME_LIB.replace(/\\/g, '/'), '..')
    if (fs.existsSync(path.join(process.env.DSH_RUNTIME_LIB, 'cordis', 'lib', 'index.js'))) return { dir: process.env.DSH_RUNTIME_LIB, source: 'env' }
    void dir
  }
  const ready = fs.existsSync(path.join(RUNTIME_DIR, 'cordis', 'lib', 'index.js')) && fs.existsSync(path.join(RUNTIME_DIR, 'dsh-tools', 'lib', 'index.js'))
  if (ready) return { dir: RUNTIME_DIR, source: 'extracted' }
  const asar = locateAsar()
  if (!asar) return { dir: RUNTIME_DIR, source: 'none' }
  const { fd, header, base } = readAsarHeader(asar)
  try {
    const entries = []
    collect(header, '', entries)
    const wanted = /^dsh\/node_modules\/@deepseek-ai\/([^/]+)\/(?!node_modules\/)/
    for (const e of entries) {
      const m = wanted.exec(e.path)
      if (!m || !PACKAGES.includes(m[1])) continue
      const rel = e.path.slice('dsh/node_modules/'.length)
      const dest = path.join(RUNTIME_DIR, '..', ...rel.split('/'))
      fs.mkdirSync(path.dirname(dest), { recursive: true })
      if (e.unpacked) {
        fs.copyFileSync(`${asar}.unpacked/${e.path}`, dest)
      } else {
        const buf = Buffer.alloc(e.size)
        fs.readSync(fd, buf, 0, e.size, base + e.offset)
        fs.writeFileSync(dest, buf)
      }
    }
  } finally {
    fs.closeSync(fd)
  }
  return { dir: RUNTIME_DIR, source: 'extracted', asar }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const r = ensureTestRuntime()
  console.log(`test runtime: ${r.source}${r.asar ? ` (from ${r.asar})` : ''} → ${r.dir}`)
  if (r.source === 'none') process.exitCode = 1
}
