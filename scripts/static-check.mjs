// Static-only checks: syntax parse of every source file, no code is executed except importing
// pure modules for a tiny smoke check of tokenizer/config. NEVER runs any PowerShell command.
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { execFileSync } from 'node:child_process'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const files = []
function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.git' || name === '.runtime') continue
    const p = join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else if (p.endsWith('.js') || p.endsWith('.mjs')) files.push(p)
  }
}
for (const d of ['src', 'scripts', 'test']) {
  try { walk(join(root, d)) } catch { /* optional dir */ }
}
files.push(join(root, 'index.js'))

let failed = 0
for (const file of files) {
  try {
    execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' })
    console.log('syntax OK', file.slice(root.length + 1))
  } catch (error) {
    failed++
    console.error('syntax FAIL', file.slice(root.length + 1))
    console.error(String(error.stderr ?? error.message).slice(0, 2000))
  }
}

// JSON validity
for (const j of ['package.json']) {
  try { JSON.parse(readFileSync(join(root, j), 'utf8')); console.log('json OK', j) }
  catch (error) { failed++; console.error('json FAIL', j, error.message) }
}
process.exit(failed ? 1 : 0)
