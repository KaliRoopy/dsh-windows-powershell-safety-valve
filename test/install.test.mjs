// Installer tests: run against a throwaway fake profile inside os.tmpdir().
// Never touches the real ~/.dsh profile, and --dry-run performs zero writes.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const installScript = path.resolve(here, '..', 'scripts', 'install.mjs')

function fakeProfile({ legacyRow = true } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valve-install-test-'))
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
    name: 'fake-profile',
    dependencies: { 'some-other-plugin': '1.0.0' },
    dsh: { profile: { bundles: ['@deepseek-ai/dsh-base', 'some-other-plugin'] } },
  }, null, 2) + '\n')
  const patch = [
    '# user custom patch — must be preserved verbatim',
    '- id: user-keep-me',
    '  config:',
    '    foo: bar',
  ]
  if (legacyRow) patch.push(
    '# === Windows PowerShell 安全阀门 (Windows PowerShell Safety Valve) ===',
    '- insert:',
    '    - id: powershell-safety-valve',
    '      name: dsh-windows-powershell-safety-valve',
    '      config:',
    '        mode: dangerous-only',
    '# === /Windows PowerShell 安全阀门 ===',
  )
  fs.writeFileSync(path.join(dir, 'cordis.patch.yml'), patch.concat('').join('\n'))
  return dir
}

test('installer --dry-run writes nothing', () => {
  const dir = fakeProfile()
  try {
    const pkgBefore = fs.readFileSync(path.join(dir, 'package.json'), 'utf8')
    const patchBefore = fs.readFileSync(path.join(dir, 'cordis.patch.yml'), 'utf8')
    const out = execFileSync(process.execPath, [installScript, '--dry-run'], {
      env: { ...process.env, DSH_PROFILE_DIR: dir }, encoding: 'utf8',
    })
    assert.match(out, /--dry-run/)
    assert.equal(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'), pkgBefore)
    assert.equal(fs.readFileSync(path.join(dir, 'cordis.patch.yml'), 'utf8'), patchBefore)
    assert.equal(fs.existsSync(path.join(dir, 'node_modules')), false)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('installer uses DSH bundle selection, removes legacy manual row, and preserves user patch', () => {
  const dir = fakeProfile()
  try {
    const env = { ...process.env, DSH_PROFILE_DIR: dir }
    execFileSync(process.execPath, [installScript], { env })
    const run1Patch = fs.readFileSync(path.join(dir, 'cordis.patch.yml'), 'utf8')
    execFileSync(process.execPath, [installScript], { env })
    const run2Patch = fs.readFileSync(path.join(dir, 'cordis.patch.yml'), 'utf8')

    assert.equal(run1Patch, run2Patch, 'running installer twice must be byte-identical')
    assert.ok(run2Patch.includes('- id: user-keep-me') && run2Patch.includes('foo: bar'), 'user patch rows preserved')
    assert.equal(run2Patch.includes('powershell-safety-valve'), false, 'profile patch must not duplicate the bundle-owned row')

    const pkg1 = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'))
    assert.ok(pkg1.dependencies['dsh-windows-powershell-safety-valve'].startsWith('link:'))
    assert.equal(pkg1.dsh.profile.bundles.includes('dsh-windows-powershell-safety-valve'), true, 'native bundle toggle needs profile selection')
    assert.deepEqual(pkg1.dsh.profile.bundles, ['@deepseek-ai/dsh-base', 'some-other-plugin', 'dsh-windows-powershell-safety-valve'])

    execFileSync(process.execPath, [installScript, '--remove'], { env })
    const afterRemove = fs.readFileSync(path.join(dir, 'cordis.patch.yml'), 'utf8')
    assert.ok(afterRemove.includes('- id: user-keep-me'))
    assert.equal(afterRemove.includes('powershell-safety-valve'), false)
    const pkgAfter = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'))
    assert.equal(pkgAfter.dependencies['dsh-windows-powershell-safety-valve'], undefined)
    assert.equal(pkgAfter.dependencies['some-other-plugin'], '1.0.0')
    assert.equal(pkgAfter.dsh.profile.bundles.includes('dsh-windows-powershell-safety-valve'), false)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('installer selects an existing linked package during migration', () => {
  const dir = fakeProfile({ legacyRow: false })
  try {
    const env = { ...process.env, DSH_PROFILE_DIR: dir }
    const pkgPath = path.join(dir, 'package.json')
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
    pkg.dependencies['dsh-windows-powershell-safety-valve'] = 'link:old-project'
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n')
    execFileSync(process.execPath, [installScript], { env })
    const after = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
    assert.equal(after.dsh.profile.bundles.includes('dsh-windows-powershell-safety-valve'), true)
    assert.equal(fs.readFileSync(path.join(dir, 'cordis.patch.yml'), 'utf8').includes('powershell-safety-valve'), false)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('installer migrates an active legacy manual row to a selected native bundle', () => {
  const dir = fakeProfile()
  try {
    const env = { ...process.env, DSH_PROFILE_DIR: dir }
    const pkgPath = path.join(dir, 'package.json')
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
    pkg.dependencies['dsh-windows-powershell-safety-valve'] = 'link:old-project'
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n')
    execFileSync(process.execPath, [installScript], { env })
    const after = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
    assert.equal(after.dsh.profile.bundles.includes('dsh-windows-powershell-safety-valve'), true)
    assert.equal(fs.readFileSync(path.join(dir, 'cordis.patch.yml'), 'utf8').includes('powershell-safety-valve'), false)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})
