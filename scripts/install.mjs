#!/usr/bin/env node
/**
 * Install / uninstall dsh-windows-powershell-safety-valve
 * (Windows PowerShell 安全阀门 / Windows PowerShell Safety Valve) into the DSH desktop profile.
 *
 * What it does (and nothing else):
 *   1. Adds "dsh-windows-powershell-safety-valve": "link:<project>" to profile package.json dependencies
 *      (and removes legacy dsh-pwsh-armor entries).
 *   2. Links profile/node_modules/<name> → this project folder (junction).
 *   3. Adds the package to dsh.profile.bundles, so DSH's native plugin toggle controls its lifecycle.
 *      Removes the historical profile-level insert block to prevent duplicate rows.
 *
 * Zero runtime dependencies. DSH watches bundle selection and hot-reloads the package.
 *
 * Usage:
 *   node scripts/install.mjs            # install
 *   node scripts/install.mjs --remove   # uninstall
 *   node scripts/install.mjs --dry-run  # preview without writing anything
 */
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { fileURLToPath } from 'node:url'

const PKG_NAME = 'dsh-windows-powershell-safety-valve'
const OLD_PKG_NAMES = ['dsh-pwsh-armor']
const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const args = new Set(process.argv.slice(2))
const dryRun = args.has('--dry-run')
const remove = args.has('--remove')

const BLOCK_START = '# === Windows PowerShell 安全阀门 (Windows PowerShell Safety Valve) ==='
const BLOCK_END = '# === /Windows PowerShell 安全阀门 ==='

function profileDir() {
  if (process.env.DSH_PROFILE_DIR) return process.env.DSH_PROFILE_DIR
  return path.join(os.homedir(), '.dsh', 'profiles', 'desktop')
}

function toLinkSpec(dir) {
  return `link:${dir.replace(/\\/g, '/')}`
}

function stripRowBlock(text) {
  const s = text.indexOf(BLOCK_START)
  if (s === -1) return text
  const e = text.indexOf(BLOCK_END, s)
  let start = s
  while (start > 0 && text[start - 1] === '\n') start--
  let end = e === -1 ? text.length : e + BLOCK_END.length
  while (end < text.length && text[end] === '\n') end++
  return (text.slice(0, start).trimEnd() + (start > 0 ? '\n\n' : '') + text.slice(end).trimStart()).trimEnd() + '\n'
}

function linkIntoProfileNodeModules(dir, on) {
  const nm = path.join(dir, 'node_modules')
  const linkPath = path.join(nm, PKG_NAME)
  if (!on) {
    try {
      if (fs.lstatSync(linkPath).isSymbolicLink()) fs.unlinkSync(linkPath)
    } catch { /* absent */ }
    for (const oldName of OLD_PKG_NAMES) {
      const oldPath = path.join(nm, oldName)
      try { if (fs.lstatSync(oldPath).isSymbolicLink()) fs.unlinkSync(oldPath) } catch { /* absent */ }
    }
    return
  }
  fs.mkdirSync(nm, { recursive: true })
  try { fs.lstatSync(linkPath); fs.unlinkSync(linkPath) } catch { /* absent */ }
  fs.symlinkSync(projectRoot, linkPath, 'junction')
  for (const oldName of OLD_PKG_NAMES) {
    const oldPath = path.join(nm, oldName)
    try { if (fs.lstatSync(oldPath).isSymbolicLink()) fs.unlinkSync(oldPath) } catch { /* absent */ }
  }
}

function main() {
  const dir = profileDir()
  const manifestPath = path.join(dir, 'package.json')
  const patchPath = path.join(dir, 'cordis.patch.yml')
  if (!fs.existsSync(manifestPath)) {
    console.error(`未找到 DSH profile: ${manifestPath}`)
    process.exit(2)
  }
  const manifestBefore = fs.readFileSync(manifestPath, 'utf8')
  const patchBefore = fs.existsSync(patchPath) ? fs.readFileSync(patchPath, 'utf8') : ''
  const hadLegacyManualRow = patchBefore.includes(BLOCK_START)
  const manifest = JSON.parse(manifestBefore)
  manifest.dependencies ??= {}
  manifest.dsh ??= {}
  manifest.dsh.profile ??= {}
  manifest.dsh.profile.bundles ??= []
  const bundles = manifest.dsh.profile.bundles

  if (remove) {
    delete manifest.dependencies[PKG_NAME]
    for (const oldName of OLD_PKG_NAMES) delete manifest.dependencies[oldName]
  } else {
    manifest.dependencies[PKG_NAME] = toLinkSpec(projectRoot)
    for (const oldName of OLD_PKG_NAMES) delete manifest.dependencies[oldName]
  }
  // DSH's native plugin-list switch controls selected bundles. Keep one source of truth:
  // the package-owned cordis.patch.yml, not an extra profile-level insert.
  for (let i = bundles.length - 1; i >= 0; i--) {
    if (bundles[i] === PKG_NAME || OLD_PKG_NAMES.includes(bundles[i])) bundles.splice(i, 1)
  }
  // An explicit install/migration selects the bundle. The native DSH UI can later turn it off;
  // rerunning the installer is an install action and intentionally turns it back on.
  if (!remove) bundles.push(PKG_NAME)

  const strippedPatch = stripRowBlock(patchBefore)
  const patchAfter = strippedPatch.trim() === '' ? '' : strippedPatch.trimEnd() + '\n'
  const manifestAfter = JSON.stringify(manifest, null, 2) + '\n'

  console.log(`${remove ? '移除' : '迁移/安装'} ${PKG_NAME}（bundle）`)
  console.log(`  profile: ${dir}`)
  if (dryRun) {
    console.log('  [would] 更新 package.json dependencies / dsh.profile.bundles，清理旧手工行并同步 junction')
    console.log('\n--dry-run: 未写入任何文件。')
    return
  }

  linkIntoProfileNodeModules(dir, !remove)
  const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)
  if (patchAfter !== patchBefore) {
    if (fs.existsSync(patchPath)) fs.copyFileSync(patchPath, `${patchPath}.bak-${stamp}`)
    fs.writeFileSync(patchPath, patchAfter, 'utf8')
  }
  if (manifestAfter !== manifestBefore) {
    fs.writeFileSync(`${manifestPath}.bak-${stamp}`, manifestBefore, 'utf8')
    const tmp = `${manifestPath}.tmp-${process.pid}`
    fs.writeFileSync(tmp, manifestAfter, 'utf8')
    fs.renameSync(tmp, manifestPath)
  }
  console.log('完成。DSH 插件列表原生开关将控制本插件 bundle；若状态未立即刷新，请重启 DSH。')
  console.log('回滚: 运行 node scripts/install.mjs --remove')
}

main()
