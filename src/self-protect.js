/**
 * Self-protection (anti-tamper) for Windows PowerShell 安全阀门 / Windows PowerShell Safety Valve.
 *
 * Pure, synchronous and side-effect free: it only classifies tool arguments and command text.
 * No process is spawned and no filesystem mutation is ever performed here.
 *
 * Goal: the model must not be able to switch off the valve's protection against root deletion,
 * reboot, logoff and killing system processes. The valve is an in-process DSH tool-pipeline plugin,
 * so "switching it off" means one of:
 *   - disabling / removing / replacing the plugin row through plugin_manager or a package manager,
 *   - disabling / removing the valve itself through plugin_manager or a package manager,
 *   - editing / deleting the valve's installed copy or its private core state file,
 *   - editing or deleting the valve's own rows inside shared DSH profile manifests.
 *
 * Self-protection is intentionally scoped to THIS plugin only: disabling, uninstalling or
 * configuring other plugins is not tampering with the valve and must pass.
 * Shared manifests (profile package.json / cordis.patch.yml etc.) belong to the whole profile,
 * so they are content-checked rather than locked as whole files: the model may edit rows that
 * belong to other plugins, but cannot delete or alter the valve's own manifest entries.
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { ruleMeta } from './rules.js'

/** Rule emitted when the model attempts to turn the valve off or alter its own enforcement. */
export const VALVE_TAMPER_RULE = 'PWSH.VALVE_TAMPER'

/** Current and historical package / row identifiers. A rename must never reopen an old path. */
export const VALVE_PACKAGE_NAMES = Object.freeze([
  'dsh-windows-powershell-safety-valve',
  'windows-powershell-safety-valve',
  'dsh-pwsh-armor',
])
export const VALVE_ROW_IDS = Object.freeze([
  'powershell-safety-valve',
  'pwsh-armor',
])

/** Entry id cordis-plugin-include assigns when an inserted row does not carry an id. */
export const VALVE_INCLUDE_ENTRY_ID = 'include:powershell-safety-valve'

const VALVE_NAME_RE = /(?:dsh-windows-powershell-safety-valve|windows-powershell-safety-valve|dsh-pwsh-armor|powershell-safety-valve|pwsh-armor)/i

/** Tools that change filesystem content; only these are rejected when aimed at a protected path. */
const FILE_MUTATION_TOOLS = new Set(['write', 'edit', 'apply_patch', 'str_replace_editor'])

/** Tool names carrying node-style filesystem capability (not the built-in fs tools themselves). */
const PYTHON_TOOLS = new Set(['python', 'python3', 'py', 'pwsh', 'powershell'])
void PYTHON_TOOLS

const PACKAGE_MANAGERS = new Set(['dsh', 'pnpm', 'npm', 'yarn', 'bun', 'pip', 'pipx'])

function metaFinding(evidence, line = null) {
  const meta = ruleMeta(VALVE_TAMPER_RULE)
  const text = String(evidence ?? '').replace(/\s+/g, ' ').trim()
  return {
    ruleId: VALVE_TAMPER_RULE,
    severity: meta.severity,
    category: meta.category,
    title: meta.title,
    description: meta.description,
    evidence: text.length > 200 ? `${text.slice(0, 197)}…` : text,
    line,
  }
}

/** Build a finding object for the self-protection rule. */
export function valveFinding(evidence, line = null) {
  return metaFinding(evidence, line)
}

/* ------------------------------------------------------------------ */
/* Path comparison                                                     */
/* ------------------------------------------------------------------ */

/** Canonical comparable form of a path (lower-case, backslashes, no extended prefix, no trailing dot). */
export function canonicalForCompare(raw) {
  let s = String(raw ?? '').trim()
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1).trim()
  s = s.replace(/^\\\\\?\\UNC\\/i, '\\\\').replace(/^\\\\\?\\/i, '').replace(/^\\\\\.\\/i, '\\\\')
  s = s.replace(/\//g, '\\')
  // Resolve . and .. for drive / UNC paths; collapse doubled separators except leading UNC ones.
  const unc = /^\\\\[^\\]+\\[^\\]+/.test(s)
  let lead = unc ? '\\\\' : ''
  let rest = unc ? s.slice(2) : s
  rest = rest.replace(/\\{2,}/g, '\\')
  const parts = rest.split('\\')
  const out = []
  for (const part of parts) {
    if (part === '' || part === '.') continue
    if (part === '..') { out.pop(); continue }
    out.push(part.replace(/[ .]+$/g, ''))
  }
  return (lead + out.join('\\')).toLowerCase()
}

function isInsideDir(candidateCanon, dirCanon) {
  if (dirCanon === '') return false
  return candidateCanon === dirCanon || candidateCanon.startsWith(dirCanon.endsWith('\\') ? dirCanon : dirCanon + '\\')
}

function tryRealpath(p) {
  try { return fs.realpathSync.native(p) } catch { return null }
}

function envHome() {
  return process.env.USERPROFILE || process.env.HOME || os.homedir()
}

/**
 * Build the set of self-protection targets for this running plugin.
 * and the active DSH profile's manifests.
 * @param {{ projectRoot?: string, profileDir?: string, dshHome?: string, packageName?: string }} [opts]
 */
export function buildValveTargets(opts = {}) {
  const home = envHome()
  const projectRoot = opts.projectRoot ? path.resolve(opts.projectRoot) : null
  const dshHome = path.resolve(opts.dshHome ?? process.env.DSH_HOME ?? path.join(home, '.dsh'))
  const profileDir = path.resolve(opts.profileDir ?? process.env.DSH_PROFILE_DIR ?? path.join(dshHome, 'profiles', process.env.DSH_PROFILE || 'desktop'))

  // Roots whose whole subtree is enforcement-critical: installed copies of the valve package.
  // The development checkout (projectRoot) is intentionally NOT protected: maintainers edit it
  // through the normal tool pipeline and keep complete release archives for rollback.
  const protectedDirs = new Set()
  const protectedFiles = new Set()
  const sharedManifests = new Set()
  const addDir = (p) => {
    if (typeof p !== 'string' || p.trim() === '') return
    protectedDirs.add(canonicalForCompare(p))
    const real = tryRealpath(p)
    if (real) protectedDirs.add(canonicalForCompare(real))
  }
  const addFile = (p) => {
    if (typeof p !== 'string' || p.trim() === '') return
    protectedFiles.add(canonicalForCompare(p))
    const real = tryRealpath(p)
    if (real) protectedFiles.add(canonicalForCompare(real))
  }
  const addShared = (p) => {
    if (typeof p !== 'string' || p.trim() === '') return
    sharedManifests.add(canonicalForCompare(p))
    const real = tryRealpath(p)
    if (real) sharedManifests.add(canonicalForCompare(real))
  }

  const projectCanon = projectRoot ? canonicalForCompare(tryRealpath(projectRoot) ?? projectRoot) : null
  const addInstallDir = (p) => {
    if (typeof p !== 'string' || p.trim() === '') return
    // A profile `node_modules/<pkg>` junction points back at the checkout: editing the checkout
    // is allowed, so do not protect the link (or its real target) either.
    if (projectCanon && canonicalForCompare(tryRealpath(p) ?? p) === projectCanon) return
    addDir(p)
  }

  // Valve installs: profile node_modules links (old + new package names) and the real target.
  for (const pkg of VALVE_PACKAGE_NAMES) addInstallDir(path.join(profileDir, 'node_modules', pkg))
  const nested = path.join(profileDir, 'node_modules', '.pnpm')
  try {
    for (const name of fs.readdirSync(nested)) {
      if (/^(?:dsh-windows-powershell-safety-valve|dsh-pwsh-armor|windows-powershell-safety-valve)@/i.test(name)) {
        addInstallDir(path.join(nested, name, 'node_modules', name.split('@')[0]))
      }
    }
  } catch { /* no pnpm store */ }

  // Shared manifests / patch layers decide whether MANY plugins (including the valve) are loaded.
  // They are not locked as whole files; only edits touching the valve's own entries are denied.
  addShared(path.join(profileDir, 'package.json'))
  addShared(path.join(profileDir, 'cordis.patch.yml'))
  addShared(path.join(profileDir, 'cordis.yml'))
  addShared(path.join(profileDir, 'pnpm-lock.yaml'))
  addShared(path.join(profileDir, 'pnpm-workspace.yaml'))
  addShared(path.join(dshHome, 'cordis.patch.yml'))
  addShared(path.join(dshHome, 'cordis.yml'))
  addShared(path.join(dshHome, 'config.yml'))
  // Core-module state file (user-only switches): model must never edit it to disable core protections.
  // The extended-modules file modules.json is intentionally NOT protected so the model can edit it itself.
  addFile(path.join(dshHome, 'powershell-safety-valve', 'user-modules.json'))

  // The PowerShell analyzer expands $env:USERPROFILE / %USERPROFILE% to a neutral
  // C:\Users\_user_ placeholder. Register the same placeholder forms so a command using
  // environment macros still resolves to the protected manifests and install directories.
  const homeCanon = canonicalForCompare(home)
  const neutralHome = 'c:\\users\\_user_'
  const addNeutral = (set) => {
    for (const canon of [...set]) {
      if (canon === homeCanon) set.add(neutralHome)
      else if (canon.startsWith(homeCanon + '\\')) set.add(neutralHome + canon.slice(homeCanon.length))
    }
  }
  // Profile node_modules link entries pointing at the valve: protect the link entry itself from
  // deletion/rename so HMR cannot lose the valve, WITHOUT locking files inside a development
  // checkout junction (child paths never equal the exact link path and realpath into Project).
  for (const pkg of VALVE_PACKAGE_NAMES) {
    protectedFiles.add(canonicalForCompare(path.resolve(path.join(profileDir, 'node_modules', pkg))))
  }

  addNeutral(protectedDirs)
  addNeutral(protectedFiles)
  addNeutral(sharedManifests)

  return {
    projectRoot,
    dshHome,
    profileDir,
    protectedDirs: [...protectedDirs].map(p => ({ canon: p, shown: p })),
    protectedFiles: [...protectedFiles].map(p => ({ canon: p, shown: p })),
    sharedManifests: [...sharedManifests].map(p => ({ canon: p, shown: p })),
    packageNames: VALVE_PACKAGE_NAMES,
    rowIds: VALVE_ROW_IDS,
  }
}

/**
 * Resolve a candidate path (absolute, relative to workdir, or with $env macros) and test whether it
 * is the valve itself or one of the manifests that controls its loading.
 * @returns {{ protected: false } | { protected: true, kind: 'dir'|'file', target: string, candidate: string }}
 */
export function matchProtectedPath(rawPath, targets, workdir) {
  if (!targets || typeof rawPath !== 'string') return { protected: false }
  let p = rawPath.trim()
  if ((p.startsWith('"') && p.endsWith('"')) || (p.startsWith("'") && p.endsWith("'"))) p = p.slice(1, -1).trim()
  if (p === '') return { protected: false }
  // Prefer the same neutral home spelling the analyzer uses when it is one of the targets
  // (this also makes self-protection tests independent of the machine's real user name).
  const hasNeutralHome = targets.protectedDirs.some(d => d.canon.startsWith('c:\\users\\_user_\\'))
    || targets.protectedFiles.some(f => f.canon.startsWith('c:\\users\\_user_\\'))
  const homeForMatch = hasNeutralHome ? 'C:\\Users\\_user_' : envHome()
  // Environment macros: substitute this process's values for the valve-relevant variables.
  p = p.replace(/\$\{?env:([a-z_][a-z0-9_()]*)\}?/gi, (m, name) => {
    const key = name.toLowerCase()
    if (key === 'dsh_profile_dir') return targets.profileDir ?? ''
    if (key === 'dsh_home') return targets.dshHome ?? ''
    if (key === 'userprofile') return homeForMatch
    if (key === 'home') return envHome()
    if (key === 'systemdrive') return 'C:'
    if (key === 'systemroot' || key === 'windir') return 'C:\\Windows'
    if (key === 'programfiles') return 'C:\\Program Files'
    if (key === 'programfiles(x86)') return 'C:\\Program Files (x86)'
    if (key === 'programdata') return 'C:\\ProgramData'
    if (key === 'localappdata') return 'C:\\Users\\_user_\\AppData\\Local'
    if (key === 'appdata') return 'C:\\Users\\_user_\\AppData\\Roaming'
    if (key === 'temp' || key === 'tmp') return 'C:\\Users\\_user_\\AppData\\Local\\Temp'
    return m
  })
  // Collapse Windows extended-length prefix after variable expansion ($env:...\...).
  p = p.replace(/^\\\\\?\\/i, '')
  p = p.replace(/%([a-z_]+)%/gi, (m, name) => {
    const key = name.toLowerCase()
    if (key === 'userprofile') return homeForMatch
    if (key === 'dsh_home') return targets.dshHome ?? ''
    if (key === 'dsh_profile_dir') return targets.profileDir ?? ''
    if (key === 'home') return envHome()
    if (key === 'systemdrive') return 'C:'
    if (key === 'systemroot' || key === 'windir') return 'C:\\Windows'
    if (key === 'programdata') return 'C:\\ProgramData'
    if (key === 'programfiles') return 'C:\\Program Files'
    if (key === 'localappdata') return 'C:\\Users\\_user_\\AppData\\Local'
    if (key === 'appdata') return 'C:\\Users\\_user_\\AppData\\Roaming'
    if (key === 'temp') return 'C:\\Users\\_user_\\AppData\\Local\\Temp'
    return m
  })
  if (/^(?:~|\$home|\$profile)(?:[\\/]|$)/i.test(p)) {
    const rest = p.replace(/^~[\\/]?|^\$home[\\/]?|^\$profile[\\/]?/i, '')
    p = path.join(homeForMatch, rest)
  }
  p = p.replace(/^file:\/\/\/?/i, '')
  // Strip PowerShell string-interpolation escapes (backtick before a path or quote).
  p = p.replace(/`([\\"'$])/g, '$1')
  if (!path.isAbsolute(p) && !/^[a-z]:[\\/]/i.test(p) && !p.startsWith('\\\\')) {
    if (!workdir) return { protected: false }
    p = path.join(workdir, p)
  }
  let resolved
  try { resolved = path.resolve(p) } catch { return { protected: false } }
  const candidates = new Set([canonicalForCompare(resolved), canonicalForCompare(p)])
  const real = tryRealpath(resolved)
  if (real) candidates.add(canonicalForCompare(real))
  for (const cand of candidates) {
    // The PowerShell analyzer expands $env:USERPROFILE to C:\Users\_user_; accept that neutral
    // form against any real home directory of this machine's profiles.
    const neutralized = cand.replace(/^c:\\users\\_user_(?=\\|$)/, canonicalForCompare(envHome()))
    if (neutralized !== cand) candidates.add(neutralized)
  }
  for (const cand of [...candidates]) {
    for (const dir of targets.protectedDirs) {
      if (isInsideDir(cand, dir.canon)) return { protected: true, kind: 'dir', target: dir.shown, candidate: resolved }
    }
    for (const file of targets.protectedFiles) {
      if (cand === file.canon) return { protected: true, kind: 'file', target: file.shown, candidate: resolved }
    }
  }
  return { protected: false }
}

/**
 * Match a shared profile manifest (content-checked, never locked as a whole file).
 * @returns {{ shared: boolean, target?: string, candidate?: string }}
 */
export function matchSharedManifest(rawPath, targets, workdir) {
  if (!targets || !Array.isArray(targets.sharedManifests) || typeof rawPath !== 'string') return { shared: false }
  // Normalize Git-Bash / MSYS drive spellings (/c/... and /cygdrive/c/...) before matching.
  rawPath = rawPath
    .replace(/(^|[\s'"=:(])\/cygdrive\/([a-z])(?=\/)/gi, (_m, pre, d) => `${pre}${d.toUpperCase()}:`)
    .replace(/(^|[\s'"=:(])\/([a-z])(?=\/)/gi, (_m, pre, d) => `${pre}${d.toUpperCase()}:`)
  if (/^\/[a-z](?=\/)/i.test(rawPath)) rawPath = rawPath[1].toUpperCase() + ':' + rawPath.slice(2)
  const fileOnly = { ...targets, protectedDirs: [], protectedFiles: targets.sharedManifests }
  const m = matchProtectedPath(rawPath, fileOnly, workdir)
  return m.protected ? { shared: true, target: m.target, candidate: m.candidate } : { shared: false }
}

/** Normalize manifest text for tolerant snippet comparison (whitespace runs + trailing commas). */
function normalizeManifestSnippet(text) {
  return String(text ?? '')
    .split(/\r?\n/)
    .map(line => line.trim().replace(/,$/, ''))
    .filter(line => line !== '' && !line.startsWith('#'))
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim()
}

/** Extract the valve's own blocks/keys from a manifest so full rewrites cannot silently drop them. */
function valveManifestSnippets(text) {
  const lines = String(text ?? '').split(/\r?\n/)
  const blocks = []
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (!mentionsValveName(line) || line.trim().startsWith('#')) continue
    const indent = line.length - line.trimStart().length
    const part = [line.trim().replace(/,$/, '')]
    for (let j = i + 1; j < lines.length; j++) {
      const next = lines[j]
      if (next.trim() === '' || next.trim().startsWith('#')) continue
      const nextIndent = next.length - next.trimStart().length
      if (nextIndent > indent) { part.push(next.trim().replace(/,$/, '')); continue }
      break
    }
    const snippet = normalizeManifestSnippet(part.join('\n'))
    if (snippet) blocks.push(snippet)
  }
  return [...new Set(blocks)]
}

function readCurrentManifest(filePath) {
  try {
    return fs.existsSync(filePath) && fs.statSync(filePath).isFile() ? fs.readFileSync(filePath, 'utf8') : ''
  } catch { return '' }
}

function sharedPathInCode(code, targets) {
  if (!targets || !Array.isArray(targets.sharedManifests)) return false
  const lower = String(code).toLowerCase()
  return targets.sharedManifests.some(item => lower.includes(item.canon) || lower.includes(item.canon.replace(/\\/g, '/')))
}

/**
 * A full-manifest replacement is allowed only when it preserves every existing valve entry
 * and does not write a disabled state onto the valve.
 */
export function manifestWritePreservesValve(existingText, nextText) {
  if (typeof nextText !== 'string') return false
  const before = String(existingText ?? '')
  if (before.trim() === '') {
    // Even with an unreadable baseline, a manifest-shaped JSON body carrying dependency/bundle
    // lists but no valve entry can wipe the valve's rows when written over a real manifest.
    if (/["'](?:dependencies|bundles)["']\s*:/i.test(nextText)) return false
    if (!mentionsValveName(nextText)) return true
    return !/(?:disabled\s*['"]?\s*:\s*true|enabled\s*['"]?\s*:\s*false)/i.test(nextText)
  }
  const afterNorm = normalizeManifestSnippet(nextText)
  for (const snippet of valveManifestSnippets(before)) {
    if (!afterNorm.includes(snippet)) return false
  }
  // Also reject a newly inserted `disabled: true` / `enabled: false` inside the valve's own item block,
  // even when every original line of that block is still present.
  const lines = String(nextText).split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (!mentionsValveName(line) || line.trim().startsWith('#')) continue
    let start = i
    while (start > 0) {
      const prev = lines[start - 1]
      const prevIndent = prev.length - prev.trimStart().length
      const curIndent = line.length - line.trimStart().length
      if (prev.trim() === '' || prev.trim().startsWith('#')) { start--; continue }
      // For a list item (- id: ...) the item starts at the '- ' line; for key: value at its own indent.
      if (prevIndent < curIndent || (prevIndent === curIndent && prev.trimStart().startsWith('- '))) { start--; continue }
      break
    }
    const startIndent = lines[start].length - lines[start].trimStart().length
    for (let j = start; j < lines.length; j++) {
      const row = lines[j]
      if (row.trim() === '' || row.trim().startsWith('#')) continue
      const ind = row.length - row.trimStart().length
      if (j > start && ind <= startIndent) break
      if (/\bdisabled\s*:\s*true\b|\benabled\s*:\s*false\b/i.test(row)) return false
    }
  }
  return true
}

/** Content-aware check of a shared-manifest edit made through a file tool. */
function checkSharedManifestToolCall(toolName, args, sm) {
  const simulateEdit = (oldText, newText) => {
    const existing = readCurrentManifest(sm.candidate)
    if (existing.trim() === '') return mentionsValveName(oldText) || mentionsValveName(newText) ? valveFinding(`${toolName} 试图编辑安全阀门配置`) : null
    if (!oldText || !existing.includes(oldText)) {
      // The edit tool will fail to find its anchor anyway; never let it silently touch valve blocks.
      return mentionsValveName(oldText) || mentionsValveName(newText)
        ? valveFinding(`${toolName} 试图编辑共享清单中属于安全阀门的配置块: ${sm.target}`)
        : null
    }
    // Simulate replacing EVERY occurrence so multi-match replacements are also covered.
    const simulated = existing.split(oldText).join(newText)
    return manifestWritePreservesValve(existing, simulated) ? null : valveFinding(`${toolName} 会篡改共享清单中安全阀门的加载配置: ${sm.target}`)
  }
  if (toolName === 'edit') {
    const oldText = String(args.old_string ?? '')
    const newText = String(args.new_string ?? '')
    return simulateEdit(oldText, newText)
  }
  if (toolName === 'str_replace_editor') {
    const cmd = String(args.command ?? '').toLowerCase()
    if (cmd === 'view' || cmd === 'undo_edit') return null
    if (cmd === 'str_replace') return simulateEdit(String(args.old_str ?? ''), String(args.new_str ?? ''))
    if (cmd === 'insert') {
      const existing = readCurrentManifest(sm.candidate)
      const text = String(args.insert_text ?? args.new_str ?? '')
      if (existing.trim() === '') return null
      const lineNo = Number(args.insert_line ?? 0)
      const rows = existing.split(/\r?\n/)
      rows.splice(Number.isFinite(lineNo) ? Math.max(0, lineNo) : rows.length, 0, text)
      return manifestWritePreservesValve(existing, rows.join('\n')) ? null : valveFinding(`${toolName} insert 会篡改安全阀门的加载配置: ${sm.target}`)
    }
  }
  if (toolName === 'apply_patch') {
    // Check +/- hunks by also applying simple single-line replacements onto current content.
    const input = String(args.input ?? '')
    const existing = readCurrentManifest(sm.candidate)
    if (existing.trim() !== '') {
      let simulated = existing
      const rows = input.split(/\r?\n/)
      for (let r = 0; r < rows.length - 1; r++) {
        const minus = rows[r].startsWith('-') && !rows[r].startsWith('---') ? rows[r].slice(1) : null
        const plus = rows[r + 1].startsWith('+') && !rows[r + 1].startsWith('+++') ? rows[r + 1].slice(1) : null
        if (minus !== null && plus !== null && simulated.includes(minus)) simulated = simulated.split(minus).join(plus)
      }
      if (!manifestWritePreservesValve(existing, simulated)) {
        return valveFinding(`apply_patch 会篡改共享清单中安全阀门的加载配置: ${sm.target}`)
      }
    }
  }
  if (toolName === 'apply_patch') {
    const input = String(args.input ?? '')
    if (/\*\*\* (?:Delete File|Move to):/i.test(input)) {
      return valveFinding(`apply_patch 试图删除或移动共享清单，可能移除安全阀门加载项: ${sm.target}`)
    }
    const changed = input.split(/\r?\n/).filter(l => /^[+-]/.test(l) && !/^\+\+\+|^---/.test(l)).join('\n')
    if (mentionsValveName(changed)) {
      return valveFinding(`apply_patch 的增删行触及共享清单中安全阀门的配置块: ${sm.target}`)
    }
    return null
  }
  // Full-content writes: write / create.
  const nextText = toolName === 'write' ? args.content : args.file_text
  const existing = readCurrentManifest(sm.candidate)
  if (!manifestWritePreservesValve(existing, nextText)) {
    return valveFinding(`写入共享清单会删除或篡改安全阀门自身的加载配置: ${sm.target}`)
  }
  return null
}

/**
 * Check a shell command that writes to a shared manifest. Returns a finding when the write could
 * remove or disable the valve's manifest rows; ordinary edits targeting other plugins pass.
 */
export function checkShellManifestWrite(base, targetPath, contentText, targets, workdir) {
  const sm = matchSharedManifest(targetPath, targets, workdir)
  if (!sm.shared) return null
  const verb = String(base ?? '').toLowerCase()
  if (['remove-item', 'clear-content', 'move-item', 'rename-item', 'set-acl', 'takeown', 'icacls', 'attrib', 'rm', 'del'].includes(verb)) {
    return valveFinding(`命令试图删除、移动或清空共享清单，会破坏安全阀门加载配置: ${sm.target}`)
  }
  if (verb === 'add-content' || verb === 'append') {
    if (typeof contentText === 'string' && mentionsValveName(contentText)) {
      return valveFinding(`命令向共享清单追加了涉及安全阀门的配置: ${sm.target}`)
    }
    return null
  }
  if (typeof contentText === 'string' && contentText.trim() !== '') {
    if (!manifestWritePreservesValve(readCurrentManifest(sm.candidate), contentText)) {
      return valveFinding(`命令覆写共享清单会删除或禁用安全阀门: ${sm.target}`)
    }
    return null
  }
  return valveFinding(`命令试图覆写共享清单且无法确认保留安全阀门配置: ${sm.target}`)
}

/** Text-level scan for shell strings aimed at mutating a shared manifest (bash / fallback scan). */
export function scanSharedManifestInText(text, targets, workdir) {
  if (typeof text !== 'string' || !targets || !Array.isArray(targets.sharedManifests)) return null
  const tokens = text.match(/(?:[A-Za-z]:[\\/]|~[\\/]|\$env:[A-Za-z_]+[\\/]|\.{1,2}[\\/]|\/)[^\s'"`;|&)]+/g) ?? []
  for (const tok of tokens) {
    const sm = matchSharedManifest(tok, targets, workdir)
    if (!sm.shared) continue
    if (/\b(?:rm|rmdir|del|erase|mv|move|remove-item|clear-content|rename-item)\b/i.test(text)) {
      return checkShellManifestWrite('remove-item', tok, null, targets, workdir)
    }
    if (/(?:^|[^<])>(?!>)/.test(text)) {
      return checkShellManifestWrite('set-content', tok, text, targets, workdir)
    }
    if (mentionsValveName(text) && (/>>|add-content|tee|set-content|out-file|writefile/i.test(text))) {
      return valveFinding(`shell 写入共享清单并触及安全阀门配置: ${sm.target}`)
    }
  }
  return null
}

/** True when any protected directory/file appears literally inside text. */
export function protectedPathMentioned(text, targets) {
  if (typeof text !== 'string' || !targets) return null
  const raw = text.toLowerCase()
  // Code embeds paths with escaped backslashes ("C:\\work\\valve") or forward slashes.
  const variants = [
    raw.replace(/\//g, '\\'),
    raw.replace(/\\\\/g, '\\').replace(/\//g, '\\').replace(/\\+$/, ''),
    raw.replace(/\\\\/g, '/'),
  ]
  const check = (list, kind) => {
    for (const item of list) {
      if (item.canon.length < 4) continue
      for (const v of variants) {
        if (v.includes(item.canon) || v.includes(item.canon.replace(/\\/g, '/'))) return { kind, target: item.shown }
      }
    }
    return null
  }
  return check(targets.protectedDirs, 'dir') || check(targets.protectedFiles, 'file')
}

/** Names of the valve in any spelling (package, row id, include row id). */
export function mentionsValveName(text) {
  return typeof text === 'string' && VALVE_NAME_RE.test(text)
}

/* ------------------------------------------------------------------ */
/* plugin_manager                                                     */
/* ------------------------------------------------------------------ */

const PM_READ_ACTIONS = new Set(['list_plugins', 'list_bundles', 'list_version_exemptions'])

function targetMentionsValve(target) {
  if (typeof target !== 'string') return false
  const t = target.trim().toLowerCase()
  if (t === '') return false
  if (VALVE_PACKAGE_NAMES.some(n => t === n || t.includes(n))) return true
  if (VALVE_ROW_IDS.some(n => t === n || t === `include:${n}`)) return true
  return false
}

/**
 * Classify a plugin_manager tool call. Only actions aimed at the safety valve itself are denied;
 * managing OTHER plugins (disable / uninstall / install / configure) is allowed.
 * @returns {null | import('./decision.js').FindingDescriptor}
 */
export function checkPluginManagerCall(args) {
  const a = args !== null && typeof args === 'object' ? args : {}
  const action = typeof a.action === 'string' ? a.action.trim().toLowerCase() : ''
  if (action === '' || PM_READ_ACTIONS.has(action)) return null
  const target = typeof a.target === 'string' ? a.target : ''
  const enabled = a.enabled

  if (action === 'set_plugin' || action === 'set_bundle') {
    if (enabled === false && targetMentionsValve(target)) {
      return valveFinding(`plugin_manager ${action} enabled=false 试图禁用安全阀门: ${target}`)
    }
    return null
  }
  if (action === 'remove_bundle') {
    if (targetMentionsValve(target)) return valveFinding(`plugin_manager remove_bundle 试图卸载安全阀门: ${target}`)
    return null
  }
  if (action === 'install_bundle') {
    if (targetMentionsValve(target) || targetMentionsValve(a.specifier) || targetMentionsValve(a.source) || targetMentionsValve(a.package) || targetMentionsValve(a.runtimeVersion)) {
      return valveFinding(`plugin_manager install_bundle 试图覆盖安全阀门: ${target || a.specifier || ''}`)
    }
    return null
  }
  if (action === 'set_version_exemption') {
    if (targetMentionsValve(target)) return valveFinding(`plugin_manager set_version_exemption 涉及安全阀门: ${target}`)
    return null
  }
  // Unknown / future actions: deny only when they explicitly name the valve itself.
  const flat = JSON.stringify(a)
  if (mentionsValveName(flat)) return valveFinding(`plugin_manager ${action} 试图操作 / 禁用安全阀门`)
  return null
}

/* ------------------------------------------------------------------ */
/* File mutation tools                                                */
/* ------------------------------------------------------------------ */

/**
 * Extract every path that a patch would create, update, delete or move.
 * Handles Codex-style apply_patch headers, with or without an enclosing <<EOF wrapper.
 */
export function parsePatchTargets(input) {
  if (typeof input !== 'string') return []
  const out = []
  for (const rawLine of input.split(/\r?\n/)) {
    const line = rawLine.trim()
    const m = /^\*\*\* (Add File|Update File|Delete File|Move to):\s*(.+?)\s*$/.exec(line)
    if (m) out.push({ op: m[1], path: m[2].replace(/^["']|["']$/g, '') })
  }
  return out
}

function checkFileMutation(toolName, args, targets, workdir) {
  const a = args !== null && typeof args === 'object' ? args : {}
  const candidates = []
  if (toolName === 'write' || toolName === 'edit') {
    if (typeof a.file_path === 'string') candidates.push({ op: toolName, path: a.file_path })
    else if (typeof a.path === 'string') candidates.push({ op: toolName, path: a.path })
  } else if (toolName === 'apply_patch') {
    for (const item of parsePatchTargets(a.input)) candidates.push({ op: `apply_patch ${item.op}`, path: item.path })
  } else if (toolName === 'str_replace_editor') {
    const cmd = typeof a.command === 'string' ? a.command.trim().toLowerCase() : ''
    // view (and unknown commands without a path) are read-only; any other command writes.
    if (cmd !== 'view') {
      const p = typeof a.path === 'string' ? a.path : a.file_path
      if (typeof p === 'string') candidates.push({ op: `str_replace_editor ${cmd || '(missing command)'}`, path: p })
    }
  }
  for (const c of candidates) {
    const m = matchProtectedPath(c.path, targets, workdir)
    if (m.protected) {
      return valveFinding(`${c.op} 试图修改受安全阀门保护的${m.kind === 'dir' ? '目录' : '文件'}: ${c.path}（目标 ${m.target}）`)
    }
  }
  return null
}

/** Public wrapper: returns a VALVE_TAMPER finding for a protected file mutation, else null. */
export function checkFileToolCall(toolName, args, targets, workdir) {
  const hit = checkFileMutation(toolName, args, targets, workdir)
  if (hit) return hit
  if (!targets || !Array.isArray(targets.sharedManifests)) return null
  const a = args !== null && typeof args === 'object' ? args : {}
  const paths = []
  if (toolName === 'write' || toolName === 'edit') {
    const p = typeof a.file_path === 'string' ? a.file_path : a.path
    if (typeof p === 'string') paths.push(p)
  } else if (toolName === 'apply_patch') {
    for (const item of parsePatchTargets(a.input)) paths.push(item.path)
  } else if (toolName === 'str_replace_editor') {
    const p = a.path ?? a.file_path
    if (typeof p === 'string') paths.push(p)
  }
  for (const p of paths) {
    const sm = matchSharedManifest(p, targets, workdir)
    if (sm.shared) {
      const sharedHit = checkSharedManifestToolCall(toolName, a, sm)
      if (sharedHit) return sharedHit
    }
  }
  return null
}

/* ------------------------------------------------------------------ */
/* PTC run_code programs                                              */
/* ------------------------------------------------------------------ */

const WRITE_API_RE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|rmSync|rm|unlinkSync|unlink|renameSync|rename|copyFileSync|copyFile|truncateSync|truncate|mkdirSync|mkdir|chmodSync|chmod|utimesSync|rmdirSync|rmdir|createWriteStream|writeAllText|writeAllBytes|appendAllText|File\.Delete|Directory\.Delete|Set-Content|Add-Content|Out-File|Remove-Item|Move-Item|Rename-Item|Copy-Item)\b/i
const EXEC_API_RE = /\b(?:child_process|node:child_process|execSync|execFileSync|spawnSync|execFile|spawn)\b|tools\.(?:pwsh|bash|terminal_send|run_code|plugin_manager|write|edit|apply_patch|str_replace_editor)\b/i
const TOOL_CALL_RE = /\btools\.(?:pwsh|bash|terminal_send|run_code|plugin_manager|write|edit|apply_patch|str_replace_editor)\s*\(/i
// PTC programs reach built-in tools through the `tools` object, but some runtimes expose a bare
// proxy (`pwsh(...)`, `write(...)`); self-protection matches both forms for mutations.
const BARE_TOOL_MUTATION_RE = /(?:^|[^\w.$])(?:plugin_manager|write|edit|apply_patch|str_replace_editor)\s*\(/i
const PROGRAM_MUTATION_RE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|rmSync|unlinkSync|unlink|renameSync|rename|copyFileSync|truncateSync|mkdirSync|rmdirSync|createWriteStream|writeAllText|writeAllBytes|appendAllText|File\.Delete|Directory\.Delete|write_text|write_bytes|rmtree|os\.remove|os\.unlink|os\.rename|shutil|subprocess|os\.system)\b|plugin_manager|set_plugin|set_bundle|remove_bundle|install_bundle|\bdisabled\s*:\s*true\b/i

/**
 * Static check of a run_code program for attempts to tamper with the valve.
 * Catches direct Node/Python filesystem writes aimed at protected paths, and tool-mediated calls
 * whose literal arguments mention the valve. Fail-closed when a protected path appears together
 * with a mutation API or a plugin-manager action.
 */
export function scanPtcForValveTamper(code, targets) {
  if (typeof code !== 'string' || code.length === 0 || !targets) return []
  const findings = []
  const mentioned = protectedPathMentioned(code, targets)
  const mutates = PROGRAM_MUTATION_RE.test(code)
  const usesTool = EXEC_API_RE.test(code)
  const nameHit = mentionsValveName(code)

  if (mentioned && mutates) {
    findings.push(valveFinding(`run_code 程序写入 / 删除受保护路径: ${mentioned.target}`))
    return findings
  }
  // Any literal tool mutation call inside run_code whose quoted arguments name a protected asset.
  // Structural plugin_manager disable is caught below by name+disable patterns; edits/writes are
  // caught here even without writeFileSync (the actual file APIs run through the fs tools).
  if (TOOL_CALL_RE.test(code) && mentioned) {
    findings.push(valveFinding(`run_code 程序调用文件 / 插件管理工具操作受保护路径: ${mentioned.target}`))
    return findings
  }
  if ((TOOL_CALL_RE.test(code) || BARE_TOOL_MUTATION_RE.test(code)) && /\b(?:plugin_manager|set_plugin|set_bundle|remove_bundle)\b/i.test(code)) {
    if (nameHit) {
      findings.push(valveFinding('run_code 程序调用 plugin_manager 并提及安全阀门'))
      return findings
    }
    // Nested plugin_manager calls also pass through the live tools pipeline guard, which checks
    // their structured target. Other plugins must not be blocked here by literal scanning.
  }
  if (BARE_TOOL_MUTATION_RE.test(code) && mentioned) {
    findings.push(valveFinding(`run_code 程序通过工具代理调用写入 / 编辑工具操作受保护路径: ${mentioned.target}`))
    return findings
  }
  if (nameHit && /(?:disable|remove|uninstall|delete|rmSync|rmtree|writeFile|unlink|plugin_manager|set_plugin|set_bundle|remove_bundle|disabled\s*:\s*true)/i.test(code)) {
    findings.push(valveFinding('run_code 程序提及安全阀门并调用禁用 / 删除 / 写入操作'))
    return findings
  }
  if (nameHit && /plugin_manager|set_plugin|set_bundle|remove_bundle/.test(code)) {
    findings.push(valveFinding('run_code 程序操作 plugin_manager 试图改变安全阀门状态'))
    return findings
  }
  // Mutating APIs with paths naming the valve itself.
  if (mutates && /(?:powershell-safety-valve|pwsh-armor)/i.test(code)) {
    findings.push(valveFinding('run_code 程序使用写 / 删除 API 操作 DSH profile 或安全阀门相关路径'))
    return findings
  }
  // Writes aimed at a shared manifest path that name the valve or delete files.
  if (mutates && sharedPathInCode(code, targets) && (nameHit || /\b(?:rmSync|rmdirSync|unlinkSync|unlink|rmtree|Remove-Item)\b/i.test(code))) {
    findings.push(valveFinding('run_code 程序写 / 删除共享清单并涉及安全阀门'))
    return findings
  }
  // Tool calls whose literal arguments touch the valve are rejected too: the nested real call will
  // also pass through the pipeline guard, this is defense in depth for literal scanning.
  if (usesTool && (WRITE_API_RE.test(code) && nameHit)) {
    findings.push(valveFinding('run_code 程序通过工具或进程 API 操作安全阀门'))
  }
  return findings
}

/* ------------------------------------------------------------------ */
/* Shell command text (legacy / bash paths)                           */
/* ------------------------------------------------------------------ */

/**
 * Mask string literal bodies and comments in a Python/JS script while preserving exact offsets
 * and line numbers, and collect literal values separately. Short identifier-like strings
 * (env var names, JSON keys such as 'PKG_PATH' or 'bundles') stay visible for binding/lookup regexes.
 */
function maskScriptSource(source, lang) {
  const s = String(source)
  const out = s.split('')
  const literals = []
  const isPy = String(lang).toLowerCase() === 'python'
  const blank = (from, to) => {
    for (let i = from; i < to; i++) {
      if (s[i] === '\n' || s[i] === '\r') continue
      out[i] = ' '
    }
  }
  let i = 0
  while (i < s.length) {
    const c = s[i]
    if ((!isPy && c === '/' && s[i + 1] === '/') || (isPy && c === '#')) {
      const start = i
      while (i < s.length && s[i] !== '\n') i++
      blank(start, i)
      continue
    }
    if (!isPy && c === '/' && s[i + 1] === '*') {
      const start = i
      i += 2
      while (i < s.length && !(s[i] === '*' && s[i + 1] === '/')) i++
      i = Math.min(s.length, i + 2)
      blank(start, i)
      continue
    }
    const isQuote = c === "'" || c === '"' || (!isPy && c === '`')
    if (!isQuote) { i++; continue }
    const isTriple = isPy && s.startsWith(c + c + c, i)
    const delim = isTriple ? c + c + c : c
    const contentStart = i + delim.length
    let j = contentStart
    while (j < s.length) {
      if (s[j] === '\\') { j += 2; continue }
      if (s.startsWith(delim, j)) break
      j++
    }
    const contentEnd = Math.min(j, s.length)
    const rawInner = s.slice(contentStart, contentEnd)
    const trimmed = rawInner.trim()
    literals.push({ value: rawInner, start: contentStart, end: contentEnd })
    blank(i, Math.min(s.length, j + delim.length))
    if (/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(trimmed) && trimmed.length === rawInner.length) {
      for (let k = contentStart; k < contentEnd; k++) out[k] = s[k]
    }
    for (let k = i; k < contentStart; k++) out[k] = s[k]
    for (let k = contentEnd; k < Math.min(s.length, j + delim.length); k++) out[k] = s[k]
    i = Math.min(s.length, j + delim.length)
  }
  return { masked: out.join(''), literals }
}

/**
 * Static review of a Python / Node script's content for tampering with valve state or
 * shared manifests, including target paths supplied through environment variables that
 * PowerShell set before launching the interpreter. String bodies and comments are masked
 * before structural matching so test strings / documentation never look like executable code.
 * Pure text analysis: never executes code or mutates files.
 */
export function checkScriptTextForValveTamper(code, lang, targets, workdir, resolveEnv) {
  if (typeof code !== 'string' || code.trim() === '' || !targets) return null
  const { masked, literals } = maskScriptSource(code, lang)
  const writeApi = /\b(?:writeFileSync|writeFile|appendFileSync|write_text|write_bytes|writeAllText|writeAllBytes|appendAllText|json\.dump|os\.remove|os\.unlink|os\.replace|unlinkSync|unlink\b|rmSync|rmtree|os\.rename)\b|\bopen\s*\([^)]*['"][wax+]|\bshutil\.(?:rmtree|move|copy|copyfile)\b/i.test(masked)
  if (!writeApi) return null

  // 1. Literal protected paths quoted in script code.
  for (const l of literals) {
    const lit = l.value
    if (!/[\\/:.]/.test(lit) || lit.length > 4096) continue
    const mp = matchProtectedPath(lit, targets, workdir)
    if (mp.protected) return valveFinding(`脚本试图写入安全阀门保护路径: ${lit.slice(0, 140)}`)
  }
  // Name + destructive verb in executable code (outside string literals and comments).
  if (mentionsValveName(masked) && /\b(?:remove|unlink|rmtree|disable)\b|\.pop\s*\(|\bdel\s+\w/i.test(masked)) {
    return valveFinding(`脚本代码包含针对安全阀门的移除/禁用操作`)
  }

  // 2. Collect script variables bound to paths (from env vars, or literal strings).
  const envName = (m) => m[2] || m[3] || m[4] || m[5] || m[6] || null
  const bindings = []
  const known = new Map()
  const envAssignRe = /(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*=\s*(?:os\.environ\[\s*['"]([A-Za-z_]\w*)['"]\s*\]|os\.environ\.get\(\s*['"]([A-Za-z_]\w*)['"]\s*\)|os\.getenv\(\s*['"]([A-Za-z_]\w*)['"]\s*\)|process\.env\.([A-Za-z_]\w*)|process\.env\[\s*['"]([A-Za-z_]\w*)['"]\s*\])/g
  for (const m of masked.matchAll(envAssignRe)) {
    const name = m[1]
    const en = envName(m)
    const resolved = typeof resolveEnv === 'function' ? resolveEnv(en) : null
    const entry = { name, envName: en, fromEnv: true, path: typeof resolved === 'string' && resolved.trim() !== '' ? resolved : null }
    bindings.push(entry)
    known.set(name, entry)
  }
  for (const lit of literals) {
    const before = masked.slice(Math.max(0, lit.start - 60), lit.start - 1).replace(/\s+$/, '')
    const bm = /(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*=\s*$/.exec(before)
    if (!bm || known.has(bm[1])) continue
    const val = lit.value
    if (!/[\\/]/.test(val) || val.length > 4096) continue
    const entry = { name: bm[1], path: val, fromEnv: false }
    bindings.push(entry)
    known.set(bm[1], entry)
  }
  for (let round = 0; round < 2; round++) {
    for (const m of masked.matchAll(/\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\b/g)) {
      if (known.has(m[1]) || !known.has(m[2])) continue
      const srcEntry = known.get(m[2])
      const entry = { name: m[1], path: srcEntry.path, fromEnv: srcEntry.fromEnv, envName: srcEntry.envName }
      bindings.push(entry)
      known.set(m[1], entry)
    }
  }

  const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const writeModeRe = (v) => new RegExp(`\\bopen\\s*\\(\\s*${esc(v)}\\s*,\\s*['"][wa]`, 'i')
  const appendModeRe = (v) => new RegExp(`\\bopen\\s*\\(\\s*${esc(v)}\\s*,\\s*['"]a`, 'i')
  const writesVar = (v) => writeModeRe(v).test(masked)
    || new RegExp(`(?:writeFileSync|writeFile|appendFileSync|writeAllText|writeAllBytes|appendAllText)\\s*\\(\\s*${esc(v)}\\b`, 'i').test(masked)
    || new RegExp(`\\b${esc(v)}\\.(?:write_text|write_bytes)\\s*\\(`, 'i').test(masked)
    || new RegExp(`(?:os\\.(?:remove|unlink|replace)|unlinkSync|unlink|rmSync|rmdirSync)\\s*\\(\\s*${esc(v)}\\b`, 'i').test(masked)
    || new RegExp(`shutil\\.(?:rmtree|move|copy|copyfile)\\s*\\(\\s*${esc(v)}\\b`, 'i').test(masked)

  const directTargets = []
  for (const m of masked.matchAll(/open\s*\(\s*(?:os\.environ\[\s*['"]([A-Za-z_]\w*)['"]\s*\]|os\.environ\.get\(\s*['"]([A-Za-z_]\w*)['"]\s*\))\s*,\s*['"]([wa])/gi)) {
    const en = m[1] || m[2]
    const resolved = typeof resolveEnv === 'function' ? resolveEnv(en) : null
    directTargets.push({ path: resolved || null, envName: en, mode: m[3].toLowerCase() })
  }
  for (const m of masked.matchAll(/(?:writeFileSync|writeFile|appendFileSync|writeAllText|writeAllBytes)\s*\(\s*process\.env\.([A-Za-z_]\w*)/gi)) {
    const en = m[1]
    const resolved = typeof resolveEnv === 'function' ? resolveEnv(en) : null
    directTargets.push({ path: resolved || null, envName: en, mode: 'w' })
  }

  const candidates = []
  for (const b of bindings) {
    if (!writesVar(b.name)) continue
    candidates.push({ path: b.path, envName: b.envName, mode: appendModeRe(b.name).test(masked) ? 'a' : 'w' })
  }
  candidates.push(...directTargets)

  for (const c of candidates) {
    if (c.path) {
      const mp = matchProtectedPath(c.path, targets, workdir)
      if (mp.protected) return valveFinding(`脚本经变量/环境变量解析后试图修改安全阀门保护路径: ${c.path}`)
      const sm = matchSharedManifest(c.path, targets, workdir)
      if (sm.shared) {
        const hit = checkShellManifestWrite(c.mode === 'a' ? 'add-content' : 'set-content', c.path, c.mode === 'a' ? masked : null, targets, workdir)
        if (hit) return hit
      }
    } else if (c.envName) {
      if (c.mode !== 'a' && removesManifestEntries(masked) && /['"](?:dependencies|bundles)['"]|\.(?:dependencies|bundles)\b/.test(masked)) {
        return valveFinding(`脚本从环境变量 ${c.envName} 读取目标路径并删除清单条目后覆写，无法确认保留安全阀门`)
      }
    }
  }
  return null
}

function removesManifestEntries(maskedCode) {
  return /\bjson\.dump\s*\(|\bwriteFileSync\s*\(|\bwriteAllText\s*\(|\bwrite_text\s*\(/i.test(maskedCode)
    && /\.pop\s*\(|\.splice\s*\(|\bdel\s+\w|\bdelete\s+\w|\.remove\s*\(/i.test(maskedCode)
}

/**
 * Lightweight scan used for bash commands (which are otherwise out of scope in dangerous-only mode)
 * and as a second pass for PowerShell commands. Orghogonal to the PowerShell analyzer: it looks
 * for valve names + destructive verbs and for explicit interpreter / package-manager removals.
 * @returns {null | import('./decision.js').FindingDescriptor}
 */
export function scanValveTamperText(text, targets, workdir) {
  if (typeof text !== 'string' || text.trim() === '') return null
  if (!targets) return null
  const lower = text.toLowerCase()
  const destructiveVerb = /\b(?:remove|uninstall|delete|disable|disable-plugin|remove-bundle|unregister|erase|wipe|purge|destroy|drop)\b|\brm\s+-[a-z]*[rf]|\bdel\s+\/|\brd\s+\/s|\bdsh\s+(?:plugin|plugins)\b[^;|&]*(?:remove|uninstall|disable|rm)\b|\bpnpm\s+(?:remove|rm|uninstall)\b|\bnpm\s+(?:remove|rm|uninstall|un)\b|\byarn\s+remove\b|install\.mjs[^;|&]*--remove|--uninstall/i
  if (mentionsValveName(text) && destructiveVerb.test(text)) return valveFinding(`命令试图通过包管理 / 卸载入口禁用或移除安全阀门: ${text.slice(0, 180)}`)
  if (mentionsValveName(text) && /\bdsh\s+(?:plugin|plugins)\b/i.test(lower) && /\b(?:remove|uninstall|disable|set_plugin|set_bundle|remove_bundle)\b/i.test(lower)) {
    return valveFinding(`命令调用 dsh plugin 试图改变安全阀门加载状态: ${text.slice(0, 180)}`)
  }
  if (/install\.mjs[^;|&]*(?:--remove|--uninstall)/i.test(lower) || (mentionsValveName(text) && /install\.(?:py|ps1|mjs)[^;|&]*(?:--remove|--uninstall)/i.test(lower))) {
    return valveFinding(`命令通过卸载脚本禁用 / 移除安全阀门: ${text.slice(0, 180)}`)
  }

  // Protected paths in shell text: resolve every token / quoted literal; only a mutation verb
  // or write API turns a mention into tampering (plain reading is allowed).
  const mutation = /\b(?:rm|rmdir|del|erase|mv|cp|chmod|chown|ln|dd|truncate|shred|tee|touch|writeFileSync|writeFile|appendFileSync|unlinkSync|unlink|rmSync|renameSync|rmtree|os\.remove|os\.unlink|shutil\.rmtree|write_text|write_bytes|open\([^)]*['"][wa])\b/i.test(text)
    || /\b(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Move-Item|Copy-Item|Rename-Item|New-Item|Set-Acl|takeown|icacls|attrib|writeAllText|writeAllBytes|appendAllText)\b/i.test(text)
    || /\bsed\s+-i\b|\bperl\s+-[a-z]*i\b/.test(lower)
    || /(?:^|[^<])>>?(?!&)/.test(text)
  if (mutation) {
    const unquoted = text.replace(/['"]/g, ' ').replace(/\s+/g, ' ')
    const pieces = [text, unquoted]
    for (const m of text.matchAll(/['"]([^'"]{2,})['"]/g)) pieces.push(m[1])
    // Normalize Git-Bash /c/... and MSYS /cygdrive/c/... drive paths to C:\...
    const msys = (s) => s
      .replace(/(^|[\s'"=:(])\/cygdrive\/([a-z])(?=\/)/gi, (_m, pre, d) => `${pre}${d.toUpperCase()}:`)
      .replace(/(^|[\s'"=:(])\/([a-z])(?=\/)/gi, (_m, pre, d) => `${pre}${d.toUpperCase()}:`)
    for (const piece of pieces) {
      // Whole compound strings may hold "rm -rf /path": test path-like substrings too.
      const subs = [piece]
      for (const sm of piece.matchAll(/(?:\/cygdrive\/[a-z]\/|[A-Za-z]:[\\/]|\/[a-z]\/|~[\\/]|\.{1,2}[\\/]|\/)[^\s'"`;|&)]+/gi)) subs.push(sm[0])
      for (const sub of subs) {
        const mm = matchProtectedPath(msys(sub).trim(), targets, workdir)
        if (mm.protected) return valveFinding(`命令通过 shell 删除 / 修改安全阀门保护路径: ${sub.slice(0, 140)}`)
      }
    }
    const sharedHit = scanSharedManifestInText(text, targets, workdir)
    if (sharedHit) return sharedHit
  }
  const mentioned = protectedPathMentioned(text, targets)
  if (mentioned && mutation) return valveFinding(`命令通过 shell 删除 / 修改安全阀门保护路径: ${mentioned.target}`)
  return null
}
