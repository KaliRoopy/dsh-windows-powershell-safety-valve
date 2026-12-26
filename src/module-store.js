/**
 * Persistent module on/off state for Windows PowerShell Safety Valve.
 *
 * Files in the state directory (default ~/.dsh/powershell-safety-valve/):
 *
 *   modules.json       — flat JSON map of the 14 EXTENDED module ids plus agent controls, e.g.
 *                        { "elevation": false, "encoded-exec": true, ... }.
 *                        ALL extended modules default to false (disabled).
 *                        Editable by BOTH the user's UI buttons AND the model (via normal
 *                        file tools / PowerShell). Only extended modules are read from this
 *                        file; any core keys in it are ignored. Omitted extended keys fall
 *                        back to their default (disabled, or config.modules override).
 *
 *   user-modules.json  — flat JSON map of the 6 MODEL-LOCKED module ids to booleans:
 *                        shutdown-restart, logoff, root-delete, kill-system-process, disk-wipe, self-protect.
 *                        All default to true. This file is protected by self-protection
 *                        (PWSH.VALVE_TAMPER), so the model cannot write it with file tools,
 *                        shell, or run_code. Only the user's buttons on the DSH Plugins page
 *                        (actor === 'user') change it.
 *
 *   state-meta.json    — { "version": 2 } marker recording the v0.4 policy migration so legacy
 *                        v0.3 extended=true defaults are migrated to extended=false once.
 *
 * We do NOT register an agent tool or inject system-prompt text — model-facing tool/prompt
 * overhead for module toggling is 0. The model simply edits modules.json itself.
 *
 * State directory is read with a tiny mtime/size cache so edits take effect on the next tool
 * call without plugin reload. Writes use tmp + rename atomic replacement.
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { MODULES, MODULE_BY_ID, defaultModuleStates } from './modules.js'

const STORE_SCHEMA_VERSION = 3

export function defaultModuleStateDir() {
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
  return path.join(home, 'powershell-safety-valve')
}

const EXT_MODULES = MODULES.filter(m => m.agentCanToggle)
const CORE_MODULES = MODULES.filter(m => !m.agentCanToggle)

function readFlatMapSafe(file) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    // Accept either a flat { "id": bool } map or a legacy { modules: { ... } } wrapper.
    const src = parsed.modules && typeof parsed.modules === 'object' && !Array.isArray(parsed.modules) ? parsed.modules : parsed
    const out = {}
    for (const [k, v] of Object.entries(src)) if (typeof v === 'boolean') out[k] = v
    return out
  } catch {
    return null
  }
}

function statSafe(file) {
  try {
    const st = fs.statSync(file)
    return { mtimeMs: st.mtimeMs, size: st.size }
  } catch {
    return null
  }
}

export function createModuleStore({ dir, defaults, onLog } = {}) {
  const baseDir = dir && String(dir).trim() !== '' ? String(dir) : defaultModuleStateDir()
  // Public alias for the model-editable extended state file; coreFilePath for the user-only one.
  const filePath = path.join(baseDir, 'modules.json')
  const coreFilePath = path.join(baseDir, 'user-modules.json')
  const metaFilePath = path.join(baseDir, 'state-meta.json')

  const initialDefaults = defaultModuleStates(defaults)
  const pickGroup = (map, groupModules) => {
    const out = {}
    for (const m of groupModules) {
      const raw = map && typeof map[m.id] === 'boolean' ? map[m.id] : initialDefaults[m.id]
      out[m.id] = typeof raw === 'boolean' ? raw : m.defaultEnabled !== false
    }
    return out
  }

  let extCurrent = pickGroup(null, EXT_MODULES)
  let coreCurrent = pickGroup(null, CORE_MODULES)
  let extensionsEnabled = EXT_MODULES.some(m => initialDefaults[m.id] === true)
  let syntaxRepairEnabled = true
  let extStat = { mtimeMs: -1, size: -1 }
  let coreStat = { mtimeMs: -1, size: -1 }

  const writeAtomic = (target, obj) => {
    fs.mkdirSync(path.dirname(target), { recursive: true })
    const payload = JSON.stringify(obj, null, 2) + '\n'
    const tmp = `${target}.tmp-${process.pid}`
    fs.writeFileSync(tmp, payload, 'utf8')
    fs.renameSync(tmp, target)
    return statSafe(target) || { mtimeMs: -1, size: -1 }
  }

  const persistExtended = () => { extStat = writeAtomic(filePath, { ...extCurrent, 'extensions-enabled': extensionsEnabled, 'syntax-repair-enabled': syntaxRepairEnabled }) }
  const persistCore = () => { coreStat = writeAtomic(coreFilePath, coreCurrent) }

  const refresh = () => {
    const es = statSafe(filePath)
    if (es !== null) {
      extStat = es
      const map = readFlatMapSafe(filePath)
      if (map !== null) {
        extCurrent = pickGroup(map, EXT_MODULES)
        if (typeof map['extensions-enabled'] === 'boolean') extensionsEnabled = map['extensions-enabled']
        else extensionsEnabled = EXT_MODULES.some(m => extCurrent[m.id] === true)
        if (typeof map['syntax-repair-enabled'] === 'boolean') syntaxRepairEnabled = map['syntax-repair-enabled']
        else syntaxRepairEnabled = true
      }
    }
    const cs = statSafe(coreFilePath)
    if (cs !== null) {
      coreStat = cs
      const map = readFlatMapSafe(coreFilePath)
      if (map !== null) coreCurrent = pickGroup(map, CORE_MODULES)
    }
  }

  // Initialize files. One-time migration from pre-0.4 stores (no state-meta.json version 2):
  // legacy stores persisted default-true extended modules; reset extended modules to their new
  // defaults (disabled) while preserving the user's core-module choices from user-modules.json.
  try {
    const meta = JSON.parse(fs.readFileSync(metaFilePath, 'utf8'))
    var migrated = meta && meta.version === STORE_SCHEMA_VERSION
  } catch {
    var migrated = false
  }
  try {
    const cs = statSafe(coreFilePath)
    const cmap = cs ? readFlatMapSafe(coreFilePath) : null
    if (cmap !== null) coreCurrent = pickGroup(cmap, CORE_MODULES)
    if (migrated) {
      const es = statSafe(filePath)
      const emap = es ? readFlatMapSafe(filePath) : null
      if (emap !== null) extCurrent = pickGroup(emap, EXT_MODULES)
      if (emap !== null) {
        extensionsEnabled = typeof emap['extensions-enabled'] === 'boolean'
          ? emap['extensions-enabled']
          : EXT_MODULES.some(m => extCurrent[m.id] === true)
        syntaxRepairEnabled = emap['syntax-repair-enabled'] !== false
      }
    }
    extStat = writeAtomic(filePath, extCurrent)
    coreStat = writeAtomic(coreFilePath, coreCurrent)
    persistExtended()
    if (!migrated) writeAtomic(metaFilePath, { version: STORE_SCHEMA_VERSION })
  } catch { /* keep in-memory state even if disk unavailable */ }

  const getStates = () => {
    refresh()
    // Core / model-locked modules come exclusively from the user-protected file; never from modules.json.
    const states = { ...extCurrent, ...coreCurrent }
    for (const m of EXT_MODULES) states[m.id] = extensionsEnabled && extCurrent[m.id] !== false
    for (const m of CORE_MODULES) states[m.id] = coreCurrent[m.id] !== false
    return states
  }

  const listModules = () => {
    const states = getStates()
    return MODULES.map(m => ({
      id: m.id,
      title: m.title,
      enTitle: m.enTitle,
      description: m.description,
      group: m.group,
      agentCanToggle: m.agentCanToggle,
      defaultEnabled: m.defaultEnabled !== false,
      ruleIds: [...m.ruleIds],
      enabled: states[m.id] !== false,
    }))
  }

  return {
    get dir() { return baseDir },
    get filePath() { return filePath },
    get coreFilePath() { return coreFilePath },
    refresh,
    getStates,
    isEnabled(id) { return getStates()[id] !== false },
    getControls() {
      refresh()
      return { extensionsEnabled, syntaxRepairEnabled }
    },
    /**
     * The native DSH bundle switch unloads this plugin entirely. When DSH loads the bundle again,
     * treat that as a fresh master-enable transition: restore the six core protections and syntax
     * repair, and start with all extension review modules off. Per-module files are configuration,
     * but they must not carry a previous all-off state across the native master switch.
     */
    resetForPluginActivation() {
      refresh()
      for (const m of CORE_MODULES) coreCurrent[m.id] = true
      for (const m of EXT_MODULES) extCurrent[m.id] = false
      extensionsEnabled = false
      syntaxRepairEnabled = true
      let warning = ''
      try { persistCore(); persistExtended() } catch (error) {
        warning = `内存已恢复默认状态但写文件失败：${error?.message ?? String(error)}`
      }
      try { onLog?.(`plugin activation defaults restored${warning ? ' (' + warning + ')' : ''}`) } catch {}
      return { ok: warning === '', warning: warning || undefined, controls: this.getControls(), modules: listModules() }
    },
    setControl(id, enabled, actor = 'user') {
      refresh()
      if (typeof enabled !== 'boolean') return { ok: false, code: 'invalid-enabled', message: 'enabled 必须是布尔值（true 或 false）。', controls: this.getControls(), modules: listModules() }
      if (id === 'extensions') {
        extensionsEnabled = enabled
        for (const m of EXT_MODULES) extCurrent[m.id] = enabled
      } else if (id === 'syntax-repair') {
        syntaxRepairEnabled = enabled
      } else {
        return { ok: false, code: 'unknown-control', message: `未知控制项：${String(id)}`, controls: this.getControls(), modules: listModules() }
      }
      let warning = ''
      try { persistExtended() } catch (error) { warning = `内存已生效但写文件失败：${error?.message ?? String(error)}` }
      try { onLog?.(`control ${id} ${enabled ? 'enabled' : 'disabled'} by ${actor}${warning ? ' (' + warning + ')' : ''}`) } catch {}
      return { ok: true, id, enabled, controls: this.getControls(), modules: listModules(), warning: warning || undefined, message: `已${enabled ? '启用' : '停用'}${id === 'extensions' ? '全部扩展审查' : 'PowerShell 5.1 命令自动修复'}。` }
    },
    listModules,
    /**
     * @param {string} id module id
     * @param {boolean} enabled desired state
     * @param {'user'|'agent'} actor user (authenticated UI) or agent
     */
    setModule(id, enabled, actor = 'user') {
      refresh()
      const mod = MODULE_BY_ID.get(typeof id === 'string' ? id : '')
      if (!mod) {
        return { ok: false, code: 'unknown-module', message: `未知模块 id：${String(id)}`, modules: listModules() }
      }
      if (typeof enabled !== 'boolean') {
        return { ok: false, code: 'invalid-enabled', moduleId: mod.id, message: 'enabled 必须是布尔值（true 或 false）。', modules: listModules() }
      }
      if (actor !== 'user' && !mod.agentCanToggle) {
        return {
          ok: false,
          code: 'core-module-locked',
          moduleId: mod.id,
          moduleTitle: mod.title,
          message: `「${mod.title}」属于模型不可更改的锁定模块，只能由用户在 DSH 插件页面启停。`,
          modules: listModules(),
        }
      }
      if (mod.agentCanToggle) {
        extCurrent[mod.id] = enabled
        if (enabled) extensionsEnabled = true
      } else {
        coreCurrent[mod.id] = enabled
      }
      let persistWarning = ''
      try { mod.agentCanToggle ? persistExtended() : persistCore() } catch (error) { persistWarning = `内存已生效但写文件失败：${error?.message ?? String(error)}` }
      try { onLog?.(`module ${mod.id} ${enabled ? 'enabled' : 'disabled'} by ${actor}${persistWarning ? ' (' + persistWarning + ')' : ''}`) } catch { /* ignore */ }
      return {
        ok: true,
        moduleId: mod.id,
        moduleTitle: mod.title,
        enabled,
        actor,
        persisted: persistWarning === '',
        warning: persistWarning || undefined,
        message: `已${enabled ? '启用' : '停用'}「${mod.title}」（${mod.id}）。`,
        modules: listModules(),
      }
    },
  }
}
