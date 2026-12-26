/**
 * dsh-windows-powershell-safety-valve — Windows PowerShell 安全阀门 / Windows PowerShell Safety Valve.
 * DeepSeek Harness host plugin.
 *
 * Registers an automatic security gate on the tool execution pipeline:
 *   - `tools/pre-execute` listener (prepended) denies dangerous shell calls before approval/execution.
 *   - `ctx.tools.guard()` adds the same synchronous check as a monotonic guard that no later
 *     policy listener can turn back into an allow.
 *
 * No model opt-in is involved: every `pwsh` (and other reviewed tool) call passes this gate.
 * A third, independent layer (src/self-protect.js) forbids the model from switching the valve off:
 * plugin_manager disable/remove, edits to the valve source or profile manifests, and shell writes
 * into those assets are denied in BOTH modes and are not overridable by model action.
 */
import { readFileSync, statSync } from 'node:fs'
import os from 'node:os'
import { isAbsolute, resolve as resolvePath, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { normalizeConfig, Config } from './src/config.js'
import {
  analyzeCommandText, extractTarget, dangerousVerdict, blockAllVerdict, scanPtcProgram,
  isReviewedTool, verdictInfo, PTC_TOOL,
} from './src/decision.js'
import {
  buildValveTargets, checkPluginManagerCall, checkFileToolCall, scanValveTamperText,
  canonicalForCompare,
} from './src/self-protect.js'
import { createModuleStore } from './src/module-store.js'
import { registerModuleBridge } from './src/ui-bridge.js'
import { repairPowerShell51 } from './src/syntax-repair.js'
import { diagnosePowerShellFailure, prependNoteToResult } from './src/failure-diagnostics.js'

export const name = 'powershell-safety-valve'
export const inject = ['tools']
export { Config }
export { buildValveTargets }

/** Short log prefix, matching src/decision.js PREFIX. */
export const PREFIX = '[powershell-safety-valve]'

/** Maximum characters of partial (not yet submitted) terminal input remembered per session. */
export const TERMINAL_BUFFER_LIMIT = 16384

/**
 * Read a script file as text with BOM-aware decoding.
 * @param {string} absPath
 * @param {number} maxBytes
 */
function readScriptText(absPath, maxBytes) {
  let info
  try { info = statSync(absPath) } catch (error) {
    if (error && (error.code === 'ENOENT' || error.code === 'ENOTDIR')) return { ok: false, reason: 'not-found' }
    return { ok: false, reason: `stat 失败: ${error?.code ?? String(error)}` }
  }
  if (!info.isFile()) return { ok: false, reason: 'not-a-file' }
  if (info.size > maxBytes) return { ok: false, reason: `文件过大 (${info.size} 字节 > ${maxBytes})` }
  let buf
  try { buf = readFileSync(absPath) } catch (error) { return { ok: false, reason: `读取失败: ${error?.code ?? String(error)}` } }
  return { ok: true, text: decodeScriptBuffer(buf), resolvedPath: absPath.toLowerCase() }
}

export function decodeScriptBuffer(buf) {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.toString('utf16le', 2)
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.from(buf.subarray(2))
    for (let i = 0; i + 1 < swapped.length; i += 2) { const t = swapped[i]; swapped[i] = swapped[i + 1]; swapped[i + 1] = t }
    return swapped.toString('utf16le')
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return buf.toString('utf8', 3)
  // Heuristic: BOM-less UTF-16LE has alternating NUL bytes.
  let oddZeros = 0
  for (let i = 1; i < Math.min(buf.length, 256); i += 2) if (buf[i] === 0) oddZeros++
  if (buf.length >= 4 && oddZeros > Math.min(8, buf.length / 8)) return buf.toString('utf16le')
  return buf.toString('utf8')
}

/**
 * @param {any} ctx cordis Context
 * @param {unknown} rawConfig
 */
export function apply(ctx, rawConfig) {
  const config = normalizeConfig(rawConfig)
  const terminalBuffers = new Map()
  const executionContexts = new WeakMap()
  const projectRoot = dirname(fileURLToPath(import.meta.url))
  const valveTargets = buildValveTargets({ projectRoot })
  // Module on/off state shared by UI buttons and file edits; persisted outside profile patches.
  const moduleStore = createModuleStore({
    dir: config.stateDir || undefined,
    defaults: config.modules,
    onLog: (msg) => { try { ctx.logger?.info?.(`${PREFIX} ${msg}`) } catch { /* ignore */ } },
  })
  // DSH's native plugin switch removes this fiber entirely. Each bundle activation is the
  // master-enable edge: restore six core protections + syntax repair, with extensions off.
  const activation = moduleStore.resetForPluginActivation()
  if (!activation.ok) {
    try { ctx.logger?.warn?.(`${PREFIX} activation defaults could not persist: ${activation.warning}`) } catch { /* ignore */ }
  }
  // Model may never edit the core-module state file behind our back to switch off core modules.
  valveTargets.protectedFiles.push({ canon: canonicalForCompare(moduleStore.coreFilePath), shown: moduleStore.coreFilePath })
  // Deliberately NO agent tool registration and NO system-prompt section: zero prompt overhead.

  // HTTP endpoints backing the buttons on the DSH Plugins page (authenticated by DSH webServer).
  registerModuleBridge(ctx, moduleStore, { getMode: () => config.mode })

  const log = (verdict) => {
    if (!config.logDenials) return
    try { ctx.logger?.info?.(`${PREFIX} ${verdict.logText}`) } catch { /* logging must never affect the verdict */ }
  }

  /**
   * Evaluate one tool execution. Total function: never throws.
   * @param {any} exec
   * @returns {import('./src/decision.js').Verdict | null} verdict, or null when allowed
   */
  function evaluate(exec) {
    try {
      const toolName = typeof exec?.name === 'string' ? exec.name : ''
      const args = exec.arguments
      const workdir = resolveWorkdir(exec, ctx)
      const moduleStates = moduleStore.getStates()
      const selfProtectOn = moduleStates['self-protect'] !== false

      // ---- SELF-PROTECTION (module 'self-protect', user-toggleable only) ----
      if (selfProtectOn && toolName === 'plugin_manager') {
        const hit = checkPluginManagerCall(args)
        if (hit) return dangerousVerdict(toolName, [hit], JSON.stringify(args), config.mode)
        return null
      }
      if (selfProtectOn && (toolName === 'write' || toolName === 'edit' || toolName === 'apply_patch' || toolName === 'str_replace_editor')) {
        const hit = checkFileToolCall(toolName, args, valveTargets, workdir)
        if (hit) return dangerousVerdict(toolName, [hit], JSON.stringify(args), config.mode)
        return null
      }

      if (!isReviewedTool(toolName)) return null

      // ---- block-all mode: every reviewed call is denied with feedback ----
      if (config.mode === 'block-all') {
        const target = describeTarget(toolName, args)
        return blockAllVerdict(toolName, target)
      }

      // ---- dangerous-only mode ----
      if (toolName === 'bash') {
        // bash is out of scope for the general PowerShell rules, but NOT for self-protection:
        // deleting / overwriting the valve or uninstalling it is denied even from bash.
        const extracted = extractTarget(toolName, args)
        if (selfProtectOn && extracted.kind === 'command' && typeof extracted.text === 'string') {
          const hit = scanValveTamperText(extracted.text, valveTargets, workdir)
          if (hit) return dangerousVerdict(toolName, [hit], extracted.text, config.mode)
        }
        return null
      }

      if (toolName === 'pwsh') {
        const extracted = extractTarget(toolName, args)
        if (extracted.kind !== 'command' || typeof extracted.text !== 'string') {
          return dangerousVerdict(toolName, [{
            ruleId: 'PWSH.UNPARSEABLE', severity: 'high', category: 'unverified', title: '命令参数缺失或类型异常',
            description: '', evidence: `pwsh 调用的 command 不是字符串（实际类型 ${typeof extracted.text}）`, line: null,
          }])
        }
        const findings = analyzeCommandText(extracted.text, {
          readScript: (rawPath) => resolveAndReadScript(rawPath, workdir, config),
          maxInputChars: config.maxInputChars,
          maxAnalysisDepth: config.maxAnalysisDepth,
          protectedTargets: selfProtectOn ? valveTargets : null,
          workdir,
          moduleStates,
        })
        if (findings.length === 0) return null
        return dangerousVerdict(toolName, findings, extracted.text)
      }

      if (toolName === 'terminal_send') {
        const a = args !== null && typeof args === 'object' ? args : {}
        const sessionId = typeof a.sessionId === 'string' ? a.sessionId : ''
        const text = typeof a.text === 'string' ? a.text : ''
        const submit = a.submit !== false
        if (sessionId === '' || typeof a.text !== 'string') return null
        let buffer = terminalBuffers.get(sessionId) ?? ''
        buffer = (buffer + text).slice(-TERMINAL_BUFFER_LIMIT)
        const executes = submit || /[\r\n]/.test(text)
        if (!executes) {
          terminalBuffers.set(sessionId, buffer)
          return null
        }
        // Review the committed line(s); control characters other than newline are stripped for analysis.
        const committed = buffer.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '')
        terminalBuffers.delete(sessionId)
        const workdir = resolveWorkdir(exec, ctx)
        const findings = analyzeCommandText(committed, {
          readScript: (rawPath) => resolveAndReadScript(rawPath, workdir, config),
          maxInputChars: config.maxInputChars,
          maxAnalysisDepth: config.maxAnalysisDepth,
          protectedTargets: selfProtectOn ? valveTargets : null,
          workdir,
          moduleStates,
        })
        if (findings.length === 0) return null
        return dangerousVerdict(toolName, findings, committed)
      }

      if (toolName === 'terminal_open') return null // opening a shell runs no command

      if (toolName === PTC_TOOL) {
        const extracted = extractTarget(toolName, args)
        if (extracted.kind !== 'ptc' || typeof extracted.text !== 'string') return null
        const findings = scanPtcProgram(extracted.text, {
          protectedTargets: valveTargets,
          workdir,
          moduleStates,
          includeValveTamper: selfProtectOn,
        })
        if (findings.length === 0) return null
        return dangerousVerdict(toolName, findings, extracted.text)
      }

      return null
    } catch (error) {
      // Fail closed: an internal analyzer failure must never let a call through.
      return dangerousVerdict(typeof exec?.name === 'string' ? exec.name : 'tool', [{
        ruleId: 'PWSH.UNPARSEABLE', severity: 'high', category: 'unverified', title: '静态分析内部错误',
        description: '', evidence: `powershell-safety-valve internal error: ${error?.message ?? String(error)}`, line: null,
      }])
    }
  }

  /** Convert a verdict into a pre-execute deny decision, logging once. */
  function denyDecision(verdict) {
    log(verdict)
    return { kind: 'deny', reason: verdict.modelText, info: verdictInfo(verdict) }
  }

  ctx.effect(function* () {
    // 1) Early, prepended pre-execute hook: denies before any approval prompt or tool body.
    const stopPre = ctx.on('tools/pre-execute', async (exec, next) => {
      if (exec?.name === 'pwsh' && exec.arguments && typeof exec.arguments.command === 'string') {
        const originalCommand = exec.arguments.command
        let repairNotes = []
        try {
          const repaired = moduleStore.getControls().syntaxRepairEnabled
            ? repairPowerShell51(originalCommand)
            : { command: originalCommand, changes: [] }
          if (repaired.changes.length > 0 && repaired.command !== originalCommand) {
            exec.arguments = { ...exec.arguments, command: repaired.command }
            repairNotes = repaired.changes
          }
        } catch (error) { try { ctx.logger?.warn?.(PREFIX + ' syntax repair skipped: ' + String(error)) } catch {} }
        executionContexts.set(exec, {
          originalCommand,
          effectiveCommand: exec.arguments.command,
          repairNotes,
        })
      }
      let verdict = null
      try { verdict = evaluate(exec) } catch (error) { verdict = dangerousVerdict(exec?.name ?? 'tool', [{ ruleId: 'PWSH.UNPARSEABLE', severity: 'high', category: 'unverified', title: '静态分析内部错误', description: '', evidence: String(error), line: null }]) }
      if (verdict !== null) return denyDecision(verdict)
      return next()
    }, { prepend: true })
    yield stopPre

    // Return repair notes and failure-time diagnostics alongside the SAME tool result,
    // without another model turn. Native non-zero exits stay non-zero: DSH reports them
    // as a normal result whose text ends in `[exit code: N]`, and we only prepend notes.
    const stopPost = ctx.on('tools/post-execute', (exec, result, next) => {
      const context = executionContexts.get(exec)
      if (!context) return next()
      executionContexts.delete(exec)
      let hints = []
      try {
        hints = diagnosePowerShellFailure({ command: context.effectiveCommand, result })
      } catch (error) {
        try { ctx.logger?.warn?.(PREFIX + ' failure diagnostics skipped: ' + String(error)) } catch {}
      }
      if (context.repairNotes.length === 0 && hints.length === 0) return next()
      const lines = []
      if (context.repairNotes.length > 0) lines.push('[PowerShell 5.1 自动修复] ' + context.repairNotes.join('；'))
      if (hints.length > 0) {
        lines.push('[PowerShell 5.1 诊断提示] 检测到 PowerShell 5.1 不兼容写法，建议如下（原始输出和退出码保持不变）：')
        for (const hint of hints) lines.push('- ' + hint)
      }
      const decision = prependNoteToResult(result, lines.join('\n') + '\n')
      return decision ?? next()
    }, { prepend: true })
    yield stopPost

    // 2) Monotonic guard: final authority just before dispatch, cannot be overridden by listeners.
    //    Stateless tools only: terminal_send accumulates a per-session buffer in the pre-execute hook and
    //    must not be evaluated twice for one call.
    const stopGuard = ctx.tools.guard((exec) => {
      const toolName = typeof exec?.name === 'string' ? exec.name : ''
      if (toolName === 'terminal_send' || toolName === 'terminal_open') return undefined
      let verdict = null
      try { verdict = evaluate(exec) } catch (error) { verdict = dangerousVerdict(toolName || 'tool', [{ ruleId: 'PWSH.UNPARSEABLE', severity: 'high', category: 'unverified', title: '静态分析内部错误', description: '', evidence: String(error), line: null }]) }
      if (verdict === null) return undefined
      log(verdict)
      return { reason: verdict.modelText, info: verdictInfo(verdict) }
    })
    yield stopGuard

    yield () => { terminalBuffers.clear() }
  }, 'powershell-safety-valve lifecycle')

  try {
    ctx.logger?.info?.(`${PREFIX} active: mode=${config.mode}, guard installed on tools pipeline; self-protection active`)
  } catch { /* ignore */ }
}

/**
 * Resolve the working directory for relative script paths.
 * @param {any} exec
 * @param {any} ctx
 */
export function resolveWorkdir(exec, ctx) {
  const a = exec?.arguments
  if (a !== null && typeof a === 'object' && typeof a.workdir === 'string' && a.workdir.trim() !== '') {
    const wd = a.workdir
    if (isAbsolute(wd)) return wd
    // relative workdir is resolved against the session directory below
    const base = sessionDir(exec, ctx)
    return base ? resolvePath(base, wd) : undefined
  }
  return sessionDir(exec, ctx)
}

function sessionDir(exec, ctx) {
  try {
    const agent = exec?.agent
    if (agent !== undefined) {
      const wd = ctx.get?.('workingDirectory')
      if (wd && typeof wd.get === 'function') {
        const dir = wd.get(agent.session)
        if (typeof dir === 'string' && dir !== '') return dir
      }
      const cwd = agent.session?.header?.cwd
      if (typeof cwd === 'string' && cwd !== '') return cwd
    }
  } catch { /* fall through */ }
  return typeof process.cwd === 'function' ? process.cwd() : undefined
}

/**
 * @param {string} rawPath
 * @param {string|undefined} workdir
 * @param {ReturnType<typeof normalizeConfig>} config
 */
function resolveAndReadScript(rawPath, workdir, config) {
  let p = String(rawPath).trim().replace(/^["']|["']$/g, '')
  if (p === '') return { ok: false, reason: '空路径' }
  // Resolve common well-known macros statically where unambiguous; unknown variables stay unverified.
  p = p
    .replace(/\$(?:\{env:USERPROFILE\}|env:USERPROFILE)/gi, os.homedir())
    .replace(/\$(?:\{env:LOCALAPPDATA\}|env:LOCALAPPDATA)/gi, process.env.LOCALAPPDATA || resolvePath(os.homedir(), 'AppData', 'Local'))
    .replace(/\$(?:\{env:APPDATA\}|env:APPDATA)/gi, process.env.APPDATA || resolvePath(os.homedir(), 'AppData', 'Roaming'))
    .replace(/\$(?:\{env:TEMP\}|env:TEMP|\{env:TMP\}|env:TMP)/gi, os.tmpdir())
    .replace(/\$PSScriptRoot\b/gi, workdir || '')
    .replace(/\$PWD\b/gi, workdir || '')
  if (/\$env:|\$\{env:|%[a-z_]+%|^\$|^~[\\/]?/i.test(p)) return { ok: false, reason: '路径含环境变量或宏，无法解析' }
  const abs = isAbsolute(p) ? resolvePath(p) : (workdir ? resolvePath(workdir, p) : null)
  if (abs === null) return { ok: false, reason: '缺少工作目录，无法解析相对路径' }
  return readScriptText(abs, config.maxScriptBytes)
}

function describeTarget(toolName, args) {
  const a = args !== null && typeof args === 'object' ? args : {}
  const text = a.command ?? a.text ?? a.code ?? ''
  const desc = typeof text === 'string' ? text.replace(/\s+/g, ' ').trim() : ''
  return desc.length > 120 ? `${desc.slice(0, 117)}…` : desc || '(no text)'
}
