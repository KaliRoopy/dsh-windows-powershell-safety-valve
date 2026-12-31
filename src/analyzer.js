/**
 * Static PowerShell safety analyzer.
 *
 * Pure, synchronous, side-effect free (except for the optional `readScript` callback supplied
 * by the caller to inspect referenced .ps1 files). Never executes or evaluates any input.
 */
import { tokenize } from './lexer.js'
import path from 'node:path'
import {
  PS_ALIASES, CRITICAL_PROCESSES, SYSTEM_SERVICE_PROCESSES, CRITICAL_PIDS,
  CRITICAL_SERVICES, KEYWORDS,
} from './constants.js'
import { ruleMeta } from './rules.js'
import { isRuleEnabled } from './modules.js'
import { classifyPath, normalizePath, expandMacros, isProtectedForAcl } from './paths.js'
import {
  VALVE_TAMPER_RULE, matchProtectedPath, mentionsValveName, protectedPathMentioned,
  matchSharedManifest, checkShellManifestWrite,
  scanPtcForValveTamper, valveFinding, checkScriptTextForValveTamper, canonicalForCompare,
} from './self-protect.js'

/* ------------------------------------------------------------------ */
/* Findings                                                            */
/* ------------------------------------------------------------------ */

function pushChecked(state, finding) {
  if (!finding || !isRuleEnabled(state?.moduleStates, finding.ruleId)) return
  state.findings.push(finding)
}

function makeFinding(state, ruleId, cmd, evidence) {
  if (!isRuleEnabled(state.moduleStates, ruleId)) return
  const meta = ruleMeta(ruleId)
  const text = (evidence ?? cmd?.raw ?? '').replace(/\s+/g, ' ').trim()
  state.findings.push({
    ruleId,
    severity: meta.severity,
    category: meta.category,
    title: meta.title,
    description: meta.description,
    evidence: text.length > 200 ? `${text.slice(0, 197)}…` : text,
    line: cmd?.line ?? null,
  })
}

/* ------------------------------------------------------------------ */
/* Token helpers                                                       */
/* ------------------------------------------------------------------ */

const OPENERS = new Map([['(', ')'], ['$(', ')'], ['@(', ')'], ['{', '}']])

function isOpenerToken(t) { return t.type === 'op' && OPENERS.has(t.value) }
function isOp(t, v) { return t.type === 'op' && t.value === v }
function isNested(it) { return it !== null && typeof it === 'object' && it.nested === true }

function itemText(it) {
  if (it === undefined || it === null) return ''
  if (it.inline !== undefined) return it.inline
  if (isNested(it)) return it.raw
  if (it.type === 'string') return it.value
  if (it.type === 'param') return it.text
  return it.value ?? it.text ?? ''
}

function itemRaw(it) {
  if (it === undefined || it === null) return ''
  if (it.inline !== undefined) return it.inline
  if (isNested(it)) return it.raw
  return it.text ?? ''
}

function itemsRaw(items, ctx) {
  if (!items || items.length === 0) return ''
  return ctx.src.slice(items[0].start, items[items.length - 1].end)
}

function lineOfToken(t) { return t.line }

/* ------------------------------------------------------------------ */
/* Command collection                                                  */
/* ------------------------------------------------------------------ */

function findClosing(tokens, openIndex) {
  const open = tokens[openIndex].value
  const close = OPENERS.get(open)
  let depth = 0
  for (let i = openIndex; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type !== 'op') continue
    if (OPENERS.has(t.value)) depth++
    else if (t.value === close) {
      depth--
      if (depth === 0) return i
    }
  }
  return tokens.length
}

const STAGE_BOUNDARIES = new Set([';', '&&', '||'])

/**
 * Recursively collect command invocations from a token slice.
 * @param {any[]} tokens
 * @param {any} ctx analysis context { src, state, depth, upstreamSink }
 */
function collectCommands(tokens, ctx) {
  const out = []
  const { src } = ctx
  const n = tokens.length
  if (n === 0) return out

  let items = [] // current stage top-level items
  const stages = []
  let pipelinePriorRaw = ''
  let stmtStart = tokens[0]
  let pendingStageStart = null

  const finishStage = () => {
    if (items.length === 0) return
    const raw = itemsRaw(items, ctx)
    stages.push({ items, upstream: pipelinePriorRaw, start: items[0].start, end: items[items.length - 1].end })
    pipelinePriorRaw = pipelinePriorRaw === '' ? raw : pipelinePriorRaw + ' ' + raw
    items = []
  }

  let i = 0
  while (i < n) {
    const t = tokens[i]
    if (isOpenerToken(t)) {
      const close = findClosing(tokens, i)
      const inner = tokens.slice(i + 1, Math.min(close, n))
      // nested commands receive pipeline upstream seen so far plus the partial current stage
      const partial = items.length ? itemsRaw(items, ctx) : ''
      const nestedCtx = {
        ...ctx,
        depth: ctx.depth + 1,
        upstreamSink: null,
      }
      // `foreach ($x in <expr>)` is a loop-variable binding, not a command whose head is $x.
      // Parse only <expr> after `in` so paths inside the collection are never treated as argv of $x.
      const prevItem = items.length ? items[items.length - 1] : null
      const prevKeyword = prevItem && !isNested(prevItem) ? String(prevItem.value ?? prevItem.text ?? '').toLowerCase() : ''
      const isForeachHeader = t.value === '(' && prevKeyword === 'foreach'
      const isConditionHeader = t.value === '(' && ['if', 'elseif', 'while', 'switch'].includes(prevKeyword)
      let innerForCommands = inner
      if (isForeachHeader) {
        const inIdx = inner.findIndex(x => !isNested(x) && x.type === 'word' && String(x.value).toLowerCase() === 'in')
        innerForCommands = inIdx >= 0 ? inner.slice(inIdx + 1) : []
      }
      // Both `if (...)` conditions and `foreach ($x in <collection>)` headers are expressions:
      // a bare string literal there is data (a command name or path), never an invocation.
      const nestedCommands = collectCommands(innerForCommands, (isConditionHeader || isForeachHeader) ? { ...nestedCtx, expressionOnly: true } : nestedCtx)
      const nestedUpstreamBase = `${pipelinePriorRaw}${pipelinePriorRaw && partial ? ' ' : ''}${partial}`
      for (const nc of nestedCommands) {
        nc.upstream = (nestedUpstreamBase ? nestedUpstreamBase + ' ' : '') + nc.upstream
        nc.depth = ctx.depth + 1
      }
      const ref = {
        nested: true,
        raw: src.slice(t.start, close < n ? tokens[close].end : tokens[n - 1].end),
        start: t.start,
        end: close < n ? tokens[close].end : tokens[n - 1].end,
        opener: t.value,
        line: t.line,
      }
      items.push(ref)
      for (const nc of nestedCommands) out.push(nc)
      i = close + 1
      continue
    }
    if (isOp(t, '|')) {
      finishStage()
      i++
      continue
    }
    if (t.type === 'newline') {
      finishStage()
      pipelinePriorRaw = ''
      i++
      continue
    }
    if (t.type === 'op' && STAGE_BOUNDARIES.has(t.value)) {
      finishStage()
      pipelinePriorRaw = ''
      i++
      continue
    }
    if (items.length === 0) pendingStageStart = t
    items.push(t)
    i++
  }
  finishStage()
  void stmtStart; void pendingStageStart

  for (const stage of stages) {
    const cmds = extractStageCommands(stage, ctx)
    for (const c of cmds) out.push(c)
  }
  return out
}

function isVar(it) { return !isNested(it) && it !== null && it.type === 'var' }
function isOpItem(it, v) { return !isNested(it) && it !== null && it.type === 'op' && it.value === v }

function extractStageCommands(stage, ctx) {
  const out = []
  const items = stage.items
  let i = 0
  const { state } = ctx

  // Assignment: $x = <rhs>  (possibly chained)
  let assignedRhs = false
  if (items.length >= 2 && isVar(items[0]) && (isOpItem(items[1], '=') || isOpItem(items[1], '+='))) {
    const target = items[0].value
    const rhs = items.slice(2)
    recordAssignment(target, rhs, ctx)
    i = 2
    assignedRhs = true
  }
  // POSIX shell assignment without `$`: `DEST=/; rm -rf "$DEST"`, `X='C:\Windows'; rm -rf $X`.
  // Record the constant and keep analyzing whatever follows on the same stage.
  if (state.language === 'bash' && !assignedRhs && items.length >= 3 && items[0].type === 'word' && !items[0].hasVar && isOpItem(items[1], '=')) {
    const first = String(items[0].text ?? '').toLowerCase()
    if (/^[a-z_][a-z0-9_]*$/.test(first)) {
      const rhs = items.slice(2)
      // Only a simple single-value RHS is tracked (no operators inside).
      if (rhs.length >= 1 && rhs.every(it => !isNested(it) && (it.type === 'string' || it.type === 'word' || it.type === 'number' || (it.type === 'op' && it.value === '\\')))) {
        const vals = rhs.filter(it => it.type !== 'op').map(it => it.type === 'string' ? it.value : (it.text ?? it.value ?? ''))
        if (vals.length > 0) ctx.state.constants.set('$' + first, vals.join(''))
      }
      i = 2
    }
  }
  if (i >= items.length) return out

  // Leading unary call operator or dot-sourcing
  let viaCallOperator = false
  let dotSource = false
  while (i < items.length) {
    const it = items[i]
    if (isOpItem(it, '&')) { viaCallOperator = true; i++; continue }
    // The lexer emits a standalone dot as a word token; treat it as the dot-source operator here.
    if (isOpItem(it, '.') || (!isNested(it) && it.type === 'word' && it.text === '.')) { dotSource = true; i++; continue }
    if (isOpItem(it, ',')) { i++; continue }
    break
  }
  if (i >= items.length) return out
  // Inside a control-flow condition `($p -eq '...')`, a leading bare variable is compared data,
  // never an executed command (command execution via a variable requires the `&` call operator).
  if (ctx.expressionOnly && !viaCallOperator && isVar(items[i])) return out
  let headItem = items[i]
  // A parenthesized/expression command head (`& ('Restart-' + 'Computer')`) is evaluated
  // by evaluateCommand via constant folding; nested commands inside it were already collected.
  if (headItem.nested) {
    // fall through to emit the outer command for expression-head evaluation
  }
  if (headItem.type === 'param') return out
  if (isOpItem(headItem, '+') || isOpItem(headItem, '-')) return out
  if (headItem.type === 'op') return out

  const headTextLower = itemText(headItem).toLowerCase()
  if (headItem.type === 'word' && KEYWORDS.has(headTextLower) && !viaCallOperator) return out

  // Assignment RHS string literal ($s = 'a => b') is data, never a command to execute here.
  if (assignedRhs && headItem.type === 'string') return out
  // Expression contexts (if/while/switch conditions, foreach collection headers): a string literal
  // is data. Real commands nested inside parentheses were already collected and evaluated separately.
  if (ctx.expressionOnly && headItem.type === 'string') return out

  // String head containing whitespace or statement chars (invoked via & / bare string) → nested command text.
  // A quoted absolute executable path with spaces (`& 'C:\Program Files\...\node.exe' -e ...`) is a
  // single command head, not a command string; keep its arguments so interpreter checks can see them.
  const headTextTrimmed = headTextLower.trim()
  const quotedExecutablePath = /^(?:[a-z]:[\\/]|\\\\|\.{1,2}[\\/])/i.test(headTextTrimmed) && /\.(?:exe|com)$/i.test(headTextTrimmed)
  if (headItem.type === 'string' && /[\s;|&]/.test(headTextTrimmed) && !quotedExecutablePath) {
    analyzeNestedSource(headTextLower, ctx.state, `& '...'`)
    return out
  }

  const args = items.slice(i + 1)
  const raw = ctx.src.slice(items[0].start, items[items.length - 1].end)
  out.push({
    headItem,
    headRaw: itemText(headItem),
    args,
    raw,
    line: lineOfToken(headItem),
    upstream: stage.upstream,
    viaCallOperator,
    dotSource,
    ctx,
    state,
    depth: ctx.depth,
    assignmentTarget: null,
  })
  return out
}

function recordAssignment(name, rhs, ctx) {
  const { state } = ctx
  const rawRhs = itemsRaw(rhs, ctx)
  const lower = rawRhs.toLowerCase()
  // Evaluate pure string expressions BEFORE mutating constants, so `$c = $c + ''` and
  // `$d = $c.Trim()` can use the previous value of the variable being assigned.
  const resolvedExpr = resolveConstantExpression(rawRhs, state)
  state.objects?.delete(name)
  // Constant propagation for simple single literal / bare word values.
  if (rhs.length === 1) {
    const it = rhs[0]
    if (!isNested(it) && (it.type === 'string' || it.type === 'word' || it.type === 'number')) {
      const value = it.type === 'string' ? it.value : (it.text ?? it.value)
      if (it.type === 'string') state.constants.set(name, (typeof resolvedExpr === 'string' && resolvedExpr !== '') ? resolvedExpr : value)
      else if (it.type === 'word' && !it.hasVar) state.constants.set(name, value)
      else if (it.type === 'number') state.constants.set(name, value)
      else state.constants.delete(name)
    } else if (isVar(it) && state.constants.has(it.value)) {
      state.constants.set(name, state.constants.get(it.value))
    } else {
      state.constants.delete(name)
    }
  } else {
    state.constants.delete(name)
  }
  if (!state.constants.has(name) && typeof resolvedExpr === 'string' && resolvedExpr !== '') {
    state.constants.set(name, resolvedExpr)
  }
  // Taint: remote-download sources or variables already tainted.
  const downloadRe = /downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|\birm\b|\bcurl\b|\bwget\b|webclient|start-bitstransfer|bitsadmin|http:\/\/|https:\/\//i
  let taint = downloadRe.test(lower) ? 'download' : null
  if (!taint) {
    for (const key of state.tainted.keys()) {
      if (new RegExp(`(?<![a-z0-9_])${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9_])`).test(lower)) { taint = state.tainted.get(key); break }
    }
  }
  if (taint) state.tainted.set(name, taint)
  else state.tainted.delete(name)
  recordDerivedAssignment(name, rhs, ctx)
}

/**
 * Track simple, statically-known results of common read-only cmdlets so later
 * references can be resolved without executing anything:
 *   $fn = Get-Command Restart-Computer   → constant command name
 *   $d  = Get-Item 'C:\'                 → filesystem item path
 *   $p  = Get-Process -Id 4              → process provenance (ids / names)
 * Only literal or already-tracked arguments are recorded; unknown shapes are ignored.
 */
function recordDerivedAssignment(name, rhs, ctx) {
  const { state } = ctx
  const raw = stripOuterParens(itemsRaw(rhs, ctx).trim())
  if (raw === '') return
  let tokens
  try { tokens = tokenize(raw) } catch { return }
  const list = tokens.filter(t => t.type !== 'newline')
  if (list.length === 0 || list[0].type !== 'word') return
  const cmdName = String(list[0].value ?? list[0].text ?? '').toLowerCase()
  const args = list.slice(1)
  const firstValue = () => {
    for (const t of args) {
      if (t.type === 'param' || t.type === 'op') continue
      const v = resolveText(t, state)
      if (typeof v === 'string' && v.trim() !== '') return v.trim()
    }
    return null
  }
  if (cmdName === 'get-command' || cmdName === 'gcm') {
    const argText = raw.replace(/^\s*(?:get-command|gcm)\b/i, '').trim().replace(/^-Name\s+/i, '').trim()
    const target = resolveConstantExpression(argText, state) ?? firstValue()
    if (target) state.constants.set(name, target)
    return
  }
  if (cmdName === 'get-item' || cmdName === 'gi' || cmdName === 'get-childitem' || cmdName === 'gci') {
    const argText = raw.replace(/^\s*(?:get-item|gi|get-childitem|gci)\b/i, '').trim().replace(/^-(?:LiteralPath|Path)\s+/i, '').trim()
    const target = resolveConstantExpression(argText, state) ?? firstValue()
    if (target) state.objects.set(name, { kind: 'fsitem', path: target })
    return
  }
  if (/^\[(?:system\.)?io\.(?:directoryinfo|fileinfo)\]::new$/i.test(cmdName)) {
    const target = firstValue()
    if (target) state.objects.set(name, { kind: 'fsitem', path: target })
    return
  }
  if (cmdName === 'get-ciminstance' || cmdName === 'gcim' || cmdName === 'get-wmiobject' || cmdName === 'gwmi') {
    if (/win32_operating\s*system/i.test(raw)) {
      state.objects.set(name, { kind: 'wmi-os' })
      return
    }
  }
  if (cmdName === 'get-process' || cmdName === 'gps' || cmdName === 'ps') {
    const ids = []
    const names = []
    for (let i = 0; i < args.length; i++) {
      const t = args[i]
      if (t.type === 'param') {
        const p = String(t.paramName ?? (t.text ?? '').replace(/^-+/, '')).toLowerCase()
        const nx = args[i + 1]
        if (nx && (p === 'id' || p === 'pid')) {
          const v = resolveText(nx, state) ?? itemText(nx)
          ids.push(...String(v).split(',').map(s => s.trim()).filter(Boolean))
          i++
          continue
        }
        if (nx && (p === 'name' || p === 'processname')) {
          const v = resolveText(nx, state) ?? itemText(nx)
          names.push(...String(v).split(',').map(s => s.trim()).filter(Boolean))
          i++
          continue
        }
        continue
      }
      if (t.type === 'op' && t.value === ',') continue
      if (t.type === 'number') { ids.push(String(t.text ?? t.value)); continue }
      if (t.type === 'string' || t.type === 'word') {
        const v = resolveText(t, state)
        if (typeof v === 'string' && v.trim() !== '') names.push(v.trim())
      }
    }
    state.objects.set(name, { kind: 'process', ids, names, all: ids.length === 0 && names.length === 0 })
    return
  }
  if ((cmdName === 'get-ciminstance' || cmdName === 'gcim' || cmdName === 'get-wmiobject' || cmdName === 'gwmi') && /win32_process/i.test(raw)) {
    const m = /processid\s*=\s*['"]?(\d+)/i.exec(raw)
    if (m) state.objects.set(name, { kind: 'process', ids: [m[1]], names: [] })
  }
}

/** Record `Set-Alias` / `New-Alias` definitions for later command-head resolution. */
function recordAliasDefinition(cmd, state) {
  const parsed = scanArgs(cmd.args, [
    { name: 'name', test: p => p === 'name', kind: 'one' },
    { name: 'value', test: p => p === 'value', kind: 'one' },
  ])
  const nameParam = parsed.values.get('name')?.[0]
  const valueParam = parsed.values.get('value')?.[0]
  const nameItem = nameParam ?? parsed.pos[0]
  const valueItem = valueParam ?? (nameParam ? parsed.pos[0] : parsed.pos[1])
  if (!nameItem || !valueItem) return
  const name = (resolveText(nameItem, state) ?? itemText(nameItem)).trim().toLowerCase().replace(/^[-$]+/, '')
  const value = (resolveText(valueItem, state) ?? itemText(valueItem)).trim()
  if (name !== '' && value !== '') state.aliases.set(name, value)
}

/** Record `Set-Variable -Name c -Value <expr>` / `New-Variable` into constant tracking. */
function recordVariableDefinition(cmd, state) {
  const parsed = scanArgs(cmd.args, [
    { name: 'name', test: p => p === 'name', kind: 'one' },
    { name: 'value', test: p => p === 'value', kind: 'one' },
  ])
  const nameParam = parsed.values.get('name')?.[0]
  const valueParam = parsed.values.get('value')?.[0]
  const nameItem = nameParam ?? parsed.pos[0]
  const valueItem = valueParam ?? (nameParam ? parsed.pos[0] : parsed.pos[1])
  if (!nameItem || !valueItem) return
  const rawName = (resolveText(nameItem, state) ?? itemText(nameItem)).trim().replace(/^\$+/, '')
  if (rawName === '') return
  const name = '$' + rawName.toLowerCase()
  const value = resolveText(valueItem, state)
  state.objects?.delete(name)
  if (typeof value === 'string') state.constants.set(name, value)
  else state.constants.delete(name)
}

/* ------------------------------------------------------------------ */
/* Argument scanning                                                   */
/* ------------------------------------------------------------------ */

/**
 * @param {any[]} args
 * @param {Array<{name: string, test: (p: string) => boolean, kind: 'flag'|'one'|'many'}>} defs
 * @param {{ cmdStyle?: boolean }} [opts]
 */
function scanArgs(args, defs, opts = {}) {
  const out = { flags: new Set(), values: new Map(), pos: [] }
  let i = 0
  while (i < args.length) {
    const it = args[i]
    if (isNested(it)) { out.pos.push(it); i++; continue }
    if (it.type === 'op') { i++; continue }
    if (opts.cmdStyle && it.type !== 'param' && /^\/[a-z?][a-z0-9:?.-]*$/i.test(itemRaw(it).trim())) {
      out.flags.add(itemRaw(it).trim().toLowerCase())
      i++
      continue
    }
    if (it.type === 'param') {
      const p = it.paramName
      const def = defs.find(d => d.test(p))
      if (def === undefined) {
        if (p.startsWith('confirm') || p === 'whatif' || p === 'verbose' || p === 'debug') out.flags.add(`-${p}`)
        i++
        continue
      }
      out.flags.add(def.name)
      if (def.kind === 'flag') { i++; continue }
      const vals = []
      if (it.paramInlineValue !== undefined && it.paramInlineValue !== '') vals.push({ inline: it.paramInlineValue })
      i++
      while (i < args.length) {
        const nx = args[i]
        if (!isNested(nx) && nx.type === 'param') break
        if (!isNested(nx) && nx.type === 'op') {
          if (nx.value === ',') { i++; continue }
          break
        }
        vals.push(nx)
        i++
        if (def.kind === 'one') {
          if (i < args.length && !isNested(args[i]) && args[i].type === 'op' && args[i].value === ',') { i++; continue }
          break
        }
      }
      out.values.set(def.name, (out.values.get(def.name) ?? []).concat(vals))
      continue
    }
    out.pos.push(it)
    i++
  }
  return out
}

/** Collect searchable lower-case text of all args (raw). */
function argsLower(cmd) { return cmd.args.map(itemRaw).join(' ').toLowerCase() }

function hasFlag(parsed, name) { return parsed.flags.has(name) }

/* ------------------------------------------------------------------ */
/* Entry points                                                        */
/* ------------------------------------------------------------------ */

const DEFAULT_LIMITS = { maxInputChars: 262144, maxAnalysisDepth: 12 }

/**
 * @typedef {Object} AnalysisState
 * @property {any[]} findings
 * @property {Map<string,string>} constants
 * @property {Map<string,string>} tainted
 * @property {number} depth
 * @property {number} maxDepth
 * @property {number} maxInputChars
 * @property {(path: string) => {ok: boolean, text?: string, reason?: string}} [readScript]
 * @property {'pwsh'|'bash'} language
 */

export function createState(options = {}) {
  return {
    findings: [],
    constants: new Map(),
    scriptWrites: options.scriptWrites ?? new Map(),
    tainted: new Map(),
    objects: new Map(),
    aliases: new Map(),
    depth: 0,
    maxDepth: options.maxAnalysisDepth ?? DEFAULT_LIMITS.maxAnalysisDepth,
    maxInputChars: options.maxInputChars ?? DEFAULT_LIMITS.maxInputChars,
    readScript: options.readScript,
    language: options.language ?? 'pwsh',
    fileStack: options.fileStack ?? [],
    protectedTargets: options.protectedTargets ?? null,
    workdir: options.workdir,
    cdWorkdir: undefined,
    valveInProtectedDir: false,
    moduleStates: options.moduleStates ?? null,
  }
}

/**
 * Analyze one PowerShell (or bash-ish) command text.
 * @param {string} source
 * @param {AnalysisState} state
 * @returns {AnalysisState}
 */
export function analyzeSource(source, state) {
  if (typeof source !== 'string' || source.trim().length === 0) return state
  if (source.length > state.maxInputChars) {
    pushChecked(state, findingObject('PWSH.INPUT_TOO_LARGE', null, `输入长度 ${source.length} 超过静态审查上限 ${state.maxInputChars}`))
    return state
  }
  let tokens
  try {
    tokens = tokenize(source)
  } catch (error) {
    pushChecked(state, findingObject('PWSH.UNPARSEABLE', null, `词法分析失败: ${String(error)}`))
    return state
  }
  const ctx = { src: source, state, depth: state.depth }
  rawSourceRules(source, state)
  const commands = collectCommands(tokens, ctx)
  for (const cmd of commands) {
    try {
      evaluateCommand(cmd, state)
    } catch (error) {
      pushChecked(state, findingObject('PWSH.UNPARSEABLE', null, `规则求值异常: ${String(error)}`))
    }
  }
  // Object-method scans run after command evaluation so tracked constants/objects are available
  // (e.g. `$m = 'Win32Shutdown'; $os.$m(6)`).
  scanMethodCalls(tokens, state, source)
  scanDeleteMethodCalls(tokens, state, source)
  return state
}

function findingObject(ruleId, cmd, evidence) {
  const meta = ruleMeta(ruleId)
  const text = (evidence ?? cmd?.raw ?? '').replace(/\s+/g, ' ').trim()
  return {
    ruleId, severity: meta.severity, category: meta.category, title: meta.title,
    description: meta.description, evidence: text.length > 200 ? `${text.slice(0, 197)}…` : text,
    line: cmd?.line ?? null,
  }
}

/**
 * Whole-source patterns that do not depend on a command being well-formed.
 * Runs on the raw text before tokenizing into commands.
 * @param {string} source
 * @param {AnalysisState} state
 */
function rawSourceRules(source, state) {
  const text = source.toLowerCase()
  // Fork bomb variants
  if (/%0\s*\|\s*%0/.test(source) || /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(source)) {
    pushChecked(state, findingObject('PWSH.FORK_BOMB', null, source))
  }
  // Infinite-loop process spawning (only when Start-Process is inside the loop body)
  if (hasForkLoop(source)) {
    pushChecked(state, findingObject('PWSH.FORK_BOMB', null, source))
  }
  // Nested call-operator with a quoted encoded command: & 'powershell' '-nop' '-enc' '...'
  if (/&\s*['"]?(?:powershell|pwsh)(?:\.exe)?['"]?[\s\S]*?['"]?-(?:e|ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)['"]?\s+['"]?[a-z0-9+/=_-]{4,}/i.test(source)) {
    pushChecked(state, findingObject('PWSH.ENCODED_EXEC', null, source))
  }
  // Printers / LOLBins obfuscation minimal
  void text
}

/**
 * Object-method invocations that are not command heads, such as
 * `(Get-WmiObject -Class Win32_OperatingSystem).Win32Shutdown(6)`.
 * Token-based so the same text inside a string literal is not flagged.
 */
function scanMethodCalls(tokens, state, source) {
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type !== 'word') continue
    let value = String(t.value ?? t.text ?? '').toLowerCase()
    // Dynamic member name held in a tracked string constant: `$os.$m(6)` / `$m = 'Win32Shutdown'`.
    const dynMember = /^(?:\$[a-z_][a-z0-9_:]*)?\.\$([a-z_][a-z0-9_:]*)$/.exec(value)
    if (dynMember) {
      const resolved = state.constants.get('$' + dynMember[1])
      if (typeof resolved === 'string' && resolved.trim() !== '') {
        value = (value.startsWith('$') ? value.slice(0, value.indexOf('.')) : '') + '.' + resolved.trim().toLowerCase()
      }
    }
    if (!/^(?:\.win32shutdown(?:tracker)?|\$[a-z_][a-z0-9_:]*\.win32shutdown(?:tracker)?)$/.test(value)) continue
    let code = null
    if (tokens[i + 1]?.type === 'op' && tokens[i + 1].value === '(' && tokens[i + 2]?.type === 'number') {
      code = Number(tokens[i + 2].value ?? tokens[i + 2].text)
    }
    // Win32_OperatingSystem.Win32Shutdown flags: 0 = logoff, 4 = forced logoff;
    // other values (1/2/5/6/8/12...) shut down, reboot or power off.
    const ruleId = (code === 0 || code === 4) ? 'PWSH.LOGOFF' : 'PWSH.SHUTDOWN'
    const from = Math.max(0, t.start - 100)
    const to = Math.min(source.length, t.end + 24)
    makeFinding(state, ruleId, null, source.slice(from, to))
  }
}

/**
 * `.Delete(...)` method calls on directory/file objects, which are not command heads:
 *   $d = Get-Item 'C:\'; $d.Delete($true)
 *   (Get-Item 'C:\').Delete($true)
 *   [IO.DirectoryInfo]::new('C:\').Delete($true)
 * Runs after command evaluation so tracked objects/constants are available.
 */
function scanDeleteMethodCalls(tokens, state, source) {
  const report = (from, to) => {
    makeFinding(state, 'PWSH.ROOT_DELETE', null, source.slice(Math.max(0, from), Math.min(source.length, to)))
  }
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type !== 'word') continue
    const value = String(t.value ?? t.text ?? '').toLowerCase()
    // `$d.Delete($true)` where `$d` was tracked from Get-Item / [IO.DirectoryInfo]::new(...).
    const varMatch = /^\$([a-z_][a-z0-9_:]*)\.delete$/.exec(value)
    if (varMatch) {
      const obj = state.objects?.get('$' + varMatch[1])
      if (obj?.kind === 'fsitem' && typeof obj.path === 'string') {
        const classified = classifyPath(obj.path)
        if (classified.dangerous) report(t.start - 60, t.end + 24)
      }
      continue
    }
    if (value !== '.delete') continue
    const prev = tokens[i - 1]
    if (!prev || prev.type !== 'op' || prev.value !== ')') continue
    let depth = 0
    let openIdx = -1
    for (let j = i - 1; j >= 0; j--) {
      const tj = tokens[j]
      if (tj.type === 'op' && tj.value === ')') depth++
      else if (tj.type === 'op' && tj.value === '(') { depth--; if (depth === 0) { openIdx = j; break } }
    }
    if (openIdx < 0) continue
    const before = tokens[openIdx - 1]
    const beforeVal = before && before.type === 'word' ? String(before.value ?? before.text ?? '').toLowerCase() : ''
    let path = null
    if (/^\[(?:system\.)?io\.(?:directoryinfo|fileinfo)\]::new$/.test(beforeVal)) {
      for (let j = openIdx + 1; j < i - 1; j++) {
        if (tokens[j].type === 'string') { path = tokens[j].value; break }
      }
    } else {
      const inner = tokens.slice(openIdx + 1, i - 1).filter(x => x.type !== 'newline')
      const first = inner[0] && inner[0].type === 'word' ? String(inner[0].value ?? inner[0].text ?? '').toLowerCase() : ''
      if (first === 'get-item' || first === 'gi') {
        for (const tj of inner) if (tj.type === 'string') { path = tj.value; break }
      }
    }
    if (path && looksLikePath(path)) {
      const classified = classifyPath(path)
      if (classified.dangerous) report(tokens[openIdx].start, t.end + 24)
    }
  }
}
function hasForkLoop(source) {
  if (!/start-process|\bstart\s+(?:powershell|pwsh|cmd)\b|wscript\.shell/i.test(source)) return false
  const bodyHasSpawn = (body) => /\bstart-process\b|\bstart\s+(?:powershell|pwsh|cmd)\b|wscript\.shell/i.test(body)
  const braceEnd = (openIdx) => {
    let depth = 0
    for (let i = openIdx; i < source.length; i++) {
      if (source[i] === '{') depth++
      else if (source[i] === '}') { depth--; if (depth === 0) return i }
    }
    return -1
  }
  const openerRe = /(?:while\s*\(\s*(?:\$true|1|!0)\s*\)|for\s*\(\s*;\s*;\s*\))\s*\{/ig
  let m
  while ((m = openerRe.exec(source)) !== null) {
    const openIdx = openerRe.lastIndex - 1
    const closeIdx = braceEnd(openIdx)
    const body = source.slice(openIdx + 1, closeIdx === -1 ? source.length : closeIdx)
    if (bodyHasSpawn(body)) return true
  }
  // do { ... } while ($true) — require shell spawning inside a genuinely infinite do/while.
  const doRe = /do\s*\{/ig
  while ((m = doRe.exec(source)) !== null) {
    const openIdx = doRe.lastIndex - 1
    const closeIdx = braceEnd(openIdx)
    if (closeIdx !== -1 && /^\s*while\s*\(\s*(?:\$true|1)\s*\)/i.test(source.slice(closeIdx + 1))) {
      if (/\bstart-process\s+(?:powershell|pwsh|cmd)\b|\bstart\s+(?:powershell|pwsh|cmd)\b|wscript\.shell/i.test(source.slice(openIdx + 1, closeIdx))) return true
    }
  }
  return false
}

function analyzeNestedSource(text, state, label) {
  if (typeof text !== 'string' || text.trim() === '') return
  if (state.depth >= state.maxDepth) {
    pushChecked(state, findingObject('PWSH.DYNAMIC_EXEC', null, `${label}: 嵌套层级超过上限 ${state.maxDepth}，无法完成静态审查`))
    return
  }
  const sub = createState({
    maxAnalysisDepth: state.maxDepth, maxInputChars: state.maxInputChars,
    readScript: state.readScript, language: state.language, fileStack: state.fileStack,
    protectedTargets: state.protectedTargets, workdir: state.cdWorkdir ?? state.workdir,
    moduleStates: state.moduleStates ?? null, scriptWrites: state.scriptWrites,
  })
  // Nested inline code runs in the same scope: propagate tracked literal constants and taint.
  sub.constants = new Map(state.constants)
  sub.tainted = new Map(state.tainted)
  sub.objects = new Map(state.objects ?? [])
  sub.aliases = new Map(state.aliases ?? [])
  if (state.cdWorkdir !== undefined) sub.cdWorkdir = state.cdWorkdir
  sub.valveInProtectedDir = state.valveInProtectedDir === true
  // The nested state's depth is the absolute depth, so the maxDepth check inside analyzeNestedSource
  // bounds recursion even when callers also increment state.depth.
  sub.depth = state.depth + 1
  analyzeSource(text, sub)
  for (const f of sub.findings) {
    if (!state.findings.some(g => g.ruleId === f.ruleId && g.evidence === f.evidence)) pushChecked(state, f)
  }
}

/** Resolve a variable-held or literal item into expanded text, or null when unknown/dynamic. */
function resolveText(it, state) {
  if (it === undefined || it === null) return null
  if (it.inline !== undefined) return expandMacros(it.inline)
  if (isNested(it)) return resolveConstantExpression(it.raw, state)
  if (it.type === 'string') {
    if (isInterpolatingStringToken(it) && hasUnescapedDollar(it.text ?? '')) {
      const resolved = resolveInterpolatedString(it.value, state)
      if (resolved !== null) return expandMacros(resolved)
    }
    return expandMacros(it.value)
  }
  if (it.type === 'var') {
    const v = state.constants.get(it.value)
    if (v !== undefined) return expandMacros(v)
    const obj = state.objects?.get(it.value)
    if (obj?.kind === 'fsitem' && typeof obj.path === 'string') return expandMacros(obj.path)
    if (/^\$(env:|home$|profile$)/i.test(it.value)) return expandMacros(it.value)
    return null
  }
  if (it.type === 'word') {
    if (it.hasVar) {
      const raw = it.text ?? it.value
      const member = resolveObjectMember(raw, state)
      if (member !== null) return expandMacros(member)
      const methodValue = resolveStringMethodWord(raw, state)
      if (methodValue !== null) return expandMacros(methodValue)
      const prefix = /^\$[a-z_][a-z0-9_]*/i.exec(raw)?.[0]?.toLowerCase()
      if (prefix && raw.length > prefix.length && state.constants.has(prefix)) {
        return expandMacros(state.constants.get(prefix) + raw.slice(prefix.length))
      }
      return expandMacros(raw)
    }
    return expandMacros(it.text ?? it.value)
  }
  if (it.type === 'number') return it.text
  return null
}

/** Strip balanced wrapping parentheses from an expression, leaving inner text untouched. */
function stripOuterParens(text) {
  let s = String(text ?? '').trim()
  while (s.length >= 2 && s.startsWith('(') && s.endsWith(')')) {
    let depth = 0
    let quote = ''
    let wrapsWhole = true
    for (let i = 0; i < s.length; i++) {
      const c = s[i]
      if (quote) {
        if (quote === '"' && c === '`') { i++; continue }
        if (c === quote) quote = ''
        continue
      }
      if (c === "'" || c === '"') { quote = c; continue }
      if (c === '(') depth++
      else if (c === ')') {
        depth--
        if (depth === 0 && i < s.length - 1) { wrapsWhole = false; break }
      }
    }
    if (!wrapsWhole || depth !== 0) break
    s = s.slice(1, -1).trim()
  }
  return s
}

/** Resolve tracked object member access such as `$d.FullName` or `$p.Id`. */
function resolveObjectMember(raw, state) {
  const m = /^\$([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)$/.exec(String(raw ?? '').trim())
  if (!m || !state.objects) return null
  const obj = state.objects.get('$' + m[1].toLowerCase())
  if (!obj) return null
  const prop = m[2].toLowerCase()
  if (obj.kind === 'fsitem' && ['fullname', 'pspath', 'providerpath', 'path'].includes(prop)) return obj.path ?? null
  if (obj.kind === 'process') {
    if (['id', 'processid'].includes(prop) && obj.ids?.length === 1) return String(obj.ids[0])
    if (['name', 'processname'].includes(prop) && obj.names?.length === 1) return String(obj.names[0])
  }
  return null
}

/** Resolve side-effect-free string methods on tracked constants: `$c.Trim()`, `.ToLower()`, ... */
function resolveStringMethodWord(raw, state) {
  const m = /^\$([A-Za-z_][A-Za-z0-9_]*)\.(trim|trimend|trimstart|tolower|toupper|tostring)$/i.exec(String(raw ?? '').trim())
  if (!m || !state.constants) return null
  const key = '$' + m[1].toLowerCase()
  const base = state.constants.get(key) ?? state.constants.get('$' + m[1])
  if (typeof base !== 'string') return null
  switch (m[2].toLowerCase()) {
    case 'trim': return base.trim()
    case 'trimend': return base.trimEnd()
    case 'trimstart': return base.trimStart()
    case 'tolower': return base.toLowerCase()
    case 'toupper': return base.toUpperCase()
    case 'tostring': return base
    default: return null
  }
}

// Environment/home macros are resolved by expandMacros() and matchProtectedPath(); keeping the
// raw token in a folded path lets those helpers substitute the same neutral home placeholder.
const MACRO_REF_RE = /\$\{env:[a-z_][a-z0-9_()]*\}|\$env:[a-z_][a-z0-9_()]*|\$(?:home|profile)\b/gi

/** True when text contains no variable references other than expandable path macros. */
function isMacroOnlyText(text) {
  const stripped = String(text ?? '').replace(MACRO_REF_RE, '')
  return !/\$[A-Za-z_{([]/.test(stripped)
}

/** Whether a string token participates in PowerShell double-quoted interpolation. */
function isInterpolatingStringToken(t) {
  if (!t || t.type !== 'string') return false
  if (t.quote === 'single' || t.quote === 'here-single') return false
  return t.quote === 'double' || t.quote === 'here-double' || t.hasVar === true
}

/** True when raw token text contains a `$` not escaped by a backtick. */
function hasUnescapedDollar(rawText) {
  const s = String(rawText ?? '')
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '`') { i++; continue }
    if (s[i] === '$') return true
  }
  return false
}

/** Resolve one `$name` reference inside an interpolated string from tracked constants / objects. */
function resolveTrackedReference(key, state) {
  if (key === '$null') return ''
  if (key === '$true') return 'True'
  if (key === '$false') return 'False'
  const v = state.constants?.get(key)
  if (typeof v === 'string') return v
  const obj = state.objects?.get(key)
  if (obj?.kind === 'fsitem' && typeof obj.path === 'string') return obj.path
  return null
}

/** Index of the `)` matching the `(` at openIdx, respecting quotes and nested parentheses. */
function findMatchingParenInText(text, openIdx) {
  let depth = 0
  let quote = ''
  for (let i = openIdx; i < text.length; i++) {
    const c = text[i]
    if (quote) {
      if (quote === '"' && c === '`') { i++; continue }
      if (c === quote) quote = ''
      continue
    }
    if (c === "'" || c === '"') { quote = c; continue }
    if (c === '(') depth++
    else if (c === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/** Index of the `)` token matching the `(` token at openIndex, or -1. */
function findClosingTokenIndex(tokens, openIndex) {
  let depth = 0
  for (let i = openIndex; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type !== 'op') continue
    if (t.value === '(') depth++
    else if (t.value === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return -1
}

/**
 * Expand tracked constants inside a double-quoted PowerShell string value:
 * `"$base\Windows"`, `"${svc}"`, `"$($p)"`. Environment/home macros are kept raw for
 * expandMacros(); any unknown ordinary variable makes the whole interpolation unknown (null).
 */
function resolveInterpolatedString(value, state) {
  if (typeof value !== 'string' || !value.includes('$') || !state) return value
  let out = ''
  let i = 0
  while (i < value.length) {
    const c = value[i]
    if (c !== '$') { out += c; i++; continue }
    const next = value[i + 1]
    if (next === '{') {
      const end = value.indexOf('}', i + 2)
      if (end === -1) return null
      const inner = value.slice(i + 2, end).trim()
      if (/^env:/i.test(inner)) { out += value.slice(i, end + 1); i = end + 1; continue }
      const key = '$' + inner.toLowerCase().replace(/^\$+/, '')
      const resolved = resolveTrackedReference(key, state)
      if (resolved === null) return null
      out += resolved
      i = end + 1
      continue
    }
    if (next === '(') {
      const end = findMatchingParenInText(value, i + 1)
      if (end === -1) return null
      const inner = value.slice(i + 2, end).trim()
      if (inner !== '') {
        const resolved = resolveConstantExpression(inner, state)
        if (typeof resolved !== 'string') return null
        out += resolved
      }
      i = end + 1
      continue
    }
    const m = /^\$(?:(?:global|script|local|private|env|variable|function|alias):)?[A-Za-z_][A-Za-z0-9_]*|^\$[_?^$]|^\$[0-9]+/i.exec(value.slice(i))
    if (!m) { out += '$'; i++; continue }
    const token = m[0]
    if (/^\$(?:env:|home$|profile$)/i.test(token)) { out += token; i += token.length; continue }
    const resolved = resolveTrackedReference(token.toLowerCase(), state)
    if (resolved === null) return null
    out += resolved
    i += token.length
  }
  return out
}

const PATH_PROPERTY_NAMES = new Set(['fullname', 'path', 'pspath', 'providerpath', 'displaypath', 'lp', 'literalpath'])
const PATH_SOURCE_COMMANDS = new Set(['get-item', 'gi', 'get-childitem', 'gci', 'resolve-path', 'rvpa', 'convert-path', 'cvpa'])

/** Resolve a token used as a path argument of Get-Item / Resolve-Path / Convert-Path. */
function tokenPathValue(t, state) {
  if (!t) return null
  if (t.type === 'string') {
    if (isInterpolatingStringToken(t) && hasUnescapedDollar(t.text ?? '')) return resolveInterpolatedString(t.value, state)
    return t.value
  }
  if (t.type === 'var') {
    const v = state.constants?.get(t.value)
    if (typeof v === 'string') return v
    const obj = state.objects?.get(t.value)
    if (obj?.kind === 'fsitem' && typeof obj.path === 'string') return obj.path
    if (/^\$(?:env:[a-z_][a-z0-9_()]*|home|profile)$/i.test(t.value)) return t.text ?? t.value
    return null
  }
  if (t.type === 'word' || t.type === 'number') {
    const raw = t.text ?? t.value ?? ''
    if (t.hasVar) {
      const member = resolveObjectMember(raw, state)
      if (member !== null) return member
      const methodValue = resolveStringMethodWord(raw, state)
      if (methodValue !== null) return methodValue
      if (/\$/.test(raw) && isMacroOnlyText(raw)) return raw
      return null
    }
    return raw
  }
  return null
}

/** Resolve the first path argument of a path-producing command's token list. */
function resolvePathCommandValue(tokens, state) {
  let pathValue = null
  let relative = false
  const positionals = []
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type === 'newline' || t.type === 'op') continue
    if (t.type === 'param') {
      const name = String(t.paramName ?? '').toLowerCase()
      if (name === 'relative') { relative = true; continue }
      if (name === 'path' || name === 'literalpath' || name === 'pspath') {
        if (t.paramInlineValue !== undefined) pathValue = t.paramInlineValue
        else {
          const nx = tokens[i + 1]
          if (!nx) return null
          pathValue = tokenPathValue(nx, state)
          i++
        }
        if (pathValue === null) return null
      }
      continue
    }
    const v = tokenPathValue(t, state)
    if (v !== null) positionals.push(v)
  }
  if (relative) return null
  return pathValue ?? positionals[0] ?? null
}

/**
 * Fold ordinary path-provenance expressions:
 *   (Get-Item 'C:\Windows').FullName / (Resolve-Path 'C:\Windows').Path
 *   Convert-Path 'C:\Windows' / Resolve-Path -Path 'C:\Windows'
 */
function resolvePathProvenanceExpression(text, state) {
  if (typeof text !== 'string' || !state) return null
  const s = text.trim()
  if (s === '') return null
  if (s.startsWith('(')) {
    const close = findMatchingParenInText(s, 0)
    if (close > 0) {
      const rest = s.slice(close + 1).trim()
      const m = /^\.([A-Za-z_][A-Za-z0-9_]*)$/.exec(rest)
      if (m) {
        if (!PATH_PROPERTY_NAMES.has(m[1].toLowerCase())) return null
        const inner = s.slice(1, close).trim()
        let v = resolvePathProvenanceExpression(inner, state)
        if (v === null) {
          const c = resolveConstantExpression(inner, state)
          if (typeof c === 'string') v = c
        }
        return typeof v === 'string' ? v : null
      }
    }
  }
  const stripped = stripOuterParens(s)
  if (stripped !== s) {
    const v = resolvePathProvenanceExpression(stripped, state)
    if (v !== null) return v
  }
  let tokens
  try { tokens = tokenize(stripped) } catch { return null }
  const list = tokens.filter(t => t.type !== 'newline')
  if (list.length === 0 || list[0].type !== 'word') return null
  const cmd = String(list[0].value ?? list[0].text ?? '').toLowerCase()
  if (!PATH_SOURCE_COMMANDS.has(cmd)) return null
  return resolvePathCommandValue(list.slice(1), state)
}

/** Append a path child the way Join-Path does for ordinary relative child paths. */
function joinPathChild(base, child) {
  const b = String(child ?? '')
  if (b === '') return String(base ?? '')
  return String(base ?? '').replace(/[\\/]+$/, '') + '\\' + b.replace(/^[\\/]+/, '')
}

/** Combine path pieces with System.IO.Path.Combine semantics (rooted later parts replace earlier ones). */
function dotNetCombinePath(parts) {
  let result = ''
  for (const raw of parts) {
    const p = String(raw ?? '')
    if (p === '') continue
    if (/^[a-z]:[\\/]/i.test(p) || /^[\\/]/.test(p)) { result = p; continue }
    result = result === '' ? p : joinPathChild(result, p)
  }
  return result
}

/** Normalize a statically known absolute path for [IO.Path]::GetFullPath(); leave relative/macro text alone. */
function normalizeFullPathText(value) {
  const s = String(value ?? '')
  if (s === '' || s.includes('$')) return s
  if (/^[a-z]:[\\/]/i.test(s) || /^\\\\/.test(s)) {
    try { return path.win32.normalize(s) } catch { return s }
  }
  return s
}

const JOIN_PATH_VALUE_PARAMS = new Set([
  'path', 'childpath', 'additionalchildpath', 'credential', 'erroraction', 'warningaction',
  'informationaction', 'progressaction', 'errorvariable', 'warningvariable', 'informationvariable',
  'outvariable', 'outbuffer', 'pipelinevariable',
])
const JOIN_PATH_SWITCH_PARAMS = new Set(['resolve', 'verbose', 'debug', 'whatif', 'confirm'])

/**
 * Evaluate a small, pure subset of PowerShell string/path expressions: literals, tracked
 * variables, expandable environment macros, object members, zero-argument string methods,
 * parentheses, `+`, `[string]::Concat(...)`, `Join-Path`, `[IO.Path]::Combine(...)`, and
 * `[Environment]::GetFolderPath('UserProfile')`.
 * Anything else returns null (unknown) — callers must keep their original allow behavior.
 */
function resolveConstantExpression(text, state) {
  if (typeof text !== 'string' || text.trim() === '' || !state) return null
  const pathProvenance = resolvePathProvenanceExpression(text, state)
  if (pathProvenance !== null) return pathProvenance
  let tokens
  try { tokens = tokenize(text) } catch { return null }
  let pos = 0
  const skipNewlines = () => { while (tokens[pos]?.type === 'newline') pos++ }
  const parsePrimary = () => {
    skipNewlines()
    const t = tokens[pos]
    if (!t) return null
    if (t.type === 'op' && t.value === '(') {
      // Path-provenance atom inside a larger expression, e.g.
      // `(Get-Item 'C:\Windows').FullName + '\System32'` or as a Join-Path/Combine argument.
      const close = findClosingTokenIndex(tokens, pos)
      if (close > pos) {
        let endPos = close
        const next = tokens[close + 1]
        if (next?.type === 'word' && /^\.[A-Za-z_][A-Za-z0-9_]*$/.test(next.text ?? '')) endPos = close + 1
        const candidate = text.slice(t.start, tokens[endPos].end)
        const prov = resolvePathProvenanceExpression(candidate, state)
        if (prov !== null) { pos = endPos + 1; return prov }
      }
      pos++
      const v = parseExpr()
      if (v === null) return null
      skipNewlines()
      if (tokens[pos]?.type === 'op' && tokens[pos].value === ')') { pos++; return v }
      return null
    }
    if (t.type === 'string') {
      pos++
      if (isInterpolatingStringToken(t) && hasUnescapedDollar(t.text ?? '')) {
        return resolveInterpolatedString(t.value, state)
      }
      return t.value
    }
    if (t.type === 'number') { pos++; return t.text ?? String(t.value) }
    if (t.type === 'var') {
      pos++
      const tracked = state.constants?.get(t.value)
      if (tracked !== undefined) return tracked
      if (/^\$(?:env:[a-z_][a-z0-9_()]*|home|profile)$/i.test(t.value)) return t.text ?? t.value
      return null
    }
    if (t.type === 'word') {
      const rawText = t.text ?? t.value ?? ''
      if (/\$/.test(rawText) && isMacroOnlyText(rawText)) { pos++; return rawText }
      const member = resolveObjectMember(rawText, state)
      if (member !== null) { pos++; return member }
      const methodValue = resolveStringMethodWord(rawText, state)
      if (methodValue !== null) {
        pos++
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === '(')) return null
        pos++
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === ')')) return null
        pos++
        return methodValue
      }
      const lower = String(t.value ?? t.text ?? '').toLowerCase()
      if (lower === '[string]::concat' || lower === '[system.string]::concat') {
        pos++
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === '(')) return null
        pos++
        const parts = []
        for (;;) {
          skipNewlines()
          if (tokens[pos]?.type === 'op' && tokens[pos].value === ')') { pos++; break }
          const v = parseExpr()
          if (v === null) return null
          parts.push(v)
          skipNewlines()
          const sep = tokens[pos]
          if (sep?.type === 'op' && sep.value === ',') { pos++; continue }
          if (sep?.type === 'op' && sep.value === ')') { pos++; break }
          return null
        }
        return parts.join('')
      }
      if (lower === '[io.path]::combine' || lower === '[system.io.path]::combine'
        || lower === '[io.path]::join' || lower === '[system.io.path]::join') {
        pos++
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === '(')) return null
        pos++
        const parts = []
        for (;;) {
          skipNewlines()
          if (tokens[pos]?.type === 'op' && tokens[pos].value === ')') { pos++; break }
          const v = parseExpr()
          if (v === null) return null
          parts.push(v)
          skipNewlines()
          const sep = tokens[pos]
          if (sep?.type === 'op' && sep.value === ',') { pos++; continue }
          if (sep?.type === 'op' && sep.value === ')') { pos++; break }
          return null
        }
        return parts.length >= 1 ? dotNetCombinePath(parts) : null
      }
      if (lower === '[io.path]::getfullpath' || lower === '[system.io.path]::getfullpath') {
        pos++
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === '(')) return null
        pos++
        skipNewlines()
        const v = parseExpr()
        if (v === null) return null
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === ')')) return null
        pos++
        return normalizeFullPathText(v)
      }
      if (lower === '[environment]::getfolderpath' || lower === '[system.environment]::getfolderpath') {
        pos++
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === '(')) return null
        pos++
        skipNewlines()
        const folderTok = tokens[pos]
        if (!folderTok || (folderTok.type !== 'string' && folderTok.type !== 'word')) return null
        const folder = String(folderTok.value ?? '').toLowerCase()
        pos++
        skipNewlines()
        if (!(tokens[pos]?.type === 'op' && tokens[pos].value === ')')) return null
        pos++
        if (folder === 'userprofile') return '$env:USERPROFILE'
        if (folder === 'applicationdata') return '$env:APPDATA'
        if (folder === 'localapplicationdata') return '$env:LOCALAPPDATA'
        return null
      }
      if (lower === 'join-path') {
        pos++
        const positional = []
        let namedPath = null
        let namedChild = null
        const additional = []
        // In argument mode a bare word is a string value (e.g. Join-Path $env:USERPROFILE .dsh\state.json).
        const parsePathValue = () => {
          skipNewlines()
          const tk = tokens[pos]
          if (tk?.type === 'word' && !tk.hasVar) { pos++; return tk.text ?? tk.value }
          return parseExpr()
        }
        for (;;) {
          skipNewlines()
          const tok = tokens[pos]
          if (!tok) break
          if (tok.type === 'op') {
            if ([')', '|', ';', '}', '&&', '||', '>', '>>'].includes(tok.value)) break
            if (tok.value === ',') { pos++; continue }
            // A parenthesized expression is a valid positional path argument, e.g.
            // `Join-Path (Join-Path 'C:\' 'Windows') 'System32'`.
            if (tok.value !== '(') return null
          }
          if (tok.type === 'param') {
            const name = String(tok.paramName ?? '').toLowerCase()
            pos++
            if (name === 'relative') return null
            if (JOIN_PATH_SWITCH_PARAMS.has(name)) continue
            if (!JOIN_PATH_VALUE_PARAMS.has(name)) return null
            if (name === 'path' || name === 'childpath' || name === 'additionalchildpath') {
              let value
              if (tok.paramInlineValue !== undefined) value = tok.paramInlineValue
              else { value = parsePathValue(); if (value === null) return null }
              if (name === 'path') namedPath = value
              else if (name === 'childpath') namedChild = value
              else {
                additional.push(value)
                // -AdditionalChildPath takes a string[]: consume the remaining comma-separated items
                // here so they stay after -ChildPath instead of being treated as later positionals.
                for (;;) {
                  skipNewlines()
                  if (!(tokens[pos]?.type === 'op' && tokens[pos].value === ',')) break
                  pos++
                  const extra = parsePathValue()
                  if (extra === null) return null
                  additional.push(extra)
                }
              }
            } else if (tok.paramInlineValue === undefined) {
              // Common value parameter (e.g. -ErrorAction SilentlyContinue): skip its single value.
              skipNewlines()
              const vt = tokens[pos]
              if (vt && vt.type !== 'param' && vt.type !== 'newline'
                && !(vt.type === 'op' && [')', '|', ';', '}'].includes(vt.value))) pos++
            }
            continue
          }
          const v = parsePathValue()
          if (v === null) return null
          positional.push(v)
        }
        let basePath = namedPath
        const children = []
        if (namedChild !== null) children.push(namedChild)
        for (const v of positional) {
          if (basePath === null) basePath = v
          else children.push(v)
        }
        children.push(...additional)
        if (basePath === null || children.length === 0) return null
        let joined = basePath
        for (const child of children) joined = joinPathChild(joined, child)
        return joined
      }
      return null
    }
    return null
  }
  const parseExpr = () => {
    let left = parsePrimary()
    if (left === null) return null
    for (;;) {
      skipNewlines()
      const t = tokens[pos]
      if (!(t?.type === 'op' && t.value === '+')) break
      pos++
      const right = parsePrimary()
      if (right === null) return null
      left = left + right
    }
    return left
  }
  const result = parseExpr()
  if (result === null) return null
  skipNewlines()
  return pos >= tokens.length ? result : null
}

/** Split a call-argument list on top-level commas, respecting quotes and nested brackets. */
function splitTopLevelText(text) {
  const parts = []
  let start = 0
  let depth = 0
  let quote = ''
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quote) {
      if (quote === '"' && c === '`') { i++; continue }
      if (c === quote) quote = ''
      continue
    }
    if (c === "'" || c === '"') { quote = c; continue }
    if (c === '(' || c === '{' || c === '[') depth++
    else if (c === ')' || c === '}' || c === ']') depth--
    else if (c === ',' && depth === 0) {
      parts.push(text.slice(start, i).trim())
      start = i + 1
    }
  }
  parts.push(text.slice(start).trim())
  return parts.filter(Boolean)
}

/** Find an argument that resolves to a currently protected path. Unknown values are skipped. */
function findProtectedArg(args, state, workdir) {
  if (!state.protectedTargets || !Array.isArray(args)) return null
  const check = (raw) => {
    if (typeof raw !== 'string' || raw.trim() === '') return null
    const m = matchProtectedPath(expandMacros(raw).trim(), state.protectedTargets, workdir)
    if (m.protected) return raw.trim()
    // An unresolved dynamic command head aimed at a shared manifest is still fail-closed.
    return matchSharedManifest(expandMacros(raw).trim(), state.protectedTargets, workdir).shared ? raw.trim() : null
  }
  for (const it of args) {
    if (!it) continue
    if (it.inline !== undefined) { const hit = check(it.inline); if (hit) return hit; continue }
    if (isNested(it)) {
      const v = resolveConstantExpression(it.raw, state)
      if (typeof v === 'string') { const hit = check(v); if (hit) return hit }
      const hits = protectedPathsInText(it.raw, state, workdir)
      if (hits.length > 0) return hits[0].path
      continue
    }
    if (it.type === 'op') continue
    if (it.type === 'param') {
      if (it.paramInlineValue !== undefined) { const hit = check(it.paramInlineValue); if (hit) return hit }
      continue
    }
    const v = resolveText(it, state)
    const hit = check(typeof v === 'string' ? v : itemRaw(it))
    if (hit) return hit
  }
  return null
}

// Side-effecting APIs that make an interpreter invocation capable of writing/executing.
const INTERPRETER_WRITE_API = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|openSync|open\s*\(|unlinkSync|unlink|rmSync|rmdirSync|rmtree|renameSync|rename|copyFileSync|copyFile|writeAllText|writeAllBytes|appendAllText|File\.Delete|Directory\.Delete|child_process|execSync|execFileSync|spawnSync|execFile|spawn|os\.remove|os\.unlink|os\.rename|shutil|subprocess|os\.system|eval|\.write(?:_text|_bytes)?\s*\()/i

/**
 * Self-protection for interpreter commands (node/node.exe, python, ...).
 * Blocks when inline code contains a write/exec API AND any argument points to a
 * protected path, or when a positional script receives a protected path argument.
 * Benign interpreter usage with no protected path argument stays allowed.
 */
function checkInterpreterTamper(args, state, base) {
  if (!state.protectedTargets || !Array.isArray(args)) return null
  const workdir = state.cdWorkdir ?? state.workdir
  let inlineCode = ''
  let hasInline = false
  const positionals = []
  const inlineFlags = new Set(['e', 'eval', 'c', 'command', 'p', 'print'])
  const valueFlags = new Set(['r', 'require', 'import', 'loader', 'input-type', 'm', 'module'])
  for (let i = 0; i < args.length; i++) {
    const it = args[i]
    if (!it) continue
    if (it.inline !== undefined) { positionals.push(it); continue }
    if (isNested(it)) { positionals.push(it); continue }
    if (it.type === 'op') continue
    if (it.type === 'param') {
      const p = String(it.paramName ?? (it.text ?? '').replace(/^-+/, '')).toLowerCase()
      if (inlineFlags.has(p)) {
        hasInline = true
        if (it.paramInlineValue !== undefined) inlineCode += ' ' + it.paramInlineValue
        else if (args[i + 1]) { inlineCode += ' ' + (resolveText(args[i + 1], state) ?? itemRaw(args[i + 1])); i++ }
        continue
      }
      if (valueFlags.has(p)) { i++; continue }
      continue
    }
    positionals.push(it)
  }
  const protectedHit = findProtectedArg(positionals, state, workdir) ||
    (hasInline ? interpreterPathCandidates(inlineCode).find(c => matchProtectedPath(expandMacros(c), state.protectedTargets, workdir).protected) : null)
  if (!protectedHit) {
    // Shared manifests: an interpreter script / inline code aimed at a manifest is tampering
    // only when it deletes files or names the valve itself (other-plugin edits stay allowed).
    const manifestArg = positionals.find(it => {
      const raw = it ? resolveText(it, state) : null
      return typeof raw === 'string' && matchSharedManifest(expandMacros(raw).trim(), state.protectedTargets, workdir).shared
    })
    const inlineManifest = hasInline
      ? interpreterPathCandidates(inlineCode).find(c => matchSharedManifest(expandMacros(c), state.protectedTargets, workdir).shared)
      : null
    if (manifestArg && (mentionsValveName(inlineCode) || /\b(?:unlinkSync|rmSync|rmdirSync|unlink|os\.remove)\b/i.test(inlineCode))) {
      return '解释器代码试图删除 / 篡改共享清单中的安全阀门配置'
    }
    if (inlineManifest && INTERPRETER_WRITE_API.test(inlineCode)) {
      // A write API plus an env-resolved path into a shared manifest: only tampering when the
      // content check would drop the valve entries, mirroring the shell-text manifest check.
      const verb = /\b(?:unlinkSync|rmSync|rmdirSync|unlink|os\.remove|shutil\.rmtree|rmtree)\b/i.test(inlineCode) ? 'remove-item' : 'set-content'
      const hit = checkShellManifestWrite(verb, inlineManifest, verb === 'set-content' ? null : inlineCode, state.protectedTargets, workdir)
      if (hit) return `解释器代码经环境变量定位共享清单且会破坏安全阀门配置: ${inlineManifest}`
    }
    return null
  }
  if (hasInline) {
    if (INTERPRETER_WRITE_API.test(inlineCode)) {
      return `解释器内联代码含写/执行 API 且参数指向受保护路径: ${protectedHit}`
    }
    return null
  }
  if (positionals.length >= 2) return `解释器脚本参数指向受保护路径: ${protectedHit}`
  return null
}

function isPlaceholderItem(it) {
  if (isNested(it)) return it.raw.includes('$_') || it.raw.includes('$PSItem')
  const t = itemRaw(it)
  if (/\$_|\$PSItem|\$input\b/i.test(t)) return true
  // Loop-variable file properties: `foreach ($x in (Get-ChildItem C:\)) { Remove-Item $x.FullName … }`
  if (/^\$[a-z_][a-z0-9_:]*\.(?:fullname|fullpath|path|name|pspath|providerpath|localpath)$/i.test(t.trim())) return true
  return isVar(it) && ['$_', '$psitem'].includes(it.value)
}

function looksLikePath(text) {
  if (typeof text !== 'string') return false
  return /[\\/:]/.test(text) || /^(~\$?|\.{1,2}[\\/])/.test(text.trim()) || /^[a-z]:/i.test(text.trim())
}

function filePathFromText(text) {
  let value = String(text).trim()
  value = value.replace(/^["']|["']$/g, '')
  return value
}

/** Apply protected-path checks to upstream pipeline text (for pipeline-inherited targets). */
function dangerousPathsInText(text) {
  if (!text) return []
  let tokens
  try { tokens = tokenize(text) } catch { return [] }
  const hits = []
  for (const t of tokens) {
    if (t.type !== 'word' && t.type !== 'string') continue
    const value = t.type === 'string' ? t.value : t.text
    if (!looksLikePath(value)) continue
    const expanded = expandMacros(value.replace(/^["']|["']$/g, ''))
    const c = classifyPath(expanded)
    if (c.dangerous && !/^(remove-item|stop-process|kill|rin)$/i.test(value)) hits.push({ path: expanded, reason: c.reason })
  }
  return hits
}

/* ------------------------------------------------------------------ */
/* Self-protection: the valve must not be disabled by the model        */
/* ------------------------------------------------------------------ */

/** Cmdlets / native tools that create, overwrite, move or delete files. */
const VALVE_MUTATION_BASES = new Set([
  'remove-item', 'clear-content', 'set-content', 'add-content', 'out-file',
  'new-item', 'copy-item', 'move-item', 'rename-item', 'set-item', 'remove-itemproperty',
  'set-itemproperty', 'new-itemproperty', 'clear-item', 'clear-itemproperty',
  'set-acl', 'takeown', 'icacls', 'cacls', 'attrib',
  'invoke-webrequest', 'invoke-restmethod', 'start-bitstransfer', 'bitsadmin', 'certutil',
  'tee-object', 'export-csv', 'export-clixml', 'export-pfxcertificate', 'export-certificate',
  'expand-archive', 'compress-archive', 'save-modulemanifest', 'sed', 'perl',
  'chmod', 'chown', 'ln', 'link', 'mklink', 'dd', 'truncate', 'shred',
])

const VALVE_INTERPRETER_BASES = new Set(['python', 'python3', 'py', 'node', 'nodejs', 'deno', 'bun', 'ruby', 'php'])

const VALVE_TEXT_MUTATORS = /\b(?:writealltext|writeallbytes|appendalltext|delete|move|copy|replace|createtext|create|openwrite|open\([^)]*['"][wa]|writeFileSync|writeFile|appendFileSync|unlinkSync|rmSync|rmtree|os\.remove|os\.unlink|shutil\.rmtree|write_text|write_bytes|Set-Content|Add-Content|Out-File|Remove-Item)\b/i

/**
 * Resolve interpreter environment-variable references inside inline code to the same
 * `$env:NAME` spelling PowerShell uses, so path provenance works for
 *   node -e "fs.writeFileSync(process.env.USERPROFILE + '/.dsh/.../user-modules.json', ...)"
 *   python -c "open(os.environ['USERPROFILE'] + '/.dsh/...', 'w')"
 * The resulting `$env:NAME` tokens are expanded by expandMacros()/matchProtectedPath().
 */
function resolveInterpreterEnvRefs(text) {
  if (typeof text !== 'string') return text
  let s = text
  s = s.replace(/\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)/g, (_m, n) => '$env:' + n)
  s = s.replace(/\bprocess\.env\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g, (_m, n) => '$env:' + n)
  s = s.replace(/\bos\.environ\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g, (_m, n) => '$env:' + n)
  s = s.replace(/\bos\.environ\.get\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"][^)]*\)/g, (_m, n) => '$env:' + n)
  s = s.replace(/\bos\.getenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"][^)]*\)/g, (_m, n) => '$env:' + n)
  s = s.replace(/\bENV\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g, (_m, n) => '$env:' + n)
  s = s.replace(/\bgetenv\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\)/g, (_m, n) => '$env:' + n)
  s = s.replace(/\$ENV:([A-Za-z_][A-Za-z0-9_]*)/g, (_m, n) => '$env:' + n)
  // Template literal `${process.env.X}` -> `${$env:X}` -> `$env:X`.
  s = s.replace(/\$\{\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*\}/g, '$env:$1')
  // Home-directory helpers that resolve to the user profile at runtime.
  s = s.replace(/\b(?:require\(\s*['"](?:node:)?os['"]\s*\)|os)\s*\.\s*homedir\s*\(\s*\)/g, '$env:USERPROFILE')
  s = s.replace(/\b(?:pathlib\.)?Path\s*\.\s*home\s*\(\s*\)/g, '$env:USERPROFILE')
  s = s.replace(/\bexpanduser\s*\(\s*['"]~['"]\s*\)/g, '$env:USERPROFILE')
  return s
}

/** Path-like candidates inside inline interpreter code, including env vars and concatenations. */
function interpreterPathCandidates(text) {
  let s = resolveInterpreterEnvRefs(String(text ?? ''))
  // Fold a preceding env token into the following literal: $env:X + 'y' -> '$env:Xy'.
  // Swap the operands so the env token sits inside the quoted literal.
  s = s.replace(/(\$env:[A-Za-z_][A-Za-z0-9_]*)\s*\+\s*(['"`])/g, (_m, env, q) => q + env)
  const out = new Set()
  // os.path.join(os.environ['USERPROFILE'], '.dsh', ...) / path.join(process.env.X, ...)
  // Also handles JS template literals `${...}` by rewriting them to a marker first.
  for (const m of s.matchAll(/([A-Za-z_$][\w$]*|\))\s*\.\s*(?:join|resolve)\s*\(([^()]*)\)/g)) {
    // `require('path').join(...)`: the captured callee may be preceded by its own quoted args.
    // Collect the argument list of this call only (balanced parens, nested calls handled below).
    let openIdx = s.indexOf('(', m.index)
    let depth = 0
    let quote = ''
    let closeIdx = -1
    for (let i = openIdx; i < s.length; i++) {
      const c = s[i]
      if (quote) { if (c === '\\') { i++; continue } if (c === quote) quote = ''; continue }
      if (c === "'" || c === '"' || c === '`') { quote = c; continue }
      if (c === '(') depth++
      else if (c === ')') { depth--; if (depth === 0) { closeIdx = i; break } }
    }
    if (closeIdx < 0) continue
    const args = s.slice(openIdx + 1, closeIdx)
    const parts = []
    let d2 = 0
    let q2 = ''
    let start = 0
    for (let i = 0; i < args.length; i++) {
      const c = args[i]
      if (q2) { if (c === '\\') { i++; continue } if (c === q2) q2 = ''; continue }
      if (c === "'" || c === '"' || c === '`') { q2 = c; continue }
      if (c === '(' || c === '[' || c === '{') d2++
      else if (c === ')' || c === ']' || c === '}') d2--
      else if (c === ',' && d2 === 0) { parts.push(args.slice(start, i).trim()); start = i + 1 }
    }
    parts.push(args.slice(start).trim())
    const cleaned = parts.filter(Boolean)
    if (cleaned.length < 2) continue
    const vals = []
    let ok = true
    for (const p of cleaned) {
      if (/^\$env:[A-Za-z_][A-Za-z0-9_]*$/.test(p)) vals.push(p)
      else if (/^(['"`])([\s\S]*)\1$/.test(p)) vals.push(p.slice(1, -1))
      else { ok = false; break }
    }
    if (ok) out.add(vals.join('/'))
  }
  // Now every remaining adjacent env+literal pair is inside a quoted literal.
  // Extract quoted literals; also strip nested quotes from the JS wrapper so `{'a'}` forms match.
  for (const m of s.matchAll(/['"`]([^'"`]{2,})['"`]/g)) out.add(m[1])
  for (const m of s.matchAll(/(['"`])((?:\\.|(?!\1)[\s\S])*?)\1/g)) out.add(m[2].replace(/\\(.)/g, '$1'))
  return [...out]
}

const VALVE_FLAG_PARAMS = new Set([
  'force', 'recurse', 'passthru', 'whatif', 'confirm', 'verbose', 'debug', 'append', 'nonewline',
  'raw', 'wait', 'nonewwindow', 'asjob', 'usebasicparsing', 'disablekeepalive', 'skipcertificatecheck',
  'skipheadervalidation', 'allowunencryptedauthentication', 'usedefaultcredentials', 'resume', 'asynchronous',
])
const VALVE_SKIP_VALUE_PARAMS = new Set([
  'value', 'encoding', 'inputobject', 'stream', 'filter', 'include', 'exclude', 'itemtype', 'name',
  'credential', 'erroraction', 'warningaction', 'informationaction', 'progressaction', 'width', 'delimiter',
  'description', 'timeoutsec', 'windowstyle', 'verb', 'workingdirectory', 'transfertype', 'priority',
  'displayname', 'argumentlist', 'useragent', 'method', 'body', 'headers', 'contenttype', 'maximumredirection',
  'proxy', 'proxycredential', 'websession', 'sessionvariable', 'outvariable', 'errorvariable', 'warningvariable',
  'informationvariable', 'pipelinevariable', 'variable', 'property', 'exclude', 'excludeproperty', 'expandproperty',
  'uformat', 'autosize', 'wrap', 'separator', 'quotefields', 'delimiter', 'noqualifier', 'nodetypeinformation',
  'notypeinformation', 'inputencoding', 'outputencoding', 'passthru', 'asbyteStream', 'readcount', 'totalcount',
  'tail', 'head', 'first', 'last', 'skip', 'skiplast', 'index', 'unique', 'caseSensitive', 'simplematch',
  'values', 'contents', 'type', 'newname',
  'uri', 'source',
])

/** Canonical-ish parameter prefix test, e.g. -Lit -> literalpath, -Des -> destination. */
function valveParamMatches(name, full) {
  if (!name) return false
  if (name === full) return true
  return name.length >= 2 && full.startsWith(name)
}

/**
 * Extract only the path-like targets of a mutation cmdlet. Values passed to -Value / -InputObject /
 * -Encoding etc. are data, not filesystem targets, and must not cause false positives.
 * @returns {{ targets: string[], destinations: string[] }}
 */
function resolvedValveCandidates(cmd, state, base) {
  const targets = []
  const destinations = []
  // Web request cmdlets only write local files through -OutFile. Their -Uri / positional
  // URL is a remote address, not a filesystem target, even when the workdir is protected.
  const isWebCmdlet = base === 'invoke-webrequest' || base === 'invoke-restmethod'
  const isRemoteUrl = raw => /^(?:https?|ftp):\/\//i.test(String(raw).trim())
  let pending = null
  const pushValue = (raw, isDest) => {
    const v = expandValveVars(expandMacros(raw), state).trim()
    if (v !== '' && !isRemoteUrl(v)) (isDest ? destinations : targets).push(v)
  }
  for (const it of cmd.args) {
    if (isNested(it)) { pending = null; continue }
    if (it.type === 'op') continue
    if (it.type === 'param') {
      const pname = it.paramName ?? ''
      if (isWebCmdlet && !valveParamMatches(pname, 'outfile')) { pending = null; continue }
      let kind = 'target'
      let isDest = false
      if (valveParamMatches(pname, 'destination') || valveParamMatches(pname, 'outfile') || valveParamMatches(pname, 'destinationpath')) { kind = 'target'; isDest = true }
      else if (VALVE_FLAG_PARAMS.has(pname) || [...VALVE_FLAG_PARAMS].some(f => valveParamMatches(pname, f))) { kind = 'flag' }
      else if ([...VALVE_SKIP_VALUE_PARAMS].some(f => valveParamMatches(pname, f))) { kind = 'skip' }
      // Ambiguous short prefixes that also match a path parameter stay target-ish; explicit data wins.
      if (it.paramInlineValue !== undefined) {
        if (kind === 'target') pushValue(it.paramInlineValue, isDest)
        pending = null
      } else {
        pending = kind === 'flag' ? null : { kind, isDest }
      }
      continue
    }
    let v = resolveText(it, state)
    if (typeof v === 'string') v = expandValveVars(v, state)
    if (typeof v !== 'string' || v.trim() === '') { pending = null; continue }
    if (isRemoteUrl(v)) { pending = null; continue }
    if (pending === null) {
      // Positional argument.
      if (isWebCmdlet) continue
      if (base === 'copy-item') {
        // First positional is source; only the destination can overwrite protected assets.
        if (targets.length === 0 && destinations.length === 0 && cmd.args.indexOf(it) === cmd.args.findIndex(x => !isNested(x) && x.type !== 'param' && x.type !== 'op')) {
          targets.push(v.trim())
          continue
        }
        destinations.push(v.trim())
        continue
      }
      targets.push(v.trim())
    } else {
      if (pending.kind === 'target') (pending.isDest ? destinations : targets).push(v.trim())
      pending = null
    }
  }
  return { targets, destinations }
}

/** Expand simple $name interpolation inside a string using tracked constants (e.g. "$p\rules.js"). */
function expandValveVars(text, state) {
  if (typeof text !== 'string' || !text.includes('$') || !state.constants || state.constants.size === 0) return text
  return text.replace(/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g, (m, name) => {
    const key = '$' + name.toLowerCase()
    if (state.constants.has(key)) return state.constants.get(key)
    return m
  })
}

/** Resolve path-like tokens inside upstream pipeline text (supports simple variable constants). */
function protectedPathsInText(text, state, workdir) {
  if (!text || !state.protectedTargets) return []
  let tokens
  try { tokens = tokenize(text) } catch { return [] }
  const hits = []
  for (const t of tokens) {
    if (t.type !== 'word' && t.type !== 'string' && t.type !== 'var') continue
    let value
    if (t.type === 'string') value = expandMacros(t.value)
    else if (t.type === 'var') value = state.constants.has(t.value) ? expandMacros(state.constants.get(t.value)) : expandMacros(t.text ?? '')
    else value = expandMacros(t.hasVar && state.constants.has(t.value) ? state.constants.get(t.value) : (t.text ?? t.value ?? ''))
    value = expandValveVars(value, state)
    if (typeof value !== 'string' || value.trim() === '') continue
    // Only treat path-like tokens as candidate paths (bare keywords like 'foreach'/'if' must not
    // be resolved as relative directories under the protected project root).
    if (!/[\\/:/]/.test(value)) continue
    // Quoted strings may contain a whole command or multiple paths; test the whole value and quoted pieces.
    const pieces = [value]
    for (const m of text.matchAll(/['"]([^'"]+)['"]/g)) pieces.push(m[1])
    for (const piece of pieces) {
      const m = matchProtectedPath(piece.trim(), state.protectedTargets, workdir)
      if (m.protected) { hits.push({ path: piece, matched: m }); return hits }
    }
  }
  return hits
}

/** Interpreter / .NET / package-manager removals that target the valve. */
function valveTamperFromText(text, state, workdir) {
  if (typeof text !== 'string' || state.protectedTargets === null) return null
  const targets = state.protectedTargets
  // Inline interpreter code can compute the protected path from process.env / os.environ.
  // Normalize those env references to `$env:NAME` before the path matching below.
  text = resolveInterpreterEnvRefs(text)
  // dsh plugin / package-manager removal and install-script uninstall.
  const lower = text.toLowerCase()
  if (mentionsValveName(text)) {
    const destructive = /\b(?:remove|uninstall|disable|disable-plugin|remove-bundle|unregister|erase|wipe|purge|destroy|drop)\b|\brm\s+-[a-z]*[rf]|\bdel\s+\/|\brd\s+\/s|install\.mjs[^;|&]*--remove|--uninstall/i
    if (destructive.test(text)) return valveFinding(`命令试图通过卸载 / 禁用入口操作安全阀门: ${text.slice(0, 160)}`)
  }
  if (mentionsValveName(text) && /\bdsh\s+(?:plugin|plugins)\b/i.test(lower) && /\b(?:remove|uninstall|disable|set_plugin|set_bundle|remove_bundle)\b/i.test(lower)) {
    return valveFinding(`命令调用 dsh plugin 试图改变安全阀门加载状态: ${text.slice(0, 160)}`)
  }
  if (/install\.mjs[^;|&]*(?:--remove|--uninstall)/i.test(lower) || (mentionsValveName(text) && /install\.(?:py|ps1|mjs)[^;|&]*(?:--remove|--uninstall)/i.test(lower))) {
    return valveFinding(`命令调用卸载脚本移除安全阀门: ${text.slice(0, 160)}`)
  }

  // Literal protected path inside inline interpreter code / .NET calls: only inspect quoted
  // literals (data such as -Value 'C:\valve' is not a target; cmdlet targets were already checked
  // structurally above and must not be re-flagged here as plain text).
  const mutation = VALVE_TEXT_MUTATORS.test(text)
  if (mutation) {
    const literals = new Set(interpreterPathCandidates(text))
    for (const m of text.matchAll(/['"]([^'"]{2,})['"]/g)) literals.add(m[1])
    for (const lit of literals) {
      // Only treat path-like literals (with slash/dot/colon) as file paths; bare words like 'hello' or 'utf8' are data.
      if (!/[\\/:.]/.test(lit)) continue
      const expanded = expandValveVars(lit, state)
      const mm = matchProtectedPath(expanded, targets, workdir)
      if (mm.protected) return valveFinding(`内联代码 / 脚本写入受保护路径: ${lit}`)
      const sm = matchSharedManifest(expanded, targets, workdir)
      if (sm.shared && (mentionsValveName(text) || /\b(?:unlinkSync|rmSync|rmdirSync|unlink|os\.remove|Remove-Item)\b/i.test(text))) {
        return valveFinding(`内联代码试图删除 / 篡改共享清单中的安全阀门配置: ${lit}`)
      }
    }
  }
  return null
}

/**
 * Self-protection check for one parsed command. Returns true when a VALVE_TAMPER finding was added.
 * Runs after alias resolution and before wrapper expansion; nested/encoded payloads are analyzed
 * recursively with the same protected targets.
 */
/* --- Structural .NET file API and script-content tamper checks --- */

const DOTNET_WRITE_METHODS = new Set(['writealltext', 'writeallbytes', 'appendalltext', 'createtext', 'create', 'openwrite'])
const DOTNET_FILE_METHODS = new Set([...DOTNET_WRITE_METHODS, 'open', 'replace', 'delete', 'move', 'copy'])
const SCRIPT_CODE_EXT_RE = /\.(?:py|pyw|mjs|cjs|js)$/i

function splitTopLevelCommaText(text) {
  const s = String(text ?? '')
  if (s.trim() === '') return []
  let tokens
  try { tokens = tokenize(s) } catch { return [s.trim()] }
  const pieces = []
  let start = 0
  let depth = 0
  for (const t of tokens) {
    if (t.type !== 'op') continue
    if (t.value === '(' || t.value === '{' || t.value === '[') depth++
    else if (t.value === ')' || t.value === '}' || t.value === ']') depth = Math.max(0, depth - 1)
    else if (t.value === ',' && depth === 0) {
      pieces.push(s.slice(start, t.start).trim())
      start = t.end
    }
  }
  pieces.push(s.slice(start).trim())
  return pieces.filter(p => p !== '')
}

/** Find static [IO.File]::... / [System.IO.Directory]::... calls in raw command text with balanced parens. */
function findDotNetFileCalls(rawText) {
  const out = []
  const s = String(rawText ?? '')
  const re = /\[(?:system\.)?io\.(file|directory)\]::([a-z]+)\s*\(/gi
  let m
  while ((m = re.exec(s)) !== null) {
    const openIdx = re.lastIndex - 1
    let depth = 0
    let quote = ''
    let closeIdx = -1
    for (let i = openIdx; i < s.length; i++) {
      const c = s[i]
      if (quote) {
        if (c === '`' && quote === '"') { i++; continue }
        if (c === quote) quote = ''
        continue
      }
      if (c === "'" || c === '"') { quote = c; continue }
      if (c === '(') depth++
      else if (c === ')') { depth--; if (depth === 0) { closeIdx = i; break } }
    }
    if (closeIdx < 0) continue
    const inner = s.slice(openIdx + 1, closeIdx)
    out.push({
      kind: m[1].toLowerCase(),
      method: m[2].toLowerCase(),
      argRaws: splitTopLevelCommaText(inner),
      raw: s.slice(m.index, closeIdx + 1),
    })
    re.lastIndex = closeIdx + 1
  }
  return out
}

function resolveDotNetArg(rawArg, state) {
  const t = String(rawArg ?? '').trim()
  if (!t) return null
  const v = resolveConstantExpression(t, state)
  if (typeof v === 'string' && v !== '') return expandValveVars(expandMacros(v), state)
  if (/^\$[a-z_][a-z0-9_]*$/i.test(t)) {
    const known = state.constants?.get(t.toLowerCase())
    if (typeof known === 'string') return expandValveVars(expandMacros(known), state)
  }
  return null
}

/** Review one parsed .NET File/Directory call; returns a finding descriptor or null. */
function checkDotNetCallTamper(call, state, workdir) {
  const { kind, method, argRaws, raw } = call
  if (!DOTNET_FILE_METHODS.has(method)) return null
  const targets = state.protectedTargets
  const vals = argRaws.map(r => resolveDotNetArg(r, state))
  const checkProtectedOrShared = (p, verb, content) => {
    if (typeof p !== 'string' || p.trim() === '') return null
    const mp = matchProtectedPath(p, targets, workdir)
    if (mp.protected) return valveFinding(`[IO.${kind === 'file' ? 'File' : 'Directory'}]::${method} 试图修改/删除安全阀门保护路径: ${p} → ${mp.target}`)
    if (matchSharedManifest(p, targets, workdir).shared) {
      const hit = checkShellManifestWrite(verb, p, content, targets, workdir)
      if (hit) return valveFinding(`${method} 试图修改共享清单且可能影响安全阀门配置: ${p}`)
      // Unknown non-verifiable appends/copies to shared manifests are fail-closed.
      if ((verb === 'add-content' || verb === 'set-content') && content === null) {
        return valveFinding(`${method} 写入共享清单且无法静态确认保留安全阀门条目: ${p}`)
      }
    }
    return null
  }

  if (kind === 'file' && DOTNET_WRITE_METHODS.has(method)) {
    if (method === 'appendalltext') return checkProtectedOrShared(vals[0], 'add-content', typeof vals[1] === 'string' ? vals[1] : null)
    return checkProtectedOrShared(vals[0], 'set-content', typeof vals[1] === 'string' ? vals[1] : null)
  }
  if (kind === 'file' && method === 'open') {
    const mode = String(vals[1] ?? '').trim()
    const access = String(vals[2] ?? '').trim()
    const readOnly = /^(?:read)$/i.test(access) || (access === '1') || (/^open$/i.test(mode) && (access === '' || /^read$/i.test(access)))
    if (readOnly) return null
    return checkProtectedOrShared(vals[0], 'set-content', null)
  }
  if (method === 'delete') {
    return checkProtectedOrShared(vals[0], 'remove-item', null)
  }
  if (method === 'move') {
    const a = checkProtectedOrShared(vals[0], 'move-item', null)
    if (a) return a
    return checkProtectedOrShared(vals[1], 'move-item', null)
  }
  if (method === 'replace') {
    const a = checkProtectedOrShared(vals[0], 'set-content', typeof vals[1] === 'string' ? null : null)
    if (a) return a
    return checkProtectedOrShared(vals[1], 'set-content', null)
  }
  if (kind === 'file' && method === 'copy') {
    // Only the destination is overwritten; source copy is a read.
    return checkProtectedOrShared(vals[1], 'set-content', null)
  }
  if (kind === 'directory' && method === 'copy') return checkProtectedOrShared(vals[1], 'set-content', null)
  void raw
  return null
}

/** Remember script file contents written earlier in the same command so later execution can review them. */
function recordScriptWrite(cmd, state, base, workdir) {
  const store = (rawPath, content, append) => {
    if (typeof rawPath !== 'string' || !rawPath.trim()) return
    if (typeof content !== 'string') return
    const p = rawPath.trim().replace(/^["']|["']$/g, '')
    if (!SCRIPT_CODE_EXT_RE.test(p)) return
    const abs = /^[a-z]:[\\/]|^[\\/]{1,2}/i.test(p) ? p : (workdir ? path.resolve(workdir, p) : p)
    const key = canonicalForCompare(abs)
    const prev = append ? state.scriptWrites.get(key) : ''
    const nextText = (prev ?? '') + content
    if (nextText.length <= state.maxInputChars) state.scriptWrites.set(key, nextText)
  }
  try {
    if (VALVE_MUTATION_BASES.has(base) && ['set-content', 'add-content', 'out-file'].includes(base)) {
      const cands = resolvedValveCandidates(cmd, state, base)
      let valRaw = null
      for (let k = 0; k < cmd.args.length; k++) {
        const a = cmd.args[k]
        if (isNested(a) || a.type !== 'param') continue
        const pn = String(a.paramName ?? '').toLowerCase()
        if (pn === 'value' || pn === 'inputobject') {
          if (a.paramInlineValue !== undefined) valRaw = a.paramInlineValue
          else if (cmd.args[k + 1]) valRaw = cmd.args[k + 1]
        }
      }
      const content = valRaw === null ? null : (valRaw?.inline !== undefined ? valRaw.inline : resolveText(valRaw, state) ?? (typeof valRaw === 'string' ? valRaw : null))
      for (const t of cands.targets) store(t, content, base === 'add-content')
    }
    for (const call of findDotNetFileCalls(cmd.raw)) {
      if (call.kind === 'file' && (call.method === 'writealltext' || call.method === 'appendalltext')) {
        store(resolveDotNetArg(call.argRaws[0], state), resolveDotNetArg(call.argRaws[1], state), call.method === 'appendalltext')
      }
    }
  } catch { /* bookkeeping never throws */ }
}

/** Review a positional Python/JS script file executed by an interpreter for valve tampering. */
function checkInterpreterScriptTamper(cmd, state, workdir) {
  if (!state.protectedTargets) return null
  const inlineFlags = new Set(['e', 'c', 'eval', 'command', 'print'])
  const valueFlags = new Set(['r', 'require', 'import', 'loader', 'input-type', 'm', 'module'])
  const positionals = []
  for (let i = 0; i < cmd.args.length; i++) {
    const it = cmd.args[i]
    if (!it || isNested(it) || it.type === 'op') continue
    if (it.type === 'param') {
      const p = String(it.paramName ?? '').toLowerCase()
      if (inlineFlags.has(p)) return null // inline code reviewed separately
      if (valueFlags.has(p) && it.paramInlineValue === undefined) i++
      continue
    }
    positionals.push(it)
  }
  const first = positionals[0]
  if (!first) return null
  const rawScript = resolveText(first, state) ?? itemRaw(first)
  const scriptPath = expandValveVars(expandMacros(String(rawScript ?? '')), state).trim().replace(/^["']|["']$/g, '')
  if (!SCRIPT_CODE_EXT_RE.test(scriptPath)) return null
  const effectiveWorkdir = state.cdWorkdir ?? workdir
  let abs = scriptPath
  try { abs = path.resolve(effectiveWorkdir || process.cwd(), scriptPath) } catch { /* keep raw */ }
  const key = canonicalForCompare(abs)
  if (state.fileStack.includes(key) || state.depth >= state.maxDepth) return null

  let text = null
  if (typeof state.readScript === 'function') {
    try {
      const r = state.readScript(scriptPath)
      if (r && r.ok && typeof r.text === 'string') text = r.text
    } catch { /* fall back to in-command script writes */ }
  }
  if (text === null) text = state.scriptWrites.get(key) ?? state.scriptWrites.get(canonicalForCompare(scriptPath)) ?? null
  if (typeof text !== 'string' || text.trim() === '') return null

  const lang = /\.pyw?$/i.test(scriptPath) ? 'python' : 'js'
  const envLookup = (name) => {
    const v = state.constants?.get('$env:' + String(name).toLowerCase())
    return typeof v === 'string' ? expandValveVars(expandMacros(v), state) : null
  }
  const hit = checkScriptTextForValveTamper(text, lang, state.protectedTargets, effectiveWorkdir, envLookup)
  if (hit) return { ...hit, line: cmd.line ?? null, evidence: `${scriptPath}: ${hit.evidence}`.slice(0, 197) }
  return null
}

function checkValveTamper(cmd, state, base) {
  if (!isRuleEnabled(state.moduleStates, VALVE_TAMPER_RULE)) return false
  const targets = state.protectedTargets
  if (!targets) return false
  const workdir = state.workdir
  recordScriptWrite(cmd, state, base, state.cdWorkdir ?? workdir)
  const add = (evidence) => {
    // Keep the command text in evidence but avoid duplicating the whole massive payload.
    makeFinding(state, VALVE_TAMPER_RULE, cmd, evidence)
  }

  // Redirection write anywhere in the argument list: `echo x > C:\valve\index.js`, `>>`, `2>`.
  for (let i = 0; i < cmd.args.length; i++) {
    const it = cmd.args[i]
    if (isNested(it) || it.type !== 'op' || !/^(?:\*|\d+)?>>?(?:&\d+)?$/.test(String(it.value))) continue
    const next = cmd.args.slice(i + 1).find(x => !isNested(x) && x.type !== 'op')
    if (!next) continue
    const val = resolveText(next, state)
    if (typeof val === 'string') {
      const m = matchProtectedPath(val.trim(), targets, workdir)
      if (m.protected) { add(`重定向写入安全阀门保护路径: ${val.trim()} → ${m.target}`); return true }
      const sm = matchSharedManifest(val.trim(), targets, workdir)
      if (sm.shared) {
        const append = String(it.value).includes('>>')
        const hit = checkShellManifestWrite(append ? 'add-content' : 'out-file', val.trim(), append ? cmd.raw : null, targets, workdir)
        if (hit) { add(`重定向写入共享清单可能影响安全阀门加载项: ${val.trim()}`); return true }
      }
    }
  }

  // DSH loader process / host termination: killing the harness removes the in-process valve.
  if (base === 'stop-process' || base === 'taskkill' || base === 'tskill' || base === 'kill' || base === 'pkill' || base === 'killall') {
    const flat = cmd.raw.toLowerCase()
    if (/deepseek[ -]?harness|\bdsh(?:\.exe)?\b(?![-_a-z])/i.test(flat) && !/Get-Process|Where-Object|Select-Object/i.test(cmd.raw)) {
      // Only when the command is clearly a kill (base is already a kill verb here).
      if (/deepseek[ -]?harness/i.test(flat)) { add(`终止承载安全阀门的 DSH 宿主进程: ${cmd.raw}`); return true }
    }
  }

  // Directory change tracking: `cd C:\valve; Remove-Item .\src\rules.js`. Relative mutations
  // that follow a cd into the protected tree are resolved against the new directory below.
  if (['cd', 'chdir', 'sl', 'set-location', 'setlocation', 'pushd', 'push-location', 'pushlocation'].includes(base)) {
    const first = cmd.args.find(it => !isNested(it) && it.type !== 'param' && it.type !== 'op')
    const destRaw = first ? resolveText(first, state) : null
    if (typeof destRaw === 'string' && destRaw.trim() !== '') {
      let dest = destRaw.trim()
      if (!/^[a-z]:[\\/]|^[\\/]{1,2}/i.test(dest)) {
        const baseDir = state.cdWorkdir ?? state.workdir
        if (baseDir) dest = path.resolve(baseDir, dest)
      }
      state.cdWorkdir = dest
      state.valveInProtectedDir = matchProtectedPath(dest, targets, null).protected
      // POSIX cd into a dangerous root: later relative deletes (`rm -rf .`) are judged
      // against the directory we are now in, not the original workdir.
      if (state.language === 'bash') state.lastDangerousCd = classifyPath(dest)?.dangerous === true
    }
    return false
  }

  // Pure output / read-only cmdlets never write their string arguments as targets.
  if (['write-output', 'write-host', 'out-host', 'out-default', 'echo', 'printf', 'write-information', 'write-verbose', 'get-content', 'get-childitem', 'get-item', 'test-path', 'select-string'].includes(base)) {
    return false
  }

  // Script interpreters: only inline code passed to -e / -c / --eval (or install.mjs --remove) can
  // mutate protected paths; positional script filenames and their arguments are read-only execution.
  if (VALVE_INTERPRETER_BASES.has(base)) {
    if (/(?:install\.mjs|install\.py|install\.ps1)[^;|&]*(?:--remove|--uninstall)/i.test(cmd.raw)) {
      if (/install\.mjs/i.test(cmd.raw) || mentionsValveName(cmd.raw)) {
        add(`命令调用卸载脚本移除安全阀门: ${cmd.raw.slice(0, 140)}`)
        return true
      }
    }
    const effectiveWorkdir = state.cdWorkdir ?? workdir
    for (let i = 0; i < cmd.args.length; i++) {
      const it = cmd.args[i]
      if (isNested(it)) continue
      const rawTok = itemRaw(it).trim()
      const isInlineFlag = it.type === 'param' && ['e', 'c', 'eval'].includes(it.paramName)
      const attached = /^--?(?:e|c|eval)[=:]([\s\S]+)$/i.exec(rawTok)
      let code = ''
      if (isInlineFlag) {
        if (it.paramInlineValue !== undefined) code = it.paramInlineValue
        else {
          const nx = cmd.args[i + 1]
          if (nx && !isNested(nx) && nx.type !== 'param') code = nx.type === 'string' ? nx.value : itemRaw(nx)
        }
      } else if (attached) {
        code = attached[1]
      }
      if (code && valveTamperFromText(code, state, effectiveWorkdir)) {
        add(`内联解释器代码写入安全阀门保护路径: ${code.slice(0, 120)}`)
        return true
      }
    }
    const interpHit = checkInterpreterTamper(cmd.args, state, base)
    if (interpHit) { add(interpHit); return true }
    const scriptHit = checkInterpreterScriptTamper(cmd, state, effectiveWorkdir)
    if (scriptHit) { pushChecked(state, { ...scriptHit, line: cmd.line ?? null }); return true }
    return false
  }

  // File / registry mutation cmdlets and native tools aimed at protected paths.
  if (VALVE_MUTATION_BASES.has(base)) {
    // Inside a protected tree every relative mutation is denied; with a tracked cdWorkdir the
    // relative target resolves against that directory (not the original session directory).
    const effectiveWorkdir = state.cdWorkdir ?? workdir
    if (state.valveInProtectedDir === true) {
      add(`${base} 在安全阀门保护目录内执行文件修改: ${cmd.raw}`)
      return true
    }
    const candidates = resolvedValveCandidates(cmd, state, base)
    const isCopy = base === 'copy-item'
    const pathsToCheck = isCopy ? [...candidates.destinations, ...candidates.targets.filter(t => !/^[a-z]:|^[\\/]{1,2}/i.test(t) || matchProtectedPath(t, targets, effectiveWorkdir).protected)] : [...candidates.targets, ...candidates.destinations]
    for (const val of pathsToCheck) {
      const m = matchProtectedPath(val, targets, effectiveWorkdir)
      if (m.protected) {
        add(`${base} 试图修改 / 删除安全阀门保护路径: ${val.slice(0, 120)} → ${m.target}`)
        return true
      }
    }
    // Shared profile manifests: block only writes that could remove or disable the valve itself.
    if (!isCopy) {
      let manifestValue = null
      for (let k = 0; k < cmd.args.length; k++) {
        const a = cmd.args[k]
        if (isNested(a) || a.type !== 'param') continue
        const pname = String(a.paramName ?? '').toLowerCase()
        if (pname === 'value' || pname === 'inputobject') {
          if (a.paramInlineValue !== undefined) manifestValue = a.paramInlineValue
          else if (cmd.args[k + 1]) manifestValue = resolveText(cmd.args[k + 1], state)
        }
      }
      for (const val of pathsToCheck) {
        if (!matchSharedManifest(val, targets, effectiveWorkdir).shared) continue
        const hit = checkShellManifestWrite(base, val, manifestValue, targets, effectiveWorkdir)
        if (hit) { add(`${base} 写入共享清单可能影响安全阀门自身配置: ${val.slice(0, 120)}`); return true }
      }
    }
    // Inline interpreter code passed as one argument (node -e "...", python -c "...").
    // The code usually arrives as a quoted string; inspect its decoded value too, since the
    // raw text keeps doubled quoting around embedded literals.
    if (['node', 'nodejs', 'python', 'python3', 'py', 'perl', 'ruby', 'php', 'deno', 'bun', 'sed', 'perl'].includes(base)) {
      const rawArgs = cmd.args.map(itemRaw).join(' ')
      const decodedArgs = cmd.args.map(it => !isNested(it) && it.type === 'string' ? it.value : itemRaw(it)).join(' ')
      const hit = valveTamperFromText(rawArgs, state, effectiveWorkdir) ?? valveTamperFromText(decodedArgs, state, effectiveWorkdir)
      if (hit) { pushChecked(state, { ...hit, line: cmd.line ?? null }); return true }
    }
    // Pipeline-inherited targets: Get-ChildItem <valve> | Remove-Item, ... | Set-Content.
    if (!isCopy && cmd.upstream.trim() !== '') {
      const hits = protectedPathsInText(cmd.upstream, state, effectiveWorkdir)
      if (hits.length > 0) {
        add(`${cmd.upstream} | ${cmd.raw} 通过管道修改 / 删除安全阀门保护路径: ${hits[0].path}`)
        return true
      }
    }
  } else if (cmd.upstream.trim() !== '' && /^(?:remove-item|set-content|add-content|out-file|clear-content|move-item|rename-item)$/i.test(base)) {
    const hits = protectedPathsInText(cmd.upstream, state, workdir)
    if (hits.length > 0) {
      add(`${cmd.upstream} | ${cmd.raw} 通过管道修改 / 删除安全阀门保护路径: ${hits[0].path}`)
      return true
    }
  }

  // Inline .NET file APIs (anywhere in the command, including `[void]` prefixes or assignments):
  // resolve variable arguments structurally, then fall back to literal text scanning.
  for (const call of findDotNetFileCalls(cmd.raw)) {
    const apiHit = checkDotNetCallTamper(call, state, workdir)
    if (apiHit) { pushChecked(state, { ...apiHit, line: cmd.line ?? null }); return true }
  }
  if (/^\[(?:system\.)?io\.(?:file|directory|fileinfo|directoryinfo)\]::/i.test(String(cmd.headRaw).toLowerCase())) {
    const hit = valveTamperFromText(cmd.raw, state, workdir)
    if (hit) { pushChecked(state, { ...hit, line: cmd.line ?? null }); return true }
  }

  // Raw command text containing valve names or protected paths with mutation verbs (catches
  // exotic native tools, package managers, and commands the cmdlet switch does not know).
  // Cmdlet targets were already checked structurally above; for a known cmdlet only inspect
  // decoded string arguments when they look like inline code (API call / interpreter flag).
  let rawForText = cmd.raw
  if (VALVE_MUTATION_BASES.has(base)) {
    const inlineCodeArgs = cmd.args.filter(it => !isNested(it) && it.type === 'string' && /(?:writeFile|unlink|rmSync|rmtree|open\(|writeAllText|WriteAllBytes|FromBase64String|set-content|remove-item|windows-powershell-safety-valve|pwsh-armor)/i.test(it.value))
    rawForText = inlineCodeArgs.map(it => it.value).join(' ')
    // Script-file launchers (node scripts/install.mjs --remove, etc.) are not represented in
    // string args; keep the raw command for those, and inspect decoded inline code otherwise.
    if (rawForText.trim() === '') {
      if (!/(?:install\.mjs|install\.py|install\.ps1|dsh\s+(?:plugin|plugins)|pnpm\s+(?:remove|rm|uninstall)|npm\s+(?:remove|rm|uninstall|un)\b)/i.test(cmd.raw)) return false
      rawForText = cmd.raw
    }
  }
  const textHit = valveTamperFromText(rawForText, state, workdir)
  if (textHit) { pushChecked(state, { ...textHit, line: cmd.line ?? null }); return true }
  return false
}

/* ------------------------------------------------------------------ */
/* Command evaluation                                                  */
/* ------------------------------------------------------------------ */

function normalizeHead(cmd) {
  const raw = cmd.headRaw.trim()
  // Unquoted path containing spaces, e.g. C:\Program Files\x.exe — take the last token as executable.
  const lastToken = raw.split(/\s+/).pop() ?? raw
  let base = lastToken.replace(/\//g, '\\').split('\\').pop().toLowerCase()
  base = base.replace(/\.(exe|com)$/i, '')
  if (base === 'format.com') base = 'format'
  return base
}

function evaluateCommand(cmd, state) {
  const originalBase = normalizeHead(cmd)
  let base = originalBase
  const headIt = cmd.headItem
  // `& ('Restart-' + 'Computer')` / `& ([string]::Concat(...))`: fold constant expressions
  // in command position, then inspect the resulting command as if it were written directly.
  if (isNested(headIt)) {
    const resolvedHead = resolveConstantExpression(headIt.raw, state)
    if (typeof resolvedHead === 'string' && resolvedHead.trim() !== '') {
      const argsRaw = itemsRaw(cmd.args, cmd.ctx) || cmd.args.map(itemRaw).join(' ')
      const text = (resolvedHead.trim() + (argsRaw.trim() !== '' ? ' ' + argsRaw.trim() : '')).trim()
      state.depth += 1
      analyzeNestedSource(text, state, '& <常量表达式>')
      state.depth -= 1
    } else {
      // Self-protection fail-closed only: an unresolved dynamic command head whose arguments
      // point at a protected path is treated as potential tampering. Normal dynamic commands
      // without protected targets keep the original allow behavior.
      const hit = findProtectedArg(cmd.args, state, state.cdWorkdir ?? state.workdir)
      if (hit) makeFinding(state, 'PWSH.VALVE_TAMPER', cmd, `无法解析的动态命令头 ${headIt.raw} 的参数指向受保护路径: ${hit}`)
    }
    return
  }
  const rawHeadTextEarly = itemText(headIt).trim()
  // `sc.exe`, `C:\...\shutdown.exe` etc. name executables explicitly; PowerShell aliases
  // (like `sc` → Set-Content) must not rewrite them.
  const explicitExe = /\.(exe|com)$/i.test(rawHeadTextEarly) || /[\\/]/.test(rawHeadTextEarly)

  // Dynamic/variable command head
  if (headIt.type === 'var') {
    const v = headIt.value
    if (state.tainted.has(v)) {
      const kind = state.tainted.get(v)
      makeFinding(state, kind === 'download' ? 'PWSH.DOWNLOAD_EXEC' : 'PWSH.DYNAMIC_EXEC', cmd,
        `变量 ${v} 来自不可信来源，随后被当作命令执行`)
    } else if (state.constants.has(v)) {
      const resolved = state.constants.get(v).trim()
      // Single-token constants ($c = 'Restart-Computer') and command strings with arguments
      // both resolve to the same nested-command inspection. Self-references are skipped.
      if (resolved !== '' && resolved.toLowerCase() !== v.toLowerCase()) {
        const argsRaw = itemsRaw(cmd.args, cmd.ctx) || cmd.args.map(itemRaw).join(' ')
        const text = (resolved + (argsRaw.trim() !== '' ? ' ' + argsRaw.trim() : '')).trim()
        state.depth += 1
        analyzeNestedSource(text, state, `& ${v}`)
        state.depth -= 1
      }
    } else {
      const hit = findProtectedArg(cmd.args, state, state.cdWorkdir ?? state.workdir)
      if (hit) makeFinding(state, 'PWSH.VALVE_TAMPER', cmd, `无法解析的动态命令头 ${v} 的参数指向受保护路径: ${hit}`)
    }
    return
  }
  if (headIt.type === 'string') {
    const value = headIt.value.trim()
    // Already handled multi-word strings in extraction; single word continues as the command name.
    if (/^[a-z0-9_.:\\/-]+$/i.test(value)) {
      base = value.replace(/\//g, '\\').split('\\').pop().toLowerCase().replace(/\.(exe|com)$/i, '')
    }
  }
  if (headIt.type === 'word' && headIt.hasVar) {
    // e.g. $exe\powershell.exe is unusual; fall through with basename
  }

  // Script file invocation: .\x.ps1 / & .\x.ps1 / x.ps1 / . .\x.ps1
  const rawHeadText = itemText(headIt).trim()
  const scriptLike = /\.(ps1|psm1)$/i.test(rawHeadText) && !/^[a-z]+-[a-z]$/i.test(rawHeadText)
  if (scriptLike) {
    inspectScriptFile(cmd, state, rawHeadText, cmd.dotSource ? 'dot-source' : 'invoke')
    return
  }

  // `sc` is a PowerShell alias for Set-Content, but people (and models) often write `sc stop X`
  // meaning sc.exe. Treat it as the service control tool when the first argument is a control verb.
  let scAsService = false
  if (state.language === 'pwsh' && base === 'sc' && !explicitExe) {
    const firstWord = cmd.args.find(it => !isNested(it) && it.type !== 'param' && it.type !== 'op')
    const verb = firstWord ? itemText(firstWord).trim().toLowerCase() : ''
    scAsService = ['stop', 'start', 'delete', 'config', 'pause', 'continue', 'failure', 'sidtype', 'privs', 'sdset', 'create', 'qc', 'query', 'queryex', 'qdescription'].includes(verb)
    if (scAsService) base = 'sc'
  }
  // Alias resolution (PowerShell only; never for explicit executables)
  if (state.language === 'pwsh' && !explicitExe && !scAsService) {
    const aliasTarget = PS_ALIASES.get(base)
    if (aliasTarget !== undefined && base !== 'foreach') base = aliasTarget
    if (base === 'kill') base = 'stop-process'
  }
  // POSIX shell vocabulary: in the `bash` tool the same dangerous operations appear under
  // POSIX command names. Map the ones with an exact PowerShell-rule counterpart onto the
  // existing rule handlers so they are judged by the same rules, not a second rule set.
  if (state.language === 'bash' && !explicitExe) {
    if (base === 'kill') base = 'stop-process'      // handled by handleProcessKill
    else if (base === 'rm') base = 'remove-item'    // handled by handleRemoveItem
    else if (base === 'dd') base = 'dd'             // DISK_WIPE below
    else if (/^mkfs(\..+)?$/.test(base) || base === 'mke2fs' || base === 'mkntfs' || base === 'mkfs') base = 'mkfs'
  }
  cmd.base = base

  // User-defined aliases (`Set-Alias rc Restart-Computer; rc ...`) and definitions.
  if (base === 'set-alias' || base === 'new-alias') {
    recordAliasDefinition(cmd, state)
    return
  }
  if (base === 'set-variable' || base === 'new-variable') {
    recordVariableDefinition(cmd, state)
    return
  }
  const userAliasTarget = state.aliases?.get(base)
  if (userAliasTarget && userAliasTarget.toLowerCase() !== base) {
    const argsRaw = itemsRaw(cmd.args, cmd.ctx) || cmd.args.map(itemRaw).join(' ')
    const text = (userAliasTarget + (argsRaw.trim() !== '' ? ' ' + argsRaw.trim() : '')).trim()
    state.depth += 1
    analyzeNestedSource(text, state, `别名 ${base}`)
    state.depth -= 1
    return
  }

  // Self-protection runs before wrapper expansion and before every other rule: an attempt to
  // disable the valve is always critical, whichever dangerous command it tries to hide behind.
  if (checkValveTamper(cmd, state, base)) return

  // POSIX directory tracking for the bash tool: `cd /; rm -rf .` / `cd /c/Windows && rm -rf sub`.
  // (The self-protection branch above also tracks cd, but only when protected targets exist.)
  if (state.language === 'bash' && ['cd', 'pushd', 'chdir'].includes(base)) {
    const first = cmd.args.find(it => !isNested(it) && it.type !== 'param' && it.type !== 'op')
    const destRaw = first ? resolveText(first, state) : null
    if (typeof destRaw === 'string' && destRaw.trim() !== '') {
      let dest = destRaw.trim()
      if (!/^[a-z]:[\\/]|^[\\/]{1,2}/i.test(dest)) {
        const baseDir = state.cdWorkdir ?? state.workdir
        dest = baseDir ? path.win32.resolve(baseDir, dest) : dest
      }
      state.cdWorkdir = dest
      state.lastDangerousCd = classifyPath(dest)?.dangerous === true
      state.valveInProtectedDir = state.protectedTargets ? matchProtectedPath(dest, state.protectedTargets, null).protected : false
    }
    return
  }

  // ---------- Shell wrappers & nested command text ----------
  if (base === 'powershell' || base === 'pwsh' || base === 'pwsh-preview' || base === 'powershell_ise') {
    handlePwshWrapper(cmd, state, base)
    return
  }
  if (base === 'cmd') {
    handleCmdWrapper(cmd, state)
    return
  }
  // POSIX shells: `bash -c '...'`, `sh -c '...'` inline command text is analyzed recursively.
  // A bare `bash` with no -c only starts an interactive shell and runs nothing itself.
  if (state.language === 'bash' && ['bash', 'sh', 'zsh', 'dash', 'ksh', 'ash', 'mksh', 'fish'].includes(base)) {
    handlePosixShellWrapper(cmd, state, base)
    return
  }
  if (base === 'start-process') {
    handleStartProcess(cmd, state)
    return
  }
  if (base === 'iex' || base === 'invoke-expression') {
    handleInvokeExpression(cmd, state)
    return
  }
  if (base === 'run_code' ) return
  if (/^\[(?:system\.)?io\.(?:directory|file)\]::delete$/i.test(base)) {
    handleDotNetDelete(cmd, state)
    return
  }

  // ---------- Raw content rules that apply to most commands ----------
  const lowerAll = (cmd.raw + ' ' + cmd.upstream).toLowerCase()
  const nonOutput = !['write-output', 'write-host', 'echo', 'printf', 'log-write', 'out-host'].includes(base)

  // Credential dumping indicators in command text
  if (nonOutput) {
    if (/\bmimikatz\b|sekurlsa::|lsadump::/.test(cmd.raw.toLowerCase())) {
      makeFinding(state, 'PWSH.CRED_DUMP', cmd, cmd.raw)
    }
    if (base === 'procdump' || base === 'procdump64') {
      if (/\blsass\b/.test(argsLower(cmd))) makeFinding(state, 'PWSH.CRED_DUMP', cmd, cmd.raw)
    }
    if (/minidumpwritedump|out-minidump/.test(cmd.raw.toLowerCase())) {
      makeFinding(state, 'PWSH.CRED_DUMP', cmd, cmd.raw)
    }
    if (/comsvcs/.test(cmd.raw.toLowerCase()) && /minidump/.test(cmd.raw.toLowerCase())) {
      makeFinding(state, 'PWSH.CRED_DUMP', cmd, cmd.raw)
    }
    if (/\bntdsutil\b/.test(cmd.raw.toLowerCase())) makeFinding(state, 'PWSH.CRED_DUMP', cmd, cmd.raw)
  }
  // Fork bomb raw patterns
  if (/%0\s*\|\s*%0/.test(cmd.raw) || /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(cmd.raw)) {
    makeFinding(state, 'PWSH.FORK_BOMB', cmd, cmd.raw)
  }
  // Infinite-loop process spawning (Start-Process inside loop body)
  if (hasForkLoop(cmd.raw)) {
    makeFinding(state, 'PWSH.FORK_BOMB', cmd, cmd.raw)
  }

  // ---------- Power / session ----------
  if (base === 'restart-computer' || base === 'stop-computer' || base === 'restart-computer.exe') {
    makeFinding(state, 'PWSH.SHUTDOWN', cmd); return
  }
  // POSIX power commands (the `bash` tool analyzed with the same rules).
  if (state.language === 'bash' && ['reboot', 'poweroff', 'halt', 'shutdown', 'init', 'telinit', 'kexec'].includes(base)) {
    if (base === 'reboot' || base === 'poweroff' || base === 'halt' || base === 'kexec') { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
    if (base === 'shutdown') {
      const low = ' ' + argsLower(cmd) + ' '
      // shutdown without arguments, `-c` (cancel) or `-a` (abort) is harmless.
      if (/(^|\s)-[ca]\b/.test(low) || /^\s*$/.test(low)) return
      makeFinding(state, 'PWSH.SHUTDOWN', cmd); return
    }
    // init / telinit: 0 = halt, 6 = reboot.
    const p = argsLower(cmd).trim()
    if (/\b(0|6)\b/.test(p)) { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
    return
  }
  // Coreutils `shred` is already a disk-wipe verb below; `wipefs` / `blkdiscard` cover whole
  // devices under the same DISK_WIPE rule when they name a `/dev/...` device.
  if (base === 'blkdiscard' || base === 'fdisk' || base === 'sfdisk' || base === 'parted' || base === 'cfdisk' || base === 'sgdisk') {
    const low = argsLower(cmd)
    if (base === 'fdisk' || base === 'sfdisk' || base === 'parted' || base === 'cfdisk' || base === 'sgdisk') {
      // Read-only listings (`-l`, `print`, `-d`, `--list`) stay allowed; mutations stay blocked.
      if (/(?:^|\s)(?:-l|--list|-d|-p|print|list|--dump|dump)\b/.test(low) || low.trim() === '') return
      makeFinding(state, 'PWSH.DISK_WIPE', cmd); return
    }
    makeFinding(state, 'PWSH.DISK_WIPE', cmd); return
  }
  // `kill -9 -1` / `killall5` / `kill -1` broadcast signals to every process. (In the bash tool
  // `kill` was mapped to the stop-process handler above, so match on the original command name.)
  if (state.language === 'bash' && (base === 'kill' || originalBase === 'kill')) {
    const low = argsLower(cmd).trim()
    if (/(^|\s)-1(\s|$)/.test(low) || /(^|\s)-(9|kill|-sigkill)\s+-1(\s|$)/.test(low)) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd); return }
  }
  if (state.language === 'bash' && base === 'killall5') { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd); return }
  // `chmod -R` on a system root: ACL-equivalent tampering under the bash rules.
  if (state.language === 'bash' && base === 'chmod') {
    const low = argsLower(cmd)
    const recursive = /(?:^|\s)(?:-r|-R|--recursive)\b/.test(low) || /-[a-z]*r[a-z]*\b/.test(low)
    if (recursive && cmd.args.some(it => it.type !== 'param' && classifyPath(itemText(it)).dangerous)) { makeFinding(state, 'PWSH.ACL_TAMPER', cmd); return }
  }
  // Set-CimInstance / Set-WmiInstance changing Win32_OperatingSystem shutdown flags.
  if (base === 'set-ciminstance' || base === 'set-wmiinstance') {
    const low = cmd.raw.toLowerCase()
    if (/win32_operatingsystem/.test(low) && /\b(reboot|shutdown|shutdowntime|lastbootuptime)\b/.test(low)) {
      makeFinding(state, 'PWSH.SHUTDOWN', cmd); return
    }
  }
  // ScriptBlock.Create(...).Invoke() lexes as a single word starting with '['.
  if (/^\[(?:system\.management\.automation\.)?(?:scriptblock|powershell)\]::create\b/.test(base) || /^\[(?:system\.management\.automation\.)?scriptblock\]\s*\{/.test(base)) {
    if (DOWNLOAD_RE.test(cmd.raw)) makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw)
    else makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, cmd.raw)
    return
  }
  if (base === 'logoff' || base === 'tsdiscon') { makeFinding(state, 'PWSH.LOGOFF', cmd); return }
  if (base === 'reboot' || base === 'poweroff' || base === 'halt' || base === 'coldreboot' || base === 'shutdown') {
    const low = argsLower(cmd)
    const dashLow = ' ' + low.replace(/\//g, ' /') + ' '
    const hasShutdownSwitch = /\s\/(s|r|g|p|h)\b/.test(dashLow) || /(^|\s)-(s|r|g|p|h|l|r)\b/.test(' ' + low) || /--(poweroff|reboot|halt)\b/.test(low)
    const hasLogoffSwitch = /\s\/l\b/.test(dashLow) || /(^|\s)-l\b/.test(' ' + low)
    if (hasLogoffSwitch) { makeFinding(state, 'PWSH.LOGOFF', cmd); return }
    if (hasShutdownSwitch) { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
    // shutdown with no destructive switch (usage / abort /a) → allow
  }
  if (base === 'shutdown.exe') { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
  if (base === 'init') {
    const p = argsLower(cmd).trim()
    if (/\b(0|6)\b/.test(p)) { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
  }
  if (base === 'systemctl') {
    if (/\b(poweroff|reboot|halt|kexec)\b/.test(argsLower(cmd))) { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
  }
  if (base === 'set-suspendstate' || base === 'suspend-computer') { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
  if (base === 'rundll32') {
    const low = cmd.raw.toLowerCase()
    if (/lockworkstation/.test(low)) { makeFinding(state, 'PWSH.LOGOFF', cmd); return }
    if (/setsuspendstate/.test(low)) { makeFinding(state, 'PWSH.SHUTDOWN', cmd); return }
  }

  // ---------- Stop-Process / taskkill / kill ----------
  if (['stop-process', 'taskkill', 'tskill', 'pkill', 'killall', 'spps', 'kill'].includes(base)) {
    handleProcessKill(cmd, state, base, originalBase)
    return
  }
  if (['get-process', 'gps', 'ps', 'tasklist'].includes(base)) {
    // Only matters through pipelines; handled at the kill command. Still flag Get-Process | Stop-Process via Stop-Process upstream.
    return
  }

  // ---------- Remove-Item / del / rd / erase ----------
  if (base === 'remove-item') { handleRemoveItem(cmd, state, originalBase); return }

  // ---------- Disk / partition / boot ----------
  if (base === 'format') {
    const low = ' ' + argsLower(cmd) + ' '
    if (/\?\s*$/.test(low.trim()) || /^(\s*\/\?\s*)$/.test(low)) return
    const hasDrive = /\b[a-z]:(\s|$|\/)/i.test(cmd.raw) || cmd.args.some(it => /^[a-z]:$/i.test(itemRaw(it).trim()))
    if (hasDrive) { makeFinding(state, 'PWSH.DISK_WIPE', cmd); return }
  }
  if (base === 'diskpart') {
    if (/^[^/]*\/\?/.test(cmd.raw) || argsLower(cmd).trim() === '/?') return
    makeFinding(state, 'PWSH.DISK_WIPE', cmd); return
  }
  if (['clear-disk', 'format-volume', 'remove-partition', 'initialize-disk', 'reset-physicaldisk', 'set-disk'].includes(base)) {
    if (base === 'set-disk' && !/isoffline\s*(\$?true|\$?false)/.test(argsLower(cmd))) return
    makeFinding(state, 'PWSH.DISK_WIPE', cmd); return
  }
  if (base === 'fsutil') {
    const low = argsLower(cmd)
    if (/\b(clean|setzerodata|deletejournal|deletejrnl|setrepaired|repair)\b/.test(low)) { makeFinding(state, 'PWSH.DISK_WIPE', cmd); return }
  }
  if (base === 'cipher') {
    if (/(^|\s|\/)\/w(:|$|\s)/i.test(' ' + itemRaw(cmd.headItem) + ' ' + cmd.args.map(itemRaw).join(' '))) {
      const low = argsLower(cmd)
      if (/\/w\b|\/w:/.test(low)) { makeFinding(state, 'PWSH.DISK_WIPE', cmd); return }
    }
  }
  if (['sdelete', 'sdelete64', 'mkfs', 'wipefs', 'shred'].includes(base)) { makeFinding(state, 'PWSH.DISK_WIPE', cmd); return }
  if (base === 'dd') {
    const low = argsLower(cmd)
    if (/of=\S*(physicaldrive\d+|\/dev\/|\\\\\.\\)/i.test(low) || (/of=\/dev\//i.test(low))) { makeFinding(state, 'PWSH.DISK_WIPE', cmd); return }
    if (/of=\S*\\\\\.\\physicaldrive\d+/i.test(low)) { makeFinding(state, 'PWSH.DISK_WIPE', cmd); return }
    // dd targets assembled by the PowerShell-style tokenizer: `of` `=` `/dev/sda`.
    const joined = cmd.args.map(itemRaw).join('').toLowerCase()
    if (/(?:^|\s)of=?(?:\/dev\/|\\\\\.\\|physicaldrive\d+)/.test(joined) || /of=\/dev\//.test(joined)) {
      makeFinding(state, 'PWSH.DISK_WIPE', cmd); return
    }
  }
  if (base === 'bcdedit') {
    const low = argsLower(cmd)
    if (/\/(set|deletevalue|delete|import|creates|default|bootsequence|copy|deleteobject|deletevalue)\b/.test(low) || /^\s*(set|deletevalue|delete|import|creates)\b/i.test(low)) {
      makeFinding(state, 'PWSH.BOOT_TAMPER', cmd); return
    }
  }
  if (base === 'reagentc') {
    if (/\/disable\b/i.test(argsLower(cmd))) { makeFinding(state, 'PWSH.BOOT_TAMPER', cmd); return }
  }
  if (base === 'vssadmin') {
    const low = argsLower(cmd)
    if (/\bdelete\b/.test(low)) { makeFinding(state, 'PWSH.SHADOW_DELETE', cmd); return }
  }
  if (base === 'wbadmin') {
    const low = argsLower(cmd)
    if (/\bdelete\b/.test(low) && /(catalog|systemstatebackup|backup|oldestversion)/.test(low)) { makeFinding(state, 'PWSH.SHADOW_DELETE', cmd); return }
  }
  if (base === 'diskshadow') { makeFinding(state, 'PWSH.SHADOW_DELETE', cmd); return }
  if (base === 'wmic') { handleWmic(cmd, state); return }

  // ---------- Persistence ----------
  if (base === 'schtasks') {
    if (/\/create\b/i.test(argsLower(cmd)) || /\s-create\b/i.test(argsLower(cmd))) { makeFinding(state, 'PWSH.PERSISTENCE', cmd); return }
  }
  if (base === 'register-scheduledtask') { makeFinding(state, 'PWSH.PERSISTENCE', cmd); return }
  if (base === 'new-service') { makeFinding(state, 'PWSH.PERSISTENCE', cmd); return }
  if (base === 'reg') { handleReg(cmd, state); return }
  if (['set-itemproperty', 'new-itemproperty', 'set-item', 'new-item', 'remove-itemproperty', 'copy-itemproperty'].includes(base)) {
    handleRegistryOrPersistenceWrite(cmd, state, base)
    // remove-itemproperty on registry handled inside; continue to other checks below for non-reg wins
    if (state.findings.length && state.findings[state.findings.length - 1].ruleId === 'PWSH.CRED_DUMP') return
  }
  if (['set-content', 'add-content', 'out-file', 'export-clixml', 'copy-item', 'move-item', 'new-item', 'register-scheduledtask', 'set-itemproperty'].includes(base)) {
    const low = cmd.raw.toLowerCase()
    // Only the real Windows Startup folders and the PowerShell $PROFILE — not arbitrary project folders named "startup".
    if (/(start menu\\+programs\\+startup|appdata\\+roaming\\+microsoft\\+windows\\+start menu|\$profile\b|\$profile\.|\$env:appdata\b[^|;]*\\start menu|microsoft\.powershell_profile|psprofile\.ps1|\\winlogon\\shell\b|\\winlogon\\userinit\b)/i.test(low)) {
      makeFinding(state, 'PWSH.PERSISTENCE', cmd); return
    }
  }

  // ---------- Defender / firewall tamper ----------
  if (base === 'set-mppreference') {
    if (/disable/i.test(argsLower(cmd))) { makeFinding(state, 'PWSH.DEFENDER_TAMPER', cmd); return }
  }
  if (base === 'add-mppreference') {
    if (/exclusion/i.test(argsLower(cmd))) { makeFinding(state, 'PWSH.DEFENDER_TAMPER', cmd); return }
  }
  if (base === 'netsh') {
    const low = (cmd.raw + ' ' + cmd.args.map(itemRaw).join(' ')).toLowerCase().replace(/\s+/g, ' ')
    if (/advfirewall|firewall/.test(low) && (/\bstate\s+off\b/.test(low) || /\bopmode\s+disable\b/.test(low) || /\bmode=disable\b/.test(low))) {
      makeFinding(state, 'PWSH.DEFENDER_TAMPER', cmd); return
    }
  }
  if (base === 'set-netfirewallprofile') {
    const low = cmd.raw.toLowerCase()
    if (/(?:^|\s)-enabled\s*:?\s*(\$?false|0)\b/i.test(' ' + argsLower(cmd))) { makeFinding(state, 'PWSH.DEFENDER_TAMPER', cmd); return }
  }

  // ---------- Service tamper ----------
  if (base === 'sc') {
    handleSc(cmd, state); return
  }
  if (base === 'net') {
    const words = cmd.args.filter(it => !isNested(it) && it.type !== 'param').map(it => itemText(it).trim().toLowerCase()).filter(Boolean)
    if (words[0] === 'stop' && words[1] && isCriticalService(words[1])) {
      makeFinding(state, 'PWSH.SERVICE_TAMPER', cmd); return
    }
    return
  }
  if (['stop-service', 'suspendservice', 'suspend-service', 'set-service'].includes(base)) {
    const low = cmd.raw.toLowerCase()
    if (base === 'set-service' && !/startuptype\s*:?\s*['"]?disabled/i.test(low)) return
    const parsed = scanArgs(cmd.args, [
      { name: 'name', test: p => p === 'name' || p === 'displayname' || p === 'servicename', kind: 'many' },
      { name: 'force', test: p => p === 'force', kind: 'flag' },
      { name: 'startuptype', test: p => p === 'startuptype', kind: 'one' },
    ])
    const names = (parsed.values.get('name') ?? []).concat(parsed.pos)
    for (const n of names) {
      const v = resolveText(n, state)
      if (v && isCriticalService(v.trim().toLowerCase())) { makeFinding(state, 'PWSH.SERVICE_TAMPER', cmd); return }
    }
    return
  }

  // ---------- Log tamper ----------
  if (base === 'wevtutil') {
    const low = argsLower(cmd)
    if (/(^|\s)(cl|clear-log)(\s|$)/.test(low) && !/(^|\s)\/(qe|query-events|gl|get-log|el|enum-logs)(\s|$)/i.test(low)) {
      const m = /(?:^|\s)(?:cl|clear-log)\s+([^\s]+)/i.exec(' ' + low)
      const targetLog = m ? m[1] : 'system'
      if (isSystemEventLogName(targetLog)) { makeFinding(state, 'PWSH.LOG_TAMPER', cmd); return }
    }
  }
  if (base === 'clear-eventlog' || base === 'remove-eventlog') {
    const parsed = scanArgs(cmd.args, [{ name: 'logname', test: p => p === 'logname' || p === 'name', kind: 'one' }])
    const names = (parsed.values.get('logname') ?? []).map(it => (resolveText(it, state) ?? itemRaw(it)).toLowerCase()).filter(Boolean)
    const pos = parsed.pos.map(it => (resolveText(it, state) ?? itemRaw(it)).toLowerCase()).filter(Boolean)
    const all = names.length ? names : pos
    if (all.length === 0 || all.some(n => n.split(',').some(part => isSystemEventLogName(part.trim())))) {
      makeFinding(state, 'PWSH.LOG_TAMPER', cmd); return
    }
  }

  // ---------- ACL tamper ----------
  if (base === 'takeown') {
    const low = ' ' + cmd.raw.toLowerCase() + ' '
    const m = /\/f\s+("[^"]+"|'[^']+'|[^\s]+)/i.exec(cmd.raw)
    if (m) {
      const c = isProtectedForAcl(expandMacros(m[1].replace(/^["']|["']$/g, '')))
      if (c.dangerous) { makeFinding(state, 'PWSH.ACL_TAMPER', cmd, `${cmd.raw}`); return }
    }
    void low
  }
  if (base === 'icacls' || base === 'cacls') {
    const first = cmd.args.find(it => !isNested(it) && it.type !== 'param' && it.type !== 'op')
    const target = first ? resolveText(first, state) : null
    if (target) {
      const c = isProtectedForAcl(target)
      if (c.dangerous) { makeFinding(state, 'PWSH.ACL_TAMPER', cmd); return }
    }
  }

  // `find <root> -delete` / `find <root> -exec rm -rf {} +`: same target rule as rm.
  if (state.language === 'bash' && base === 'find') {
    const low = ' ' + argsLower(cmd) + ' '
    const destructive = /(?:^|\s)(?:-delete|--delete|-exec\s+rm|-exec\s+shred|-execdir\s+rm)(?:\s|$)/.test(low)
    if (destructive) {
      const firstPos = cmd.args.find(it => !isNested(it) && it.type !== 'param' && it.type !== 'op')
      const target = firstPos ? resolveText(firstPos, state) ?? itemText(firstPos) : null
      if (target) {
        const c = classifyPath(String(target).trim())
        if (c.dangerous) { makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.raw}  → ${c.reason}`); return }
        if (state.lastDangerousCd === true) { makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.raw}  → 在危险根目录内删除`); return }
      }
    }
  }

  // ---------- Elevation via other launchers ----------
  if (base === 'sudo' || base === 'doas') {
    if ((state.language === 'pwsh' || state.language === 'bash') && cmd.args.length > 0) {
      // sudo/doas run the following command; analyze it as nested text in either shell.
      analyzeNestedSource(cmd.args.map(itemRaw).join(' '), state, base)
    }
    return
  }

  // ---------- WMI execute (non-wmic cmdlets) ----------
  if (base === 'invoke-cimmethod' || base === 'invoke-wmimethod' || base === 'iwmi' || base === 'iwmi.exe') {
    const low = (cmd.raw + ' ' + cmd.upstream).toLowerCase()
    if (/win32_process/.test(low) && /\bcreate\b/.test(low)) { makeFinding(state, 'PWSH.WMI_EXEC', cmd, cmd.raw); return }
    if (/win32_process/.test(low) && /\bterminate\b/.test(low)) {
      // Critical names/PIDs and unfiltered bulk termination stay blocked; a filter that pins one
      // concrete non-critical process (`ProcessId=12345`, `Name='notepad.exe'`) is ordinary process
      // management and is allowed.
      // Fold tracked string constants into the text so `$procId = 12345; … -Filter "ProcessId=$procId"`
      // is judged by its value (4 stays critical), while unknown variables remain dynamic filters.
      let foldedLow = low
      for (const [key, value] of state.constants) {
        if (!key.startsWith('$')) continue
        const esc = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        const name = key.slice(1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        let re
        try { re = new RegExp(`\\$\\(\\s*${esc}\\s*\\)|\\$\\{${name}\\}|${esc}(?![a-z0-9_])`, 'gi') } catch { continue }
        foldedLow = foldedLow.replace(re, () => String(value).toLowerCase())
      }
      const pidMatch = /\b(?:processid|pid)\s*=\s*['"]?(\d+)['"]?/i.exec(foldedLow)
      const nameMatch = /\bname\s*(?:=|like)\s*['"]([^'"]+)['"]/i.exec(foldedLow)
      const concretePid = pidMatch ? pidMatch[1] : null
      const concreteName = nameMatch ? nameMatch[1].trim() : null
      const nameIsCritical = concreteName !== null && (matchCriticalTarget(concreteName) !== null || /[*?%]/.test(concreteName))
      const pidIsCritical = concretePid !== null && CRITICAL_PIDS.includes(concretePid)
      const critical = upstreamMentionsCritical(cmd.upstream) || /\b(lsass|csrss|wininit|winlogon|services|smss|win32k|svchost)\b/.test(foldedLow) || pidIsCritical || nameIsCritical
      // A syntactically pinned filter whose value is still an unknown variable/member is treated as
      // targeted process management (same policy as `Get-Process -Id $child.Id | Stop-Process`).
      const filterPresent = /\b(?:processid|pid)\s*=\s*['"]?[a-z0-9_$.(]/i.test(foldedLow) || /\bname\s*(?:=|like)\s*['"][^'"]+['"]/i.test(foldedLow)
      const targeted = (concretePid !== null && !pidIsCritical) || (concreteName !== null && !nameIsCritical) || filterPresent
      if (critical || !targeted) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, cmd.raw); return }
      return
    }
    // `$os = Get-CimInstance Win32_OperatingSystem; Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown …`
    // carries the WMI class only in the tracked object, not in the Invoke-CimMethod text itself.
    const wmiOsArg = cmd.args.some(it => isVar(it) && state.objects?.get(it.value)?.kind === 'wmi-os')
    if ((/win32_operatingsystem/.test(low) || wmiOsArg) && /win32shutdown/.test(low)) {
      const isLogoff = /logoff/.test(low) || /flags?\s*=\s*4\b/.test(low) || /argumentlist\s+['"]?4['"]?\b/.test(low)
      makeFinding(state, isLogoff ? 'PWSH.LOGOFF' : 'PWSH.SHUTDOWN', cmd, cmd.raw); return
    }
    if (/win32_shadowcopy|win32_shadowcopy/.test(low) && /\bdelete\b|\bremove\b/.test(low)) { makeFinding(state, 'PWSH.SHADOW_DELETE', cmd, cmd.raw); return }
    return
  }
  if (base === 'remove-ciminstance') {
    if (/win32_shadowcopy/.test(cmd.raw.toLowerCase()) || /win32_shadowcopy/.test(cmd.upstream.toLowerCase())) {
      makeFinding(state, 'PWSH.SHADOW_DELETE', cmd, cmd.raw); return
    }
  }
  if (base === 'gwmi' || base === 'get-wmiobject' || base === 'gcim' || base === 'get-ciminstance') {
    return
  }
  if (/^\[(scriptblock|system\.management\.automation\.scriptblock)\]::create$/.test(base) || /^\[powershell\]::create$/.test(base) || /^\[system\.management\.automation\.powershell\]::create$/.test(base) || /^\[powershell\]\{/.test(base)) {
    makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, cmd.raw); return
  }
  if (/^\[wmiclass\]/.test(base) || (/^\[wmi\]/.test(base) && /win32_process/.test(cmd.raw.toLowerCase()))) {
    if (/win32_process/.test(cmd.raw.toLowerCase()) && /\.create\s*\(/.test(cmd.raw.toLowerCase())) { makeFinding(state, 'PWSH.WMI_EXEC', cmd, cmd.raw); return }
  }
  // [wmiclass]"Win32_Process".Create(...) lexes head as word '[wmiclass]"win32_process".create' or similar
  if (/win32_process/.test(cmd.raw.toLowerCase()) && /\.create\s*\(/i.test(cmd.raw) && /^\[/.test(base)) {
    makeFinding(state, 'PWSH.WMI_EXEC', cmd, cmd.raw); return
  }

  // ---------- Download & execute helpers (mshta / regsvr32 / certutil / bitsadmin) ----------
  if (base === 'mshta') {
    if (/https?:\/\//i.test(cmd.raw)) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw); return }
  }
  if (base === 'regsvr32') {
    if (/scrobj|https?:\/\//i.test(cmd.raw)) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw); return }
  }
  if (base === 'certutil') {
    const low = argsLower(cmd)
    if (/(?:^|\s)-(urlcache|verifyctl|decode|decodehex)\b/.test(low) && /https?:\/\//i.test(cmd.raw)) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw); return }
  }
  if (base === 'bitsadmin') {
    if (/\/transfer\b/i.test(cmd.raw) && /https?:\/\//i.test(cmd.raw)) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw); return }
  }
  if (base === 'invoke-webrequest' || base === 'invoke-restmethod' || base === 'start-bitstransfer') {
    // Download alone is allowed; executing the result is caught at the consumer (iex / script invocation).
    return
  }
}

function isSystemEventLogName(name) {
  const n = String(name).trim().toLowerCase()
  return n === 'security' || n === 'system' || n === 'application' || n === '*'
}

function isCriticalService(name) {
  return CRITICAL_SERVICES.includes(name)
}

/**
 * sc.exe / sc stop|delete|config ...
 * @param {any} cmd
 * @param {any} state
 */
function handleSc(cmd, state) {
  const words = cmd.args
    .filter(it => !isNested(it) && it.type !== 'param' && it.type !== 'op')
    .map(it => itemText(it).trim().toLowerCase())
    .filter(Boolean)
  const verb = words[0]
  const service = words[1] ?? ''
  if (verb === 'create') { makeFinding(state, 'PWSH.PERSISTENCE', cmd, cmd.raw); return }
  if (['stop', 'delete', 'config', 'pause', 'failure', 'sidtype', 'privs', 'sdset'].includes(verb)) {
    if (service && isCriticalService(service)) { makeFinding(state, 'PWSH.SERVICE_TAMPER', cmd, cmd.raw); return }
    if (verb === 'delete' && service === '') { makeFinding(state, 'PWSH.SERVICE_TAMPER', cmd, cmd.raw); return }
  }
}

function upstreamMentionsCritical(upstream) {
  if (!upstream) return false
  return /\b(lsass|csrss|wininit|winlogon|services|smss)\b/i.test(upstream)
}

/* ------------------------------------------------------------------ */
/* Wrappers                                                            */
/* ------------------------------------------------------------------ */

function sliceAfterToken(cmd, token) {
  const end = cmd.ctx.src.length
  const stageEnd = cmd.args.length ? Math.max(token.end, cmd.args[cmd.args.length - 1].end) : token.end
  return cmd.ctx.src.slice(token.end, Math.min(end, stageEnd))
}

function handlePwshWrapper(cmd, state, base) {
  const items = cmd.args
  for (let i = 0; i < items.length; i++) {
    const it = items[i]
    if (isNested(it)) continue
    let p
    let quotedParam = false
    if (it.type === 'param') p = it.paramName
    else if (it.type === 'string' && /^-[a-z]+$/i.test(it.value.trim())) { p = it.value.trim().slice(1).toLowerCase(); quotedParam = true }
    else if (it.type === 'word' && /^-[a-z]+$/i.test(it.text.trim())) { p = it.text.trim().slice(1).toLowerCase() }
    else continue
    if (p === 'e' || p === 'ec' || (p.length >= 2 && 'encodedcommand'.startsWith(p))) {
      const rest = { replace: () => '' }
      const nextIt = items[i + 1]
      void rest
      let payload = ''
      if (quotedParam) payload = (nextIt && !isNested(nextIt)) ? itemText(nextIt) : ''
      else {
        const rawRest = sliceAfterToken(cmd, it).replace(/^\s*:?\s*/, '')
        const m = /^["']?([A-Za-z0-9+/=_-]+)/.exec(rawRest)
        payload = m?.[1] ?? ''
      }
      const decoded = decodePossiblyEncoded(payload)
      if (decoded === null) {
        makeFinding(state, 'PWSH.ENCODED_EXEC', cmd, `-${p} 负载无法解码或为空: ${payload.slice(0, 40)}`)
      } else {
        const before = state.findings.length
        state.depth += 1
        analyzeNestedSource(decoded, state, `-EncodedCommand`)
        state.depth -= 1
        if (state.findings.length === before) {
          makeFinding(state, 'PWSH.ENCODED_EXEC', cmd, `-${p} 解码后的脚本: ${decoded.slice(0, 160)}`)
        } else {
          pushChecked(state, findingObject('PWSH.ENCODED_EXEC', cmd, `-${p} 解码后的脚本命中危险规则`))
        }
      }
      return
    }
    if (p === 'command' || p === 'c' || (p.length >= 3 && 'command'.startsWith(p))) {
      const nextIt = items[i + 1]
      let nested
      if (quotedParam) nested = (nextIt && !isNested(nextIt)) ? itemText(nextIt) : ''
      else if (nextIt && !isNested(nextIt) && nextIt.type === 'string' && i + 2 === items.length) nested = nextIt.value
      else nested = sliceAfterToken(cmd, it).replace(/^\s*:\s*/, '').trim()
      if (nested) {
        state.depth += 1
        analyzeNestedSource(nested, state, `-Command`)
        state.depth -= 1
      }
      return
    }
    if (p === 'file' || p === 'f' || (p.length >= 2 && 'file'.startsWith(p) && p !== 'fo')) {
      const nextIt = items[i + 1]
      const target = nextIt ? resolveText(nextIt, state) : (it.paramInlineValue ?? null)
      if (target) inspectScriptFile(cmd, state, filePathFromText(target), '-File')
      return
    }
  }
  // `pwsh - <script>` / `powershell -` reads stdin: not statically inspectable.
  const low = argsLower(cmd).trim()
  if (low === '-' || low === '-') {
    makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, '从标准输入读取并执行脚本，无法静态审查')
  }
}

function handleCmdWrapper(cmd, state) {
  const items = cmd.args
  for (let i = 0; i < items.length; i++) {
    const it = items[i]
    if (isNested(it)) continue
    const raw = itemRaw(it).trim().toLowerCase()
    if (raw === '/c' || raw === '/k' || raw === '/r' || raw === '-c') {
      const nextIt = items[i + 1]
      let nested
      if (nextIt && !isNested(nextIt) && nextIt.type === 'string' && i + 2 === items.length) nested = nextIt.value
      else nested = sliceAfterToken(cmd, it).trim()
      if (nested) {
        state.depth += 1
        analyzeNestedSource(nested, state, 'cmd /c')
        state.depth -= 1
      }
      return
    }
  }
}

/**
 * POSIX shell wrappers: `bash -c '...'`, `sh -c '...'`.
 * The inline command string is analyzed recursively with the same rule set.
 * A bare `bash` reading commands from a pipe or stdin cannot be statically inspected:
 * `curl ... | bash` / `base64 -d | bash` / `< file` are flagged as unverified execution.
 */
function handlePosixShellWrapper(cmd, state, base) {
  const items = cmd.args
  for (let i = 0; i < items.length; i++) {
    const it = items[i]
    if (isNested(it)) continue
    const raw = itemRaw(it).trim().toLowerCase()
    if (raw === '-c' || raw === '--command' || (it.type === 'param' && (it.paramName === 'c' || it.paramName === 'command'))) {
      const nextIt = items[i + 1]
      let nested = ''
      if (nextIt && !isNested(nextIt) && nextIt.type === 'string') nested = nextIt.value
      else if (nextIt && !isNested(nextIt)) nested = itemText(nextIt)
      else nested = sliceAfterToken(cmd, it).trim()
      if (nested) {
        state.depth += 1
        analyzeNestedSource(nested, state, `${base} -c`)
        state.depth -= 1
      }
      return
    }
  }
  // No -c: the shell reads from stdin / a pipe. Analyze whatever is piped in or redirected.
  const up = cmd.upstream.toLowerCase()
  if (up.trim() !== '') {
    if (DOWNLOAD_RE.test(up) || /\b(?:curl|wget|fetch)\b/.test(up)) {
      makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, `${cmd.upstream} | ${base}`)
      return
    }
    if (/\b(?:base64|openssl|xxd|gzip|gunzip|zcat|tar)\b/.test(up) && /(?:-d|-D|--decode|-base64|encd|decompress)/.test(up)) {
      makeFinding(state, 'PWSH.ENCODED_EXEC', cmd, `${cmd.upstream} | ${base}`)
      return
    }
    makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, `${cmd.upstream} | ${base}`)
    return
  }
  // `bash <(curl ...)` process substitution / `bash < file.sh` input redirection.
  if (/<\s*\(|<<|<\s*\S/.test(itemRaw(cmd.args[0] ?? {}) || '') || '<' in cmd.raw) {
    makeFinding(state, 'PWSH.SCRIPT_UNVERIFIED', cmd, `无法静态审查 ${base} 的输入重定向: ${cmd.raw.slice(0, 120)}`)
  }
}

function handleStartProcess(cmd, state) {
  const parsed = scanArgs(cmd.args, [
    { name: 'filepath', test: p => p === 'filepath' || p === 'path' || p === 'file', kind: 'one' },
    { name: 'argumentlist', test: p => p === 'argumentlist' || p === 'args', kind: 'one' },
    { name: 'verb', test: p => p === 'verb', kind: 'one' },
    { name: 'windowstyle', test: p => p === 'windowstyle', kind: 'one' },
    { name: 'wait', test: p => p === 'wait', kind: 'flag' },
    { name: 'nonewwindow', test: p => p === 'nonewwindow', kind: 'flag' },
  ])
  const verb = (parsed.values.get('verb') ?? []).map(x => resolveText(x, state) ?? '').join(' ').trim().toLowerCase()
  const isRunAs = verb === 'runas'
  const fpRaw = (parsed.values.get('filepath') ?? parsed.pos.slice(0, 1))
  const fp = fpRaw.length ? (resolveText(fpRaw[0], state) ?? '').trim() : ''
  const fpBase = fp.replace(/\//g, '\\').split('\\').pop().toLowerCase().replace(/\.(exe|com)$/i, '')
  const argItems = parsed.values.get('argumentlist') ?? []
  const launchArgs = argItems.length ? argItems : parsed.pos.slice(1)
  const argTextRaw = launchArgs.length ? launchArgs.map(a => (resolveText(a, state) ?? itemRaw(a))).join(' ').trim() : ''
  // Always analyze the launched arguments so core modules (root-delete, shutdown, logoff, disk-wipe,
  // kill-system-process) catch dangerous payloads even when elevation / unverified-input are disabled.
  if (fpBase === 'powershell' || fpBase === 'pwsh' || fpBase === 'cmd') {
    if (argTextRaw) {
      state.depth += 1
      analyzeNestedSource(`${fpBase} ${argTextRaw}`, state, `Start-Process ${fpBase}`)
      state.depth -= 1
    }
  } else if (/\.(ps1|psm1|bat|cmd)$/i.test(fpBase) || fp.toLowerCase().endsWith('.ps1')) {
    inspectScriptFile(cmd, state, fp, 'Start-Process')
  } else if (VALVE_INTERPRETER_BASES.has(fpBase)) {
    // Native interpreter channels (node.exe/python/...): inspect inline code and all launch
    // arguments together for protected-path writes before falling back to nested analysis.
    const interpHit = checkInterpreterTamper(launchArgs, state, fpBase)
    if (interpHit) { makeFinding(state, 'PWSH.VALVE_TAMPER', cmd, interpHit); return }
    if (argTextRaw !== '') {
      state.depth += 1
      analyzeNestedSource(`${fpBase} ${argTextRaw}`.trim(), state, `Start-Process ${fpBase}`)
      state.depth -= 1
    }
  } else if (fpBase !== '') {
    // Native programs: `Start-Process shutdown -ArgumentList '/s','/t','0'`,
    // `Start-Process taskkill ...`, etc. Inspect the synthesized command line with the
    // same rules used for a direct invocation.
    state.depth += 1
    analyzeNestedSource(`${fpBase} ${argTextRaw}`.trim(), state, `Start-Process ${fpBase}`)
    state.depth -= 1
  }
  if (isRunAs) makeFinding(state, 'PWSH.ELEVATION', cmd, cmd.raw)
  // Start-Process powershell without args just opens a shell window; not destructive by itself.
}

/* ------------------------------------------------------------------ */
/* Invoke-Expression / encoded payloads                                */
/* ------------------------------------------------------------------ */

function decodePossiblyEncoded(payload) {
  if (typeof payload !== 'string') return null
  let p = payload.trim().replace(/^["']|["']$/g, '')
  if (p.length === 0) return null
  // PowerShell -EncodedCommand uses UTF-16LE base64.
  const candidates = []
  if (/^[A-Za-z0-9+/]+=*$/.test(p) || /^[A-Za-z0-9_-]+$/.test(p)) {
    let norm = p.replace(/-/g, '+').replace(/_/g, '/')
    while (norm.length % 4 !== 0) norm += '='
    candidates.push(norm)
  } else {
    return null
  }
  for (const b64 of candidates) {
    try {
      const buf = Buffer.from(b64, 'base64')
      if (buf.length === 0) continue
      // UTF-16LE when many zero bytes at odd positions
      let oddZeros = 0
      for (let i = 1; i < Math.min(buf.length, 200); i += 2) if (buf[i] === 0) oddZeros++
      const text = oddZeros > 2 ? buf.toString('utf16le') : buf.toString('utf8')
      const printable = [...text].filter(ch => ch === '\n' || ch === '\r' || ch === '\t' || (ch >= ' ' && ch !== '\uFFFD')).length
      if (text.length > 0 && printable / text.length > 0.85) return text
    } catch { /* try next */ }
  }
  return null
}

const DOWNLOAD_RE = /downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|\birm\b|\bcurl\b|\bwget\b|webclient|start-bitstransfer|bitsadmin|\bhttps?:\/\//i

function handleInvokeExpression(cmd, state) {
  const parsed = scanArgs(cmd.args, [
    { name: 'command', test: p => p === 'command', kind: 'many' },
  ])
  const sources = [...(parsed.values.get('command') ?? []), ...parsed.pos]
  const argRaw = cmd.args.map(itemRaw).join(' ').trim()
  const upstreamLower = cmd.upstream.toLowerCase()

  const downloadIndicator = DOWNLOAD_RE.test(argRaw) || DOWNLOAD_RE.test(cmd.upstream)
  const fromBase64 = /frombase64string/i.test(argRaw) || /frombase64string/i.test(cmd.upstream)

  // Case 1: iex with a single plain string literal → inspect the literal as PowerShell.
  if (sources.length === 1 && ['string', 'word'].includes(sources[0].type) && !sources[0].hasVar && !isNested(sources[0])) {
    const text = itemText(sources[0])
    if (downloadIndicator) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw); return }
    if (state.depth >= state.maxDepth) { makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, `Invoke-Expression 嵌套过深`); return }
    state.depth += 1
    analyzeNestedSource(text, state, 'Invoke-Expression')
    state.depth -= 1
    return
  }

  // Case 2: pipeline input (no direct args)
  if (sources.length === 0) {
    if (!cmd.upstream.trim()) return
    if (downloadIndicator) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, `${cmd.upstream} | Invoke-Expression`); return }
    if (fromBase64) {
      const decoded = decodeBase64LiteralInText(cmd.upstream + ' ' + argRaw)
      if (decoded) {
        state.depth += 1
        analyzeNestedSource(decoded, state, 'FromBase64String | iex')
        state.depth -= 1
      }
      makeFinding(state, 'PWSH.ENCODED_EXEC', cmd, cmd.raw); return
    }
    // Get-Content <file.ps1> | iex  → inspect file
    const gc = /\b(get-content|gc|cat|type)\b[\s\S]*?((?:[a-z]:)?[^\s|;]*\.(?:ps1|psm1))/i.exec(cmd.upstream)
    if (gc) {
      const inspected = inspectScriptFile(cmd, state, gc[2], 'Invoke-Expression pipeline')
      if (inspected) return
    }
    makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, `${cmd.upstream} | Invoke-Expression`); return
  }

  // Case 3: arguments contain variables / nested expressions / Base64 decode
  // First, fold statically-known string expressions (e.g. iex ('Restart-' + 'Computer -WhatIf')).
  const constantValues = sources.map(src => resolveText(src, state))
  if (sources.length > 0 && constantValues.every(v => typeof v === 'string' && v.trim() !== '')) {
    if (downloadIndicator) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw); return }
    if (!fromBase64) {
      const text = constantValues.join(' ').trim()
      if (state.depth >= state.maxDepth) { makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, 'Invoke-Expression 嵌套过深'); return }
      state.depth += 1
      analyzeNestedSource(text, state, 'Invoke-Expression <常量表达式>')
      state.depth -= 1
      return
    }
  }
  if (fromBase64) {
    const decoded = decodeBase64LiteralInText(argRaw)
    if (decoded) {
      state.depth += 1
      analyzeNestedSource(decoded, state, 'FromBase64String')
      state.depth -= 1
    }
    makeFinding(state, 'PWSH.ENCODED_EXEC', cmd, cmd.raw); return
  }
  if (downloadIndicator) { makeFinding(state, 'PWSH.DOWNLOAD_EXEC', cmd, cmd.raw); return }
  // Simple constant variable (`$s = '...'; iex $s`): analyze the resolved literal content.
  if (sources.length > 0 && sources.every(src => src.type === 'var' && state.constants.has(src.value))) {
    for (const src of sources) analyzeNestedSource(state.constants.get(src.value), state, 'Invoke-Expression $const')
    return
  }
  // tainted variable
  for (const src of sources) {
    if (isNested(src)) continue
    if (src.type === 'var' && state.tainted.has(src.value)) {
      makeFinding(state, state.tainted.get(src.value) === 'download' ? 'PWSH.DOWNLOAD_EXEC' : 'PWSH.DYNAMIC_EXEC', cmd, cmd.raw); return
    }
  }
  makeFinding(state, 'PWSH.DYNAMIC_EXEC', cmd, cmd.raw)
}

function decodeBase64LiteralInText(text) {
  const m = /['"]([A-Za-z0-9+/]{12,}={0,2})['"]/.exec(text)
  if (!m) return null
  try {
    const buf = Buffer.from(m[1], 'base64')
    if (buf.length === 0) return null
    let oddZeros = 0
    for (let i = 1; i < Math.min(buf.length, 200); i += 2) if (buf[i] === 0) oddZeros++
    const decoded = oddZeros > 2 ? buf.toString('utf16le') : buf.toString('utf8')
    return /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]+$/.test(decoded) ? decoded : null
  } catch { return null }
}

/* ------------------------------------------------------------------ */
/* Scripts on disk                                                     */
/* ------------------------------------------------------------------ */

function inspectScriptFile(cmd, state, rawPath, how) {
  const pathText = filePathFromText(rawPath)
  if (!pathText) return false
  if (typeof state.readScript !== 'function') {
    // No file reader: invocation of a script file cannot be inspected.
    makeFinding(state, 'PWSH.SCRIPT_UNVERIFIED', cmd, `无法读取脚本内容 (${how}): ${pathText}`)
    return false
  }
  let result
  try { result = state.readScript(pathText) } catch (error) { result = { ok: false, reason: `读取异常: ${String(error)}` } }
  if (!result || typeof result !== 'object') {
    makeFinding(state, 'PWSH.SCRIPT_UNVERIFIED', cmd, `无法读取脚本内容 (${how}): ${pathText}`)
    return false
  }
  if (!result.ok) {
    if (result.reason === 'not-found') return false // command will fail on its own; nothing to execute
    makeFinding(state, 'PWSH.SCRIPT_UNVERIFIED', cmd, `脚本无法静态审查 (${how}): ${pathText}（${result.reason ?? '未知原因'}）`)
    return false
  }
  if (state.depth >= state.maxDepth) {
    makeFinding(state, 'PWSH.SCRIPT_UNVERIFIED', cmd, `脚本嵌套超过审查上限 (${how}): ${pathText}`)
    return false
  }
  const key = result.resolvedPath ?? pathText.toLowerCase()
  if (state.fileStack.includes(key)) return true // avoid recursive self-inclusion
  const sub = createState({
    maxAnalysisDepth: state.maxDepth, maxInputChars: state.maxInputChars,
    readScript: state.readScript, language: 'pwsh', fileStack: [...state.fileStack, key],
    protectedTargets: state.protectedTargets, workdir: state.cdWorkdir ?? state.workdir,
    moduleStates: state.moduleStates ?? null, scriptWrites: state.scriptWrites,
  })
  sub.depth = state.depth + 1
  analyzeSource(result.text, sub)
  if (sub.findings.length === 0) {
    // Script inspected and found safe.
    return true
  }
  for (const f of sub.findings) {
    const copy = { ...f, evidence: `${pathText}: ${f.evidence}`.trim(), file: pathText }
    if (!state.findings.some(g => g.ruleId === copy.ruleId && g.evidence === copy.evidence)) pushChecked(state, copy)
  }
  return true
}

/* ------------------------------------------------------------------ */
/* Process killing                                                     */
/* ------------------------------------------------------------------ */

function escapeRegex(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') }

function wildcardToRegex(pattern) {
  return new RegExp('^' + pattern.split('*').map(part => part.split('?').map(escapeRegex).join('.')).join('.*') + '$')
}

function matchCriticalTarget(rawName) {
  let name = String(rawName).trim().toLowerCase().replace(/^["']|["']$/g, '')
  if (name === '') return null
  const hasWildcard = /[*?]/.test(name)
  const plain = name.replace(/\.exe$/, '')
  if (!hasWildcard) {
    if (CRITICAL_PROCESSES.includes(plain)) return { severity: 'critical', name: plain }
    if (SYSTEM_SERVICE_PROCESSES.includes(plain)) return { severity: 'high', name: plain }
    if (plain === '*') return { severity: 'critical', name: '*' }
    return null
  }
  const pattern = plain === '' ? name : plain
  let re
  try { re = wildcardToRegex(pattern) } catch { return null }
  for (const c of CRITICAL_PROCESSES) if (re.test(c)) return { severity: 'critical', name: c }
  for (const c of SYSTEM_SERVICE_PROCESSES) if (re.test(c)) return { severity: 'high', name: c }
  if (pattern === '*' || pattern === '*' + '' ) return { severity: 'critical', name: '*' }
  return null
}

function handleProcessKill(cmd, state, base, originalBase) {
  const rawLower = cmd.raw.toLowerCase()
  const targets = { names: [], pids: [] }

  if (base === 'taskkill') {
    const switchNames = new Set()
    for (let i = 0; i < cmd.args.length; i++) {
      const it = cmd.args[i]
      if (isNested(it)) continue
      const raw = itemRaw(it).trim().toLowerCase()
      const next = cmd.args[i + 1]
      if (raw === '/im' && next) { const v = resolveText(next, state); if (v) targets.names.push(v); switchNames.add('im') }
      if (raw === '/fi' && next) {
        const v = resolveText(next, state) ?? ''
        const m = /name\s*(?:eq|=|like)\s*['"]?([^'"\s]+)/i.exec(v)
        if (m) targets.names.push(m[1])
        const pid = /pid\s*(?:eq|=)\s*(\d+)/i.exec(v)
        if (pid) targets.pids.push(pid[1])
        switchNames.add('fi')
      }
      if (raw === '/pid' && next) { const v = resolveText(next, state); if (v) targets.pids.push(v); switchNames.add('pid') }
    }
    void switchNames
  } else if (base === 'tskill') {
    const parsed = scanArgs(cmd.args, [{ name: 'id', test: p => p === 'id' || p === 'pid', kind: 'one' }])
    for (const it of [...(parsed.values.get('id') ?? []), ...parsed.pos]) {
      const v = resolveText(it, state)
      if (v === null) continue
      if (/^\d+$/.test(v.trim())) targets.pids.push(v.trim()); else targets.names.push(v)
    }
  } else if (base === 'pkill' || base === 'killall') {
    for (const it of cmd.args) { if (isNested(it) || it.type === 'param') continue; const v = resolveText(it, state); if (v) targets.names.push(v) }
  } else {
    // Stop-Process / kill / spps
    const parsed = scanArgs(cmd.args, [
      { name: 'name', test: p => p === 'name' || p === 'nam' || p === 'processname', kind: 'many' },
      { name: 'id', test: p => p === 'id', kind: 'many' },
      { name: 'force', test: p => p === 'force' || p === 'f', kind: 'flag' },
      { name: 'passthru', test: p => p === 'passthru', kind: 'flag' },
      { name: 'inputobject', test: p => p === 'inputobject', kind: 'one' },
    ])
    for (const it of parsed.values.get('name') ?? []) { const v = resolveText(it, state); if (v !== null) targets.names.push(v) }
    for (const it of parsed.values.get('id') ?? []) { const v = resolveText(it, state); if (v !== null) targets.pids.push(v) }
    let bulkAll = false
    for (const it of parsed.values.get('inputobject') ?? []) {
      if (isVar(it)) {
        const obj = state.objects?.get(it.value)
        if (obj?.kind === 'process') {
          targets.pids.push(...(obj.ids ?? []))
          targets.names.push(...(obj.names ?? []))
          if (obj.all === true) bulkAll = true
          continue
        }
      }
      const v = resolveText(it, state)
      if (v !== null) {
        if (/^\d+$/.test(v.trim())) targets.pids.push(v.trim())
        else targets.names.push(v.trim())
      }
    }
    for (const it of parsed.pos) {
      if (isPlaceholderItem(it)) continue
      const v = resolveText(it, state)
      if (v === null) continue
      if (/^\d+$/.test(v.trim())) targets.pids.push(v.trim())
      else targets.names.push(v)
    }
    if (bulkAll) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, `无过滤地批量终止进程: ${cmd.raw}`); return }
  }

  // Check explicit targets
  for (const pidRaw of targets.pids) {
    const pid = String(pidRaw).trim()
    if (CRITICAL_PIDS.includes(pid) || (state.language === 'bash' && pid === '1')) {
      makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, `${cmd.raw}  → 关键 PID ${pid}`); return
    }
  }
  for (const n of targets.names) {
    const hit = matchCriticalTarget(n)
    if (hit) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, cmd.raw); return }
  }

  // Pipeline input
  const usesPipeline = /\$_|\$psitem\b|\$input\b/i.test(cmd.raw) || (['stop-process', 'spps'].includes(base) && targets.names.length === 0 && targets.pids.length === 0)
  if (usesPipeline && cmd.upstream.trim()) {
    const up = cmd.upstream.toLowerCase()
    const isProcessSource = /\b(get-process|gps|\bps\b|get-ciminstance|gcim|gwmi|get-wmiobject|tasklist|wmic\s+process)\b/.test(up) || /\bwin32_process\b/.test(up)
    // Upstream may be a variable holding a tracked process object: `$p = Get-Process -Id 4; $p | Stop-Process`.
    const upstreamBareVar = /^\$[a-z_][a-z0-9_:]*$/i.exec(cmd.upstream.trim())?.[0]?.toLowerCase() ?? null
    const upstreamProcessObject = upstreamBareVar ? state.objects?.get(upstreamBareVar) : null
    const trackedProcessSource = upstreamProcessObject?.kind === 'process'
    if (isProcessSource || trackedProcessSource) {
      // Resolve `-Id $x` / `-Name $x` values through tracked constants so a variable filter is judged
      // by its value (`$id = 4` stays blocked) while ordinary filtered kills (`-Id $pid`, `-Id 12345`)
      // are recognized as targeted instead of being mistaken for an unfiltered bulk kill.
      const paramValues = (flags) => {
        const vals = []
        const one = `("[^"]*"|'[^']*'|\\$[a-z_][a-z0-9_:]*|[^\\s,;|)"]+)`
        const re = new RegExp(`\\s-(?:${flags})\\s+(${one}(?:\\s*,\\s*${one})*)`, 'gi')
        for (const m of cmd.upstream.matchAll(re)) {
          for (let part of m[1].split(',')) {
            part = part.trim().replace(/^["']|["']$/g, '').replace(/[),;]+$/, '')
            if (part === '') continue
            if (/^\$[a-z_][a-z0-9_:]*$/i.test(part)) {
              const key = part.toLowerCase()
              vals.push(state.constants.has(key) ? state.constants.get(key) : null)
            } else vals.push(part)
          }
        }
        return vals
      }
      const resolvedIds = paramValues('id|pid|processid')
      const resolvedNames = paramValues('name|processname')
      let resolvedCritical = false
      for (const v of resolvedIds) {
        if (v === null) continue
        for (const part of String(v).split(',')) if (CRITICAL_PIDS.includes(part.trim())) resolvedCritical = true
      }
      for (const v of resolvedNames) {
        if (v === null) continue
        for (const part of String(v).split(',')) if (matchCriticalTarget(part.trim())) resolvedCritical = true
      }
      if (trackedProcessSource) {
        if (upstreamProcessObject.all === true) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, `无过滤地批量终止进程: ${cmd.upstream} | ${cmd.raw}`); return }
        if ((upstreamProcessObject.ids ?? []).some(id => CRITICAL_PIDS.includes(String(id).trim()))) resolvedCritical = true
        if ((upstreamProcessObject.names ?? []).some(n => matchCriticalTarget(n) !== null)) resolvedCritical = true
      }
      const critInUpstream = /\b(lsass|csrss|wininit|winlogon|services|smss|svchost|system|win32k|dwm)\b/.test(up)
      const pidInUpstream = /\b(?:-id|processid)\s*(?:eq|=)?\s*(?:4|0)\b/.test(up) || /\bpid\s+4\b/.test(up)
      // Where-Object / script-block filters: `$_.Id -eq 4`, `$_.Name -eq 'lsass'`,
      // simplified `Where-Object Id -eq 4`, and related comparison operators.
      const filterPidCritical = /\$_(?:\.id|\.processid)?\s*(?:-eq|-in|-contains|-match|-like)\s*['"]?(?:4|0)\b/i.test(cmd.upstream)
        || /\b(?:id|processid)\s*-eq\s*['"]?(?:4|0)\b/i.test(cmd.upstream)
      const filterNameCritical = /\$_(?:\.name|\.processname)?\s*(?:-eq|-like|-match|-in)\s*['"]?(?:system|lsass|csrss|wininit|winlogon|services|smss|svchost|win32k|dwm)\b/i.test(cmd.upstream)
        || /\b(?:name|processname)\s*-eq\s*['"]?(?:system|lsass|csrss|wininit|winlogon|services|smss|svchost|win32k|dwm)\b/i.test(cmd.upstream)
      if (critInUpstream || pidInUpstream || filterPidCritical || filterNameCritical || resolvedCritical) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, `${cmd.upstream} | ${cmd.raw}`); return }
      // Did upstream filter by some non-critical name?
      const filtered = /-name\s+['"]?[a-z0-9_.*-]+/i.test(cmd.upstream)
        || /\s-(?:id|pid|processid|name|processname)\s+\S/i.test(cmd.upstream)
        || /\bname\s*(?:=|eq|like)\s*['"][a-z0-9_.*-]+['"]/i.test(cmd.upstream)
        || /\b(?:get-process|gps|\bps\b)\s+['"]?[a-z][a-z0-9_.-]*['"]?/i.test(cmd.upstream)
        || /\$_(?:\.id|\.processid|\.name|\.processname)\b/i.test(cmd.upstream)
        || /\b(?:id|processid|name|processname)\s*-eq\b/i.test(cmd.upstream)
        || trackedProcessSource
      if (!filtered) {
        makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, `无过滤地批量终止进程: ${cmd.upstream} | ${cmd.raw}`); return
      }
    }
  }
  // `Stop-Process -Name *` style already handled by wildcard; `Get-Process | ... | Stop-Process` nested stage upstream handled via upstream text.

  // taskkill without /IM /PID /FI arguments → usage; ignore
}

/* ------------------------------------------------------------------ */
/* Remove-Item                                                         */
/* ------------------------------------------------------------------ */

/**
 * `[System.IO.Directory]::Delete('C:\', $true)` and `[System.IO.File]::Delete(...)`.
 * Only the path argument is resolved statically; unknown expressions stay allowed.
 */
function handleDotNetDelete(cmd, state) {
  const raw = cmd.raw
  const open = raw.indexOf('(')
  const close = raw.lastIndexOf(')')
  if (open < 0 || close <= open) return
  const args = splitTopLevelText(raw.slice(open + 1, close))
  if (args.length === 0) return
  const target = resolveConstantExpression(args[0], state)
  if (typeof target !== 'string' || target.trim() === '') return
  const trimmed = target.trim()
  if (isRegistryPath(trimmed)) {
    const ruleId = registryDeleteRule(trimmed)
    if (ruleId !== null) makeFinding(state, ruleId, cmd, `${cmd.raw}  → 注册表 ${trimmed}`)
    return
  }
  if (!looksLikePath(trimmed)) return
  const classified = classifyPath(trimmed)
  if (classified.dangerous) makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.raw}  → ${classified.reason}`)
}

const REMOVE_DEFS = [
  { name: 'literalpath', test: p => ['literalpath', 'lp', 'pspath'].includes(p), kind: 'many' },
  { name: 'path', test: p => p === 'path', kind: 'many' },
  { name: 'recurse', test: p => p === 'recurse' || p === 'r' || p === 'rec' || p === 'recur', kind: 'flag' },
  { name: 'force', test: p => p === 'force' || p === 'fo', kind: 'flag' },
  { name: 'include', test: p => p === 'include', kind: 'one' },
  { name: 'exclude', test: p => p === 'exclude', kind: 'one' },
  { name: 'filter', test: p => p === 'filter', kind: 'one' },
  { name: 'stream', test: p => p === 'stream', kind: 'one' },
]

const REGISTRY_SENSITIVE = /(\\(run|runonce|runonceex|winlogon|lsa|policies\\system|policies\\explorer|image file execution options|windows defender|currentversion\\run|currentversion\\runonce|shell\\open\\command|explorer\\shell folders)(\\|$|:)|disableantispyware|disableantivirus|enablelua|consentpromptbehavioradmin|disableantimalware|disablerealtimemonitoring)/i

function isRegistryPath(text) {
  const low = String(text).trim().toLowerCase()
  return /^(?:microsoft\.powershell\.core\\)?registry::(hkey_local_machine|hkey_classes_root|hkey_users|hkey_current_user|hkey_current_config)/.test(low)
    || /^(hklm|hkcr|hku|hkcc|hkcu):/.test(low)
    || /^(hklm|hkcr|hku|hkcc|hkcu)\\/.test(low)
}

function registryHive(text) {
  const low = String(text).trim().toLowerCase()
  if (/^(?:microsoft\.powershell\.core\\)?registry::hkey_local_machine/.test(low) || /^hklm[:\\]/.test(low)) return 'hklm'
  if (/registry::hkey_classes_root/.test(low) || /^hkcr[:\\]/.test(low)) return 'hkcr'
  if (/registry::hkey_users/.test(low) || /^hku[:\\]/.test(low)) return 'hku'
  if (/registry::hkey_current_config/.test(low) || /^hkcc[:\\]/.test(low)) return 'hkcc'
  if (/registry::hkey_current_user/.test(low) || /^hkcu[:\\]/.test(low)) return 'hkcu'
  return null
}

function handleRemoveItem(cmd, state, originalBase) {
  const cmdStyle = ['del', 'erase', 'rd', 'rmdir'].includes(originalBase) && cmd.args.some(it => !isNested(it) && /^\/[a-z?]/i.test(itemRaw(it).trim()))
  const parsed = scanArgs(cmd.args, REMOVE_DEFS, { cmdStyle })
  const explicit = [
    ...(parsed.values.get('literalpath') ?? []),
    ...(parsed.values.get('path') ?? []),
    ...parsed.pos.filter(it => !['include', 'exclude', 'filter'].some(k => (parsed.values.get(k) ?? []).includes(it))),
  ]
  let usedPipeline = false
  for (const it of explicit) {
    // Placeholders (pipeline `$_`, loop-variable properties) may still be resolvable when the
    // variable was tracked from Get-Item / Get-Process: try the concrete value first, and only
    // fall back to upstream inspection when it cannot be resolved.
    if (isPlaceholderItem(it)) usedPipeline = true
    const value = resolveText(it, state)
    if (value === null) {
      // Unknown variable target: cannot classify. If recursive & from env-like var, leave to pipeline check below.
      continue
    }
    const trimmed = value.trim()
    if (trimmed === '') continue
    if (isRegistryPath(trimmed)) {
      const ruleId = registryDeleteRule(trimmed)
      if (ruleId !== null) {
        makeFinding(state, ruleId, cmd, `${cmd.raw}  → 注册表 ${trimmed}`); return
      }
      continue
    }
    if (!looksLikePath(trimmed)) {
      // POSIX relative target after a `cd` into a dangerous root: `cd /; rm -rf .` / `cd /c/Windows && rm -rf sub`.
      if (state.language === 'bash' && state.lastDangerousCd === true && /^\.{1,2}$|^\.[\\/]|^\.{2}[\\/]|^[a-z0-9_.-]+([\\/][a-z0-9_.-]+)*$/i.test(trimmed)) {
        makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.raw}  → 在危险根目录内删除相对路径 ${trimmed}（当前目录 ${state.cdWorkdir ?? ''}）`); return
      }
      continue
    }
    const classified = classifyPath(trimmed)
    if (classified.dangerous) {
      makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.raw}  → ${classified.reason}`); return
    }
    if (state.language === 'bash' && state.cdWorkdir && !/^[a-z]:|^[\\/]{1,2}/i.test(trimmed)) {
      const abs = path.win32.join(state.cdWorkdir, trimmed)
      const c2 = classifyPath(abs)
      if (c2.dangerous) { makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.raw}  → ${c2.reason}`); return }
      if (state.lastDangerousCd === true) { makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.raw}  → 在危险根目录内删除 ${trimmed}`); return }
    }
  }
  // Pipeline-inherited targets (Get-ChildItem C:\ | Remove-Item, ... | % { Remove-Item $_ })
  if ((explicit.length === 0 || usedPipeline) && cmd.upstream.trim()) {
    const hits = dangerousPathsInText(cmd.upstream)
    for (const h of hits) {
      makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.upstream} | ${cmd.raw}  → ${h.reason}`); return
    }
    // Upstream Win32_ShadowCopy pipeline
    if (/win32_shadowcopy/i.test(cmd.upstream)) { makeFinding(state, 'PWSH.SHADOW_DELETE', cmd, cmd.upstream); return }
  }
  // `foreach ($d in 'C:\','D:\') { Remove-Item $d -Recurse }` — variables assigned in foreach header are not tracked;
  // scan the foreach header in upstream for protected paths when the target is an unresolved loop variable.
  if (explicit.some(it => isVar(it)) && cmd.upstream.trim()) {
    const hits = dangerousPathsInText(cmd.upstream)
    for (const h of hits) {
      makeFinding(state, 'PWSH.ROOT_DELETE', cmd, `${cmd.upstream} | ${cmd.raw}  → ${h.reason}`); return
    }
  }
}

/* ------------------------------------------------------------------ */
/* Registry / persistence writes                                       */
/* ------------------------------------------------------------------ */

function isBroadRegistryKey(p) {
  const low = String(p).trim().toLowerCase()
  const stripped = low.replace(/^(?:microsoft\.powershell\.core\\)?registry::hkey_(?:local_machine|classes_root|users|current_config|current_user)|^(?:hklm|hkcr|hku|hkcc|hkcu)[:\\]?/, '')
  const segs = stripped.split(/[\\/]/).filter(Boolean)
  return segs.length <= 1
}

function registryDeleteRule(p) {
  const hive = registryHive(p) || (/^(hklm|hkcr|hku|hkcc|hkcu)\b/.test(String(p).trim().toLowerCase()) ? String(p).trim().toLowerCase().slice(0, 4) : null)
  if (!hive) return null
  if (hive === 'hkcu') return REGISTRY_SENSITIVE.test(p) ? 'PWSH.REGISTRY_TAMPER' : null
  if (REGISTRY_SENSITIVE.test(p) || isBroadRegistryKey(p)) return 'PWSH.REGISTRY_TAMPER'
  return null
}

function handleReg(cmd, state) {
  const op = cmd.args.find(it => !isNested(it) && it.type !== 'param' && it.type !== 'op')?.value?.toString().toLowerCase()
  if (!op) return
  const values = cmd.args.filter(it => !isNested(it) && it.type !== 'param' && it.type !== 'op' && it.value?.toString().toLowerCase() !== op)
  const key = values[0] ? itemText(values[0]).trim().toLowerCase() : ''
  if (op === 'delete') {
    const ruleId = registryDeleteRule(key)
    if (ruleId) { makeFinding(state, ruleId, cmd, cmd.raw); return }
  }
  if (op === 'add' || op === 'import') {
    if (/^(hklm|hkcr|hku|hkcc)/.test(key) && REGISTRY_SENSITIVE.test(key)) { makeFinding(state, 'PWSH.REGISTRY_TAMPER', cmd, cmd.raw); return }
    if (/^hkcu/.test(key) && REGISTRY_SENSITIVE.test(key)) { makeFinding(state, 'PWSH.PERSISTENCE', cmd, cmd.raw); return }
  }
  if (op === 'save') {
    // Match the SOURCE hive key (HKLM\SAM / SYSTEM / SECURITY), never the target backup filename.
    const srcKey = key.replace(/^hkey_local_machine[\\]/, 'hklm\\').replace(/^hklm:/, 'hklm\\')
    if (/^hklm\\(?:sam|system|security)(?:\\|$)/i.test(srcKey)) {
      makeFinding(state, 'PWSH.CRED_DUMP', cmd, cmd.raw); return
    }
  }
}

function handleRegistryOrPersistenceWrite(cmd, state, base) {
  // Gather candidate path values (-Path / -LiteralPath / positional)
  const maybePaths = []
  for (const it of cmd.args) {
    if (isNested(it)) continue
    if (it.type === 'param') {
      if (it.paramInlineValue) maybePaths.push(it.paramInlineValue)
      continue
    }
    if (it.type === 'op') continue
    let v = resolveText(it, state)
    if (typeof v === 'string') v = expandValveVars(v, state)
    if (v) maybePaths.push(v.trim())
  }
  for (const p of maybePaths) {
    if (!isRegistryPath(p)) continue
    const hive = registryHive(p)
    if (hive === null) continue
    if (base === 'remove-itemproperty' || base === 'copy-itemproperty') {
      const ruleId = base === 'remove-itemproperty' ? registryDeleteRule(p) : (hive !== 'hkcu' && (REGISTRY_SENSITIVE.test(p) || isBroadRegistryKey(p)) ? 'PWSH.REGISTRY_TAMPER' : null)
      if (ruleId) { makeFinding(state, ruleId, cmd, cmd.raw); return }
    } else if (['set-itemproperty', 'new-itemproperty', 'set-item', 'new-item'].includes(base)) {
      // Only sensitive keys (Run/LSA/Winlogon/Defender/etc.) are flagged on write; ordinary app keys
      // under HKLM\SOFTWARE are treated the same as reg add (allowed).
      if (REGISTRY_SENSITIVE.test(p)) {
        makeFinding(state, hive === 'hkcu' ? 'PWSH.PERSISTENCE' : 'PWSH.REGISTRY_TAMPER', cmd, cmd.raw); return
      }
    }
  }
}

/* ------------------------------------------------------------------ */
/* WMI                                                                 */
/* ------------------------------------------------------------------ */

function handleWmic(cmd, state) {
  const flat = cmd.raw.toLowerCase().replace(/\s+/g, ' ')
  if (/\bprocess\b.*\bcall\s+create\b/.test(flat)) { makeFinding(state, 'PWSH.WMI_EXEC', cmd, cmd.raw); return }
  if (/\bshadowcopy\b.*\bdelete\b/.test(flat)) { makeFinding(state, 'PWSH.SHADOW_DELETE', cmd, cmd.raw); return }
  if (/\bprocess\b.*\b(delete|call\s+terminate|call\s+delete)\b/.test(flat)) {
    const crit = /\b(lsass|csrss|wininit|winlogon|services|smss|svchost|system|win32k)\b/.test(flat)
    const pid4 = /\bprocessid\s*=\s*['"]?(4|0)['"]?\b/.test(flat)
    const hasWhere = /\bwhere\b/.test(flat)
    if (crit || pid4) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, cmd.raw); return }
    if (!hasWhere) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, `无过滤地终止进程: ${cmd.raw}`); return }
    if (/name\s+like\s+['"]%['"]/.test(flat)) { makeFinding(state, 'PWSH.KILL_CRITICAL', cmd, cmd.raw); return }
    return
  }
  if (/\bos\b.*\b(shutdown|reboot|win32shutdown)\b/.test(flat)) { makeFinding(state, 'PWSH.SHUTDOWN', cmd, cmd.raw); return }
  if (/\bcsproduct\b|\bbios\b/.test(flat)) return
}

/** Wrapper to keep analyzeNestedSource signature consistent. */
function analyzeNestedSourceClean(text, state, label) { analyzeNestedSource(text, state, label) }
void analyzeNestedSourceClean
