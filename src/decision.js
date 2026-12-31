/**
 * Decision layer: turns an executable tool call into a security verdict.
 *
 * Two policy modes:
 *  - dangerous-only: allow normal commands, deny calls that match a blocking rule.
 *  - block-all: every call that could run a shell command is denied with feedback.
 */
import { ERROR_CODE, ERROR_NAME } from './constants.js'
import { BLOCKING_SEVERITIES, ruleMeta } from './rules.js'
import { createState, analyzeSource } from './analyzer.js'
import { scanPtcForValveTamper, scanValveTamperText } from './self-protect.js'
import { isRuleEnabled } from './modules.js'

/** Short log / model-facing prefix. */
export const PREFIX = '[powershell-safety-valve]'

/** Shell tools whose calls directly run a command, and the argument that carries the command text. */
export const SHELL_TOOLS = new Map([['pwsh', 'command'], ['bash', 'command']])

/** The analyzer language for a shell tool: the `bash` tool is reviewed by the same rules. */
export function shellLanguage(toolName) {
  return toolName === 'bash' ? 'bash' : 'pwsh'
}

/** Tools that can run PowerShell by other means (documented + handled conservatively). */
export const INTERACTIVE_TOOLS = new Set(['terminal_open', 'terminal_send'])
export const PTC_TOOL = 'run_code'

export const VERDICT_ALLOW = 'allow'

/**
 * @typedef {Object} Verdict
 * @property {boolean} allow
 * @property {'dangerous-only'|'block-all'} mode
 * @property {string} tool
 * @property {string[]} ruleIds
 * @property {string} summary    one-line reason shown to the model
 * @property {string} modelText  full model-facing error text (without "Error: " prefix)
 * @property {string} [logText]  human-facing single line for logs
 */

function severityRank(sev) {
  return sev === 'critical' ? 0 : 1
}

/** Deduplicate findings, keep the most severe first, deterministic order. */
export function selectFindings(findings) {
  const seen = new Set()
  const unique = []
  for (const f of findings) {
    const key = `${f.ruleId}\u0000${f.evidence ?? ''}`
    if (seen.has(key)) continue
    seen.add(key)
    unique.push(f)
  }
  return unique.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.ruleId.localeCompare(b.ruleId))
}

/** Collapse whitespace and clip text for one-line summaries. */
function oneLine(text, max) {
  const t = String(text ?? '').replace(/\s+/g, ' ').trim()
  return t.length > max ? `${t.slice(0, max - 1)}…` : t
}

/**
 * Format the block-all mode denial.
 * Line 1 is also the collapsed Web GUI tool-row summary (`firstLine` of the result text),
 * so it directly names what was blocked without expanding the card.
 * @param {string} tool
 * @param {string} targetDescription
 * @returns {Verdict}
 */
export function blockAllVerdict(tool, targetDescription) {
  const targetShort = oneLine(targetDescription, 90) || '(no text)'
  const headline = `已拦截 ${tool}（block-all 模式，未执行）：${targetShort}`
  const summary = `${PREFIX} 已拦截 ${tool} 调用（${targetDescription}）。`
  const modelText = [
    headline,
    `${PREFIX} 安全审查拦截了这次 ${tool} 调用，命令/脚本没有执行。`,
    '模式: block-all（拦截全部受审查的 shell 调用）',
    `被拦截目标: ${targetDescription}`,
    '处理建议: 如需执行，请让用户在配置中把 powershell-safety-valve 的 mode 改回 dangerous-only。',
  ].join('\n')
  return {
    allow: false,
    mode: 'block-all',
    tool,
    ruleIds: ['PWSH.VALVE_BLOCK_ALL'],
    summary,
    modelText,
    logText: `BLOCK_ALL ${tool} :: ${targetDescription}`,
  }
}

/**
 * Format dangerous-only denial from findings.
 * Line 1 becomes the collapsed Web GUI tool-row error summary, so it names the rule ID,
 * rule title, and concrete evidence up front; the expanded Output shows the structured list.
 * @param {string} tool
 * @param {any[]} findings
 * @param {string} [extraLog]
 * @param {string} [mode]
 * @returns {Verdict}
 */
export function dangerousVerdict(tool, findings, extraLog, mode = 'dangerous-only') {
  const selected = selectFindings(findings)
  const ruleIds = [...new Set(selected.map(f => f.ruleId))]
  const primary = selected[0] || { ruleId: 'PWSH.UNPARSEABLE', severity: 'high', title: '未知规则', evidence: '' }
  const primaryTitle = primary.title || ruleMeta(primary.ruleId).title
  const primaryLabel = `${primary.ruleId}（${primaryTitle}）`
  const rulePart = ruleIds.length > 1 ? `${primaryLabel} 等 ${ruleIds.length} 类规则` : primaryLabel
  const evShort = oneLine(primary.evidence, 90)
  const headline = `已拦截 ${tool}（未执行）：${rulePart}${evShort ? `｜证据: ${evShort}` : ''}`
  const summary = `${PREFIX} 已拦截危险的 ${tool} 调用：${primary.ruleId}（${primary.title}）`
  const detailItems = selected.slice(0, 6).map((f, i) => {
    const title = f.title || ruleMeta(f.ruleId).title
    const where = f.line ? ` @L${f.line}` : ''
    const head = `  ${i + 1}. [${String(f.severity).toUpperCase()}] ${f.ruleId}${where} — ${title}`
    const lines = [head, `     证据: ${oneLine(f.evidence, 300)}`]
    const desc = f.description ? String(f.description).replace(/\s+/g, ' ').trim() : ''
    if (desc) lines.push(`     说明: ${desc}`)
    return lines.join('\n')
  })
  if (selected.length > 6) detailItems.push(`  … 其余 ${selected.length - 6} 处命中已省略`)
  const modelText = [
    headline,
    `${PREFIX} 安全审查拦截了这次 ${tool} 调用，命令/脚本没有执行。`,
    `模式: ${mode}`,
    `命中规则（${selected.length} 处，共 ${ruleIds.length} 类）:`,
    ...detailItems,
    '处理建议: 不要原样重试或改写绕过；请改为安全的等价操作，或向用户说明该操作被安全策略拒绝。',
  ].join('\n')
  return {
    allow: false,
    mode,
    tool,
    ruleIds,
    findings: selected,
    summary,
    modelText,
    logText: `DENY ${tool} ${ruleIds.join(',')} :: ${(extraLog ?? primary.evidence ?? '').replace(/\s+/g, ' ').slice(0, 300)}`,
  }
}

/** Whether a shell-ish tool name should be reviewed at all. */
export function isReviewedTool(toolName) {
  return SHELL_TOOLS.has(toolName) || INTERACTIVE_TOOLS.has(toolName) || toolName === PTC_TOOL
}

/**
 * Extract the text to analyze from a tool call.
 * @param {string} toolName
 * @param {unknown} args
 * @returns {{ kind: 'command'|'terminal'|'ptc'|'unknown', text: string|null }}
 */
export function extractTarget(toolName, args) {
  const a = args !== null && typeof args === 'object' ? args : {}
  if (SHELL_TOOLS.has(toolName)) {
    const field = SHELL_TOOLS.get(toolName)
    const value = a[field]
    if (typeof value !== 'string') return { kind: 'command', text: null }
    return { kind: 'command', text: value }
  }
  if (toolName === 'terminal_send') {
    const text = typeof a.text === 'string' ? a.text : null
    const submit = a.submit !== false
    return { kind: 'terminal', text, submit }
  }
  if (toolName === 'terminal_open') {
    return { kind: 'terminal', text: null }
  }
  if (toolName === PTC_TOOL) {
    const code = typeof a.code === 'string' ? a.code : null
    return { kind: 'ptc', text: code }
  }
  return { kind: 'unknown', text: null }
}

/**
 * Static pre-scan of PTC `run_code` programs for shell execution with literal commands.
 * @param {string} code
 * @param {{ protectedTargets?: any, workdir?: string }} [options]
 * @returns {any[]} findings
 */
export function scanPtcProgram(code, options = {}) {
  const findings = []
  if (typeof code !== 'string' || code.length === 0) return findings
  // Self-protection findings are collected regardless of mode and even for non-literal programs.
  if (options.protectedTargets && options.includeValveTamper !== false) {
    for (const f of scanPtcForValveTamper(code, options.protectedTargets)) {
      if (isRuleEnabled(options.moduleStates, f.ruleId)) findings.push(f)
    }
  }
  const add = (ruleId, evidence) => {
    if (!isRuleEnabled(options.moduleStates, ruleId)) return
    const meta = ruleMeta(ruleId)
    findings.push({ ruleId, severity: meta.severity, category: meta.category, title: meta.title, description: meta.description, evidence: String(evidence).slice(0, 200), line: null })
  }
  // Direct process spawning (bypasses the tool pipeline entirely).
  if (/\b(?:child_process|node:child_process)\b/.test(code) || /\b(?:execSync|spawnSync|execFileSync|spawn|execFile|fork)\s*\(/.test(code)) {
    add('PWSH.DYNAMIC_EXEC', 'run_code 直接使用 child_process / 进程 API，绕过工具审查')
  }
  // Literal pwsh/bash tool calls inside the program.
  const callRe = /\b(pwsh|bash)\s*\(\s*(\{[\s\S]*?\}|\{[\s\S]*?\})?\s*\)/g
  for (const m of code.matchAll(callRe)) {
    const body = m[0]
    const lit = /\bcommand\s*:\s*(['"`])((?:\\.|(?!\1)[\s\S])*?)\1/.exec(body)
    if (lit) {
      const text = unescapeJsLiteral(lit[2])
      const st = createState({
        language: m[1] === 'bash' ? 'bash' : 'pwsh',
        protectedTargets: options.protectedTargets,
        workdir: options.workdir,
        moduleStates: options.moduleStates,
      })
      analyzeSource(text, st)
      for (const f of st.findings) add(f.ruleId, `run_code 内联 ${m[1]} 调用: ${f.evidence}`)
    } else {
      add('PWSH.DYNAMIC_EXEC', `run_code 内联 ${m[1]} 调用的 command 不是字面量，无法静态审查`)
    }
  }
  return findings
}

function unescapeJsLiteral(s) {
  return s.replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\'/g, "'").replace(/\\\\/g, '\\')
}

/**
 * Produce the structured error identity for a denial.
 * @param {Verdict} verdict
 */
export function verdictInfo(verdict) {
  return {
    name: ERROR_NAME,
    code: ERROR_CODE,
    reason: verdict.ruleIds.join(','),
  }
}

/**
 * Analyze a single command text and return findings (helper for tests & tooling).
 * @param {string} text
 * @param {{ language?: 'pwsh'|'bash', readScript?: Function, maxInputChars?: number, maxAnalysisDepth?: number, protectedTargets?: any, workdir?: string }} [options]
 */
export function analyzeCommandText(text, options = {}) {
  const state = createState(options)
  analyzeSource(text, state)
  // Bash text never reaches the PowerShell repair path, but the same safety rule set is applied.
  // The lightweight valve self-protection text scan stays as a second, independent pass for
  // shells whose general analyzer rules differ from the PowerShell cmdlet vocabulary.
  if (options.protectedTargets && (options.language === 'bash' || options.valveOnly === true)) {
    const hit = scanValveTamperText(text, options.protectedTargets, options.workdir)
    if (hit && isRuleEnabled(options.moduleStates, hit.ruleId)) state.findings.push(hit)
  }
  return selectFindings(state.findings).filter(f => isRuleEnabled(options.moduleStates, f.ruleId))
}

/**
 * Check whether findings contain any blocking rule.
 * @param {any[]} findings
 */
export function hasBlocking(findings) {
  return findings.some(f => BLOCKING_SEVERITIES.has(ruleMeta(f.ruleId).severity))
}
