/** Conservative repairs for common PowerShell 5.1 agent mistakes. */
import { tokenize } from './lexer.js'

export function repairPowerShell51(source) {
  if (typeof source !== 'string' || source.length === 0) return { command: source, changes: [] }
  let command = source
  const changes = []
  {
    const lines = command.split(/(?<=\n)/)
    let here = ''
    command = lines.map((line) => {
      const body = line.replace(/\r?\n$/, '')
      if (!here) { const open = /@(['"])[ \t]*$/.exec(body); if (open) here = open[1]; return line }
      const token = here === "'" ? "'@" : '"@'
      const close = new RegExp('^([ \\t]*)' + token + '[ \\t]*$').exec(body)
      if (!close) return line
      here = ''
      if (close[1].length === 0) return line
      changes.push('移除 here-string 结束符前的缩进')
      return token + line.slice(body.length)
    }).join('')
  }

  // Everything inside a here-string is data. Later repairs must never rewrite its
  // body, even when it looks like a command chain, an export, or a null redirect.
  let lines = command.split(/(?<=\n)/)
  const protectedLines = markHereStringLines(lines)

  // Narrow, semantics-preserving Bash/POSIX one-liners. Only complete standalone
  // lines are considered; complex pipelines, assignments and quoted data stay untouched.
  lines = lines.map((line, index) => {
    if (protectedLines[index]) return line
    const body = line.replace(/\r?\n$/, '')
    const ending = line.slice(body.length)
    const repaired = repairSimpleBashLine(body)
    if (!repaired) return line
    changes.push(repaired.note)
    return repaired.body + ending
  })

  // PowerShell 7 multi-segment Join-Path -> nested Windows PowerShell 5.1 form.
  lines = lines.map((line, index) => {
    if (protectedLines[index]) return line
    const body = line.replace(/\r?\n$/, '')
    const ending = line.slice(body.length)
    const repaired = rewriteJoinPathLine(body)
    if (!repaired) return line
    changes.push(repaired.note)
    return repaired.body + ending
  })

  // PowerShell 6+/7 -AsByteStream has a direct 5.1 equivalent for the content cmdlets.
  lines = lines.map((line, index) => {
    if (protectedLines[index]) return line
    const body = line.replace(/\r?\n$/, '')
    const ending = line.slice(body.length)
    const repaired = rewriteAsByteStream(body)
    if (repaired === null) return line
    changes.push('将 -AsByteStream 改为 PowerShell 5.1 的 -Encoding Byte')
    return repaired + ending
  })

  lines = lines.map((line, index) => {
    if (protectedLines[index]) return line
    const body = line.replace(/\r?\n$/, '')
    const ending = line.slice(body.length)
    return body.replace(/^([ \t]*)export[ \t]+([A-Za-z_][A-Za-z0-9_]*)=([A-Za-z0-9_.:\/\-]+)[ \t]*$/, (_m, indent, name, value) => {
      changes.push('将简单 Bash export 赋值改为 PowerShell 环境变量赋值')
      return indent + '$env:' + name + " = '" + value.replaceAll("'", "''") + "'"
    }) + ending
  })

  lines = lines.map((line, index) => {
    if (protectedLines[index]) return line
    if (line.includes("'") || line.includes('"')) return line
    return line.replace(/(^|[ \t])(2?>{1,2})[ \t]*\/dev\/null\b/g, (_m, lead, redirect) => {
      changes.push('将 /dev/null 重定向改为 PowerShell $null')
      return lead + redirect + ' $null'
    })
  })

  for (let i = 0; i < lines.length - 1; i++) {
    if (protectedLines[i] || protectedLines[i + 1]) continue
    const combined = lines[i] + lines[i + 1]
    const match = /([^\r\n]*[ \t])\\[ \t]*(\r?\n[ \t]*-[A-Za-z])/.exec(combined)
    if (!match) continue
    const before = match[1]
    if ((before.match(/'/g) ?? []).length % 2 || (before.match(/"/g) ?? []).length % 2) continue
    changes.push('将明确的 Bash 行续接改为 PowerShell 反引号')
    const replaced = combined.slice(0, match.index) + before + String.fromCharCode(96) + match[2] + combined.slice(match.index + match[0].length)
    const replacementLines = replaced.split(/(?<=\n)/)
    if (replacementLines.length === 2) lines.splice(i, 2, replacementLines[0], replacementLines[1])
  }

  command = lines.map((line, index) => {
    if (protectedLines[index] || line === '\n' || line === '\r\n' || /[{}#]/.test(line)) return line
    const body = line.replace(/\r?\n$/, '')
    const ending = line.slice(body.length)
    let quote = '', at = -1, op = ''
    for (let i = 0; i < body.length - 1; i++) {
      const c = body[i]
      if (quote === "'") { if (c === "'") quote = ''; continue }
      if (quote === '"') { if (c.charCodeAt(0) === 96) { i++; continue } if (c === '"') quote = ''; continue }
      if (c === "'" || c === '"') { quote = c; continue }
      if ((c === '&' && body[i + 1] === '&') || (c === '|' && body[i + 1] === '|')) { if (at >= 0) return line; at = i; op = body.slice(i, i + 2); i++ }
    }
    if (at < 0 || quote) return line
    const left = body.slice(0, at).trim(), right = body.slice(at + 2).trim()
    if (!left || !right || /[{};&|]/.test(left) || /[{};&|]/.test(right)) return line
    changes.push('将简单命令链改写为 PowerShell 5.1 条件执行')
    let variable = '$__dshChainOk', n = 1
    while (command.includes(variable)) variable = '$__dshChainOk' + n++
    // For `&&`, a skipped right-hand side must not turn a failed left-hand side into
    // exit code 0. SetShouldExit keeps the native non-zero exit without aborting any
    // following statements (unlike `exit 1`).
    const tail = op === '&&' ? ' } else { $host.SetShouldExit(1) }' : ' }'
    return left + '; ' + variable + ' = $?; ' + (op === '&&' ? 'if (' : 'if (-not ') + variable + ') { ' + right + tail + ending
  }).join('')

  return { command, changes: [...new Set(changes)] }
}

/** Mark every line that is part of a here-string, including its opening and closing lines. */
function markHereStringLines(lines) {
  const protectedLines = new Array(lines.length).fill(false)
  let here = ''
  for (let i = 0; i < lines.length; i++) {
    const body = lines[i].replace(/\r?\n$/, '')
    if (!here) {
      const open = /@(['"])[ \t]*$/.exec(body)
      if (open) {
        here = open[1]
        protectedLines[i] = true
      }
      continue
    }
    protectedLines[i] = true
    const token = here === "'" ? "'@" : '"@'
    if (new RegExp('^[ \\t]*' + token + '[ \\t]*$').test(body)) here = ''
  }
  return protectedLines
}

/** True when any unquoted character is in `chars` (single/double quotes are respected). */
function hasUnquotedAny(text, chars) {
  let quote = ''
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quote === "'") { if (c === "'") quote = ''; continue }
    if (quote === '"') {
      if (c === '\\') { i++; continue }
      if (c === '"') quote = ''
      continue
    }
    if (c === "'" || c === '"') { quote = c; continue }
    if (chars.includes(c)) return true
  }
  return quote !== ''
}

/** A simple Bash operand: quoted literal, variable, or bare path/word without shell operators. */
function parseSimpleOperand(raw) {
  const s = String(raw ?? '').trim()
  if (s === '') return null
  if (/^'[^'\r\n]*'$/.test(s)) return s
  if (/^"[^"\r\n]*"$/.test(s)) {
    if (s.includes('`') || s.includes('$(')) return null
    return s
  }
  if (/^\$(?:[A-Za-z_][A-Za-z0-9_]*)(?::[A-Za-z_][A-Za-z0-9_]*)?$/.test(s)) return s
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(s)) return s
  if (/^[A-Za-z0-9_./:\\~-]+$/.test(s) && !s.startsWith('-')) return "'" + s.replaceAll("'", "''") + "'"
  return null
}

/** Build `Test-Path ...` for `[ -f/-d/-e path ]`; returns null for complex operands. */
function makeTestPathExpr(flag, rawPath) {
  const operand = parseSimpleOperand(rawPath)
  if (operand === null) return null
  let expr = 'Test-Path -LiteralPath ' + operand
  if (flag === '-f') expr += ' -PathType Leaf'
  else if (flag === '-d') expr += ' -PathType Container'
  else if (flag !== '-e') return null
  return expr
}

/** A single command without top-level statement, pipeline, redirection or script-block operators. */
function isSimpleCommandText(text) {
  const s = String(text ?? '').trim()
  if (s === '' || s.includes('\n') || s.includes('\r')) return false
  return !hasUnquotedAny(s, ';|&<>{}()')
}

/** Parse the optional path operand of `ls`; returns { arg, wildcard } or null. */
function parseLsOperand(raw) {
  const s = String(raw ?? '').trim()
  if (s === '') return null
  if (/^'[^'\r\n]*'$/.test(s) || /^"[^"\r\n]*"$/.test(s)) return { arg: s, wildcard: false }
  if (/^\$[A-Za-z_][A-Za-z0-9_:]*$/.test(s)) return { arg: s, wildcard: false }
  if (/^[A-Za-z0-9_.*?\\/~:-]+$/.test(s) && !s.startsWith('-')) {
    if (/[*?]/.test(s)) return { arg: s, wildcard: true }
    return { arg: "'" + s.replaceAll("'", "''") + "'", wildcard: false }
  }
  return null
}

/**
 * Repair complete, standalone benign Bash/POSIX lines with an unambiguous PowerShell 5.1 mapping:
 *   which name
 *   ls -l|-a|-la|-al [path]
 *   head -n N file / tail -n N file
 *   if [ -f|-d|-e path ]; then cmd; fi
 *   [ -f|-d|-e path ] && cmd   /   [ -f|-d|-e path ] || cmd
 * Anything else returns null and keeps the original line plus failure diagnostics.
 */
function repairSimpleBashLine(body) {
  const core = body.trim()
  if (core === '') return null
  const indent = body.slice(0, body.length - body.trimStart().length)
  const trailing = body.slice(body.trimEnd().length)
  const wrap = (text, note) => ({ body: indent + text + trailing, note })

  // `[ -d . ] && cmd` / `|| cmd`: must become a real PowerShell `if`, because
  // Test-Path returns False without making `$?` false.
  let m = /^\[\s+(-[fde])\s+(.+?)\s+\]\s*(&&|\|\|)\s*(.+)$/.exec(core)
  if (m) {
    const test = makeTestPathExpr(m[1], m[2])
    const right = m[4].trim()
    if (test === null || !isSimpleCommandText(right)) return null
    if (m[3] === '&&') return wrap(`if (${test}) { ${right} } else { $host.SetShouldExit(1) }`, '将 Bash 测试表达式改写为 PowerShell 条件执行')
    return wrap(`if (-not (${test})) { ${right} }`, '将 Bash 测试表达式改写为 PowerShell 条件执行')
  }

  // `if [ -f file ]; then cmd; fi`: one test, one branch, one simple command.
  m = /^if\s+\[\s+(-[fde])\s+(.+?)\s+\]\s*;\s*then\s+(.+?)\s*;\s*fi$/.exec(core)
  if (m) {
    const test = makeTestPathExpr(m[1], m[2])
    const cmd = m[3].trim()
    if (test === null || !isSimpleCommandText(cmd)) return null
    return wrap(`if (${test}) { ${cmd} }`, '将简单 Bash if 测试改写为 PowerShell if')
  }

  // `which node` -> `Get-Command node` (standalone, simple command name only).
  m = /^which[ \t]+([A-Za-z0-9_.-]+)$/.exec(core)
  if (m && !m[1].startsWith('-')) return wrap(`Get-Command ${m[1]}`, '将 which 改为 Get-Command')

  // `ls -l|-a|-la|-al [path]` -> `Get-ChildItem` (standalone only; output formatting differs).
  m = /^ls[ \t]+(-(?:la|al|l|a))(?:[ \t]+(.+))?$/.exec(core)
  if (m) {
    const flags = m[1]
    let target = null
    if (m[2] !== undefined) {
      target = parseLsOperand(m[2])
      if (target === null) return null
    }
    let out = 'Get-ChildItem'
    if (flags.includes('a')) out += ' -Force'
    if (target !== null) out += (target.wildcard ? ' -Path ' : ' -LiteralPath ') + target.arg
    return wrap(out, '将常见 ls 标志改写为 Get-ChildItem')
  }

  // `head -n N file` / `tail -n N file` -> Get-Content with a literal path.
  m = /^(head|tail)[ \t]+-n[ \t]+([1-9][0-9]*)[ \t]+(.+)$/.exec(core)
  if (m) {
    const operand = parseSimpleOperand(m[3])
    if (operand === null) return null
    const out = m[1] === 'head'
      ? `Get-Content -LiteralPath ${operand} -Encoding UTF8 -TotalCount ${m[2]}`
      : `Get-Content -LiteralPath ${operand} -Encoding UTF8 -Tail ${m[2]}`
    return wrap(out, `将 ${m[1]} 简单形式改写为 Get-Content`)
  }

  return null
}

/**
 * Rewrite a standalone/assignment `Join-Path a b c [d]` line into nested 5.1 Join-Path calls.
 * Only plain positional arguments (quoted strings, variables, bare words) are accepted.
 */
function rewriteJoinPathLine(body) {
  let tokens
  try { tokens = tokenize(body) } catch { return null }
  const sig = tokens.filter(t => t.type !== 'newline')
  if (sig.length < 4) return null

  // Split at top-level semicolons so `$p = Join-Path a b c; Use $p` is handled too.
  const segments = []
  let current = []
  let depth = 0
  for (const t of sig) {
    if (t.type === 'op') {
      if (['(', '{', '@('].includes(t.value)) depth++
      else if ([')', '}'].includes(t.value)) depth = Math.max(0, depth - 1)
      else if (t.value === ';' && depth === 0) { if (current.length) segments.push(current); current = []; continue }
    }
    current.push(t)
  }
  if (current.length) segments.push(current)

  const replacements = []
  for (const seg of segments) {
    let idx = 0
    if (seg[0].type === 'var' && seg[1]?.type === 'op' && seg[1].value === '=') idx = 2
    const cmd = seg[idx]
    if (!cmd || cmd.type !== 'word' || String(cmd.value ?? '').toLowerCase() !== 'join-path') continue
    const args = seg.slice(idx + 1)
    if (args.length < 3) continue
    if (args.some(a => !['string', 'var', 'word', 'number'].includes(a.type))) continue
    const last = args[args.length - 1]
    const segmentEnd = seg[seg.length - 1].end
    if (body.slice(last.end, segmentEnd).trim() !== '') continue
    const argTexts = args.map(a => body.slice(a.start, a.end))
    let expr = `Join-Path ${argTexts[0]} ${argTexts[1]}`
    for (let i = 2; i < argTexts.length; i++) expr = `Join-Path (${expr}) ${argTexts[i]}`
    replacements.push({ start: seg[0].start, end: last.end, text: body.slice(seg[0].start, cmd.start) + expr })
  }
  if (replacements.length === 0) return null
  let out = body
  for (const r of replacements.sort((a, b) => b.start - a.start)) out = out.slice(0, r.start) + r.text + out.slice(r.end)
  return { body: out, note: '将多段 Join-Path 改写为 PowerShell 5.1 嵌套形式' }
}

const BYTE_STREAM_CMDLETS = new Set(['get-content', 'set-content', 'add-content', 'gc', 'sc', 'ac', 'cat', 'type'])

/**
 * Replace exact `-AsByteStream` parameter tokens on Get/Set/Add-Content (and aliases) with
 * `-Encoding Byte`, unless the same command segment already specifies `-Encoding`.
 */
function rewriteAsByteStream(body) {
  let tokens
  try { tokens = tokenize(body) } catch { return null }
  const replacements = []
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type !== 'word') continue
    const cmd = String(t.value ?? '').toLowerCase()
    if (!BYTE_STREAM_CMDLETS.has(cmd)) continue
    let prev = null
    for (let j = i - 1; j >= 0; j--) { if (tokens[j].type !== 'newline') { prev = tokens[j]; break } }
    if (prev && !(prev.type === 'op' && ['=', ';', '|', '&&', '||', '(', '{', '&'].includes(prev.value))) continue
    let hasEncoding = false
    const hits = []
    for (let j = i + 1; j < tokens.length; j++) {
      const u = tokens[j]
      if (u.type === 'op' && ['|', ';', '&&', '||', ')', '}'].includes(u.value)) break
      if (u.type !== 'param') continue
      const name = String(u.paramName ?? '').toLowerCase()
      if (name === 'encoding') hasEncoding = true
      if (name === 'asbytestream' && u.paramInlineValue === undefined) hits.push(u)
    }
    if (hasEncoding) continue
    for (const u of hits) replacements.push({ start: u.start, end: u.end, text: '-Encoding Byte' })
  }
  if (replacements.length === 0) return null
  let out = body
  for (const r of replacements.sort((a, b) => b.start - a.start)) out = out.slice(0, r.start) + r.text + out.slice(r.end)
  return out
}
