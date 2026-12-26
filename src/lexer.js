/**
 * Tolerant PowerShell lexer for static analysis.
 *
 * It never executes or evaluates anything. Its only job is to turn source text into a flat
 * token stream good enough to recover command names, arguments, string literals and grouping,
 * including common obfuscation (backtick escapes, quotes, here-strings, comments).
 */

const WORD_DELIMITERS = new Set([
  ' ', '\t', '\f', '\v', '\r', '\n', '\u00a0', '\u3000',
  '|', ';', '(', ')', '{', '}', ',', "'", '"', '&', '=', '+', '<', '>',
])

const OP_CHARS = new Set(['|', ';', '(', ')', '{', '}', ',', '&', '=', '+', '-', '<', '>', '!', '[', ']'])

const MAX_TYPE_LITERAL = 256

function isDigit(c) {
  return c >= '0' && c <= '9'
}

function isDelimiter(c) {
  return WORD_DELIMITERS.has(c)
}

function decodeDoubleEscape(src, i) {
  // src[i] === '`'
  const next = src[i + 1]
  if (next === undefined) return { text: '', next: i + 1 }
  if (next === 'u' && src[i + 2] === '{') {
    const close = src.indexOf('}', i + 3)
    if (close > i + 3 && close - i < 16) {
      const hex = src.slice(i + 3, close)
      if (/^[0-9a-fA-F]+$/.test(hex)) {
        const code = parseInt(hex, 16)
        if (code <= 0x10ffff) return { text: String.fromCodePoint(code), next: close + 1 }
      }
    }
  }
  const map = {
    '0': '\0', a: '\x07', b: '\b', e: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v',
  }
  if (Object.hasOwn(map, next)) return { text: map[next], next: i + 2 }
  // `` `" `$ `` `' `` `` and any other escaped character stand for themselves.
  return { text: next, next: i + 2 }
}

/**
 * @typedef {Object} Token
 * @property {'word'|'string'|'var'|'param'|'op'|'newline'|'number'} type
 * @property {string} text raw source slice
 * @property {string} value decoded value (strings: content; words/params: backticks removed)
 * @property {number} start
 * @property {number} end
 * @property {number} line
 * @property {boolean} [hasVar] string/word contains an unescaped variable reference
 * @property {'single'|'double'|'here-single'|'here-double'} [quote]
 */

/**
 * Tokenize PowerShell source.
 * @param {string} src
 * @returns {Token[]}
 */
export function tokenize(src) {
  const tokens = []
  let i = 0
  let line = 1
  const n = src.length

  const emit = (type, start, end, value, extra) => {
    tokens.push({ type, text: src.slice(start, end), value, start, end, line, ...extra })
  }

  while (i < n) {
    const c = src[i]

    if (c === ' ' || c === '\t' || c === '\f' || c === '\v' || c === '\u00a0' || c === '\u3000') { i++; continue }

    if (c === '\r' || c === '\n') {
      const start = i
      if (c === '\r' && src[i + 1] === '\n') i++
      i++
      emit('newline', start, i, '\n')
      line++
      continue
    }

    // Line comment
    if (c === '#') {
      while (i < n && src[i] !== '\n' && src[i] !== '\r') i++
      continue
    }

    // Block comment <# ... #>
    if (c === '<' && src[i + 1] === '#') {
      i += 2
      while (i < n && !(src[i] === '#' && src[i - 1] === '>')) {
        if (src[i] === '\n') line++
        i++
      }
      if (i < n) i++
      continue
    }

    // Backtick outside a word: line continuation or escaped char starting a word
    if (c === '`') {
      let j = i + 1
      while (j < n && (src[j] === ' ' || src[j] === '\t')) j++
      if (src[j] === '\r' || src[j] === '\n') {
        if (src[j] === '\r' && src[j + 1] === '\n') j++
        j++
        line++
        i = j
        continue
      }
      // fall through to word scan
    }

    // Single-quoted string
    if (c === "'" || (c === '@' && src[i + 1] === "'" && /^@'\s*\r?\n/.test(src.slice(i, i + 8)))) {
      const here = c === '@'
      const start = i
      const startLine = line
      let value = ''
      if (here) {
        while (i < n && src[i] !== '\n') i++
        i++ // past '\n'
        line++
        while (i < n) {
          if (src[i] === '\n') line++
          if (src[i] === "'" && src[i - 1] === '\n' && src[i - 2] === '\r' && src[i + 1] === '@') { i += 2; break }
          if (src[i] === "'" && src[i - 1] === '\n' && src[i + 1] === '@') {
            // value currently ends with '\n'
            value = value.slice(0, -1)
            i += 2
            break
          }
          value += src[i]
          i++
        }
      } else {
        i++
        while (i < n) {
          if (src[i] === "'") {
            if (src[i + 1] === "'") { value += "'"; i += 2; continue }
            i++
            break
          }
          if (src[i] === '\n') line++
          value += src[i]
          i++
        }
      }
      tokens.push({ type: 'string', text: src.slice(start, i), value, start, end: i, line: startLine, quote: here ? 'here-single' : 'single', hasVar: false })
      continue
    }

    // Double-quoted string / here-string
    if (c === '"' || (c === '@' && src[i + 1] === '"' && /^@"\s*\r?\n/.test(src.slice(i, i + 8)))) {
      const here = c === '@'
      const start = i
      const startLine = line
      let value = ''
      let hasVar = false
      if (here) {
        while (i < n && src[i] !== '\n') i++
        i++
        line++
        while (i < n) {
          if (src[i] === '\n') line++
          if (src[i] === '"' && src[i + 1] === '@' && src[i - 1] === '\n') {
            if (value.endsWith('\n')) value = value.slice(0, -1)
            i += 2
            break
          }
          value += src[i]
          i++
        }
        hasVar = /`?\$[A-Za-z_{]/.test(value) && /(^|[^`])\$(?:[A-Za-z_{]|\\$)/.test(value)
      } else {
        i++
        while (i < n) {
          const ch = src[i]
          if (ch === '`') {
            const d = decodeDoubleEscape(src, i)
            value += d.text
            i = d.next
            continue
          }
          if (ch === '"') {
            if (src[i + 1] === '"') { value += '"'; i += 2; continue }
            i++
            break
          }
          if (ch === '$') {
            const nx = src[i + 1]
            if (nx !== undefined && (/[A-Za-z_{(\[]/.test(nx) || nx === '?' || nx === '^')) {
              if (nx !== '(') hasVar = true
            }
          }
          if (ch === '\n') line++
          value += ch
          i++
        }
      }
      tokens.push({ type: 'string', text: src.slice(start, i), value, start, end: i, line: startLine, quote: here ? 'here-double' : 'double', hasVar })
      continue
    }

    // Variables and subexpressions starting with $
    if (c === '$') {
      const start = i
      const startLine = line
      if (src[i + 1] === '(') { i += 2; emit('op', start, i, '$('); continue }
      if (src[i + 1] === '{') {
        let j = i + 2
        while (j < n && src[j] !== '}' && src[j] !== '\n') j++
        if (src[j] === '}') j++
        i = j
        const text = src.slice(start, i)
        emit('var', start, i, text.toLowerCase())
        continue
      }
      const rest = src.slice(i, Math.min(n, i + 400))
      const m = /^\$(?:(?:global|script|local|private|using|env|variable|function|alias):)?[A-Za-z_][A-Za-z0-9_]*|^\$[_?^$]|^\$[0-9]+/.exec(rest)
      if (m) {
        i += m[0].length
        const after = src[i]
        // Path-like or member-like continuation stays in one word, e.g. $env:SystemRoot\System32 or $_.Kill()
        if (i < n && after !== undefined && !isDelimiter(after) && after !== '`') {
          const cont = scanWord(src, i)
          i = cont.end
          const text = src.slice(start, i)
          emit('word', start, i, text.replaceAll('`', '').toLowerCase(), { hasVar: true })
        } else {
          tokens.push({ type: 'var', text: src.slice(start, i), value: src.slice(start, i).toLowerCase(), start, end: i, line: startLine })
        }
        continue
      }
      // bare '$' — treat as word
      i++
      emit('word', start, i, '$')
      continue
    }

    // Splat / array / hashtable introducers
    if (c === '@') {
      const next = src[i + 1]
      if (next === '(') { const start = i; i += 2; emit('op', start, i, '@('); continue }
      if (next === '{') { const start = i; i += 2; emit('op', start, i, '@{'); continue }
      const start = i
      i++
      while (i < n && !isDelimiter(src[i]) && src[i] !== '\n' && src[i] !== '\r') i++
      emit('word', start, i, src.slice(start, i).toLowerCase())
      continue
    }

    // Type literal or attribute: [ScriptBlock]::Create(...)  [Math]::Abs(...)
    if (c === '[') {
      const start = i
      const close = src.indexOf(']', i + 1)
      if (close > i && close - i < MAX_TYPE_LITERAL) {
        let j = close + 1
        if (src[j] === ':' && src[j + 1] === ':') {
          j += 2
          while (j < n && /[A-Za-z0-9_]/.test(src[j])) j++
        }
        if (j === close + 1) {
          // standalone type literal / attribute; keep just the bracket content
        }
        i = j
        emit('word', start, i, src.slice(start, i).toLowerCase())
        continue
      }
      // fallthrough: treat '[' as operator
    }

    // Redocumentation-style cmd switches: /c /f /s /q /A /-R etc. (only when not part of a path like C:/foo or ./x)
    if (c === '/' && i + 1 < n && /[A-Za-z?]/.test(src[i + 1])) {
      const start = i
      let j = i + 1
      while (j < n && /[A-Za-z0-9?_-]/.test(src[j])) j++
      const after = src[j]
      if (after === undefined || after === ' ' || after === '\t' || after === '\r' || after === '\n' || after === '"' || after === "'" || after === ';' || after === '|' || after === ')') {
        i = j
        const text = src.slice(start, i)
        emit('word', start, i, text.toLowerCase(), { original: text, slashSwitch: true })
        continue
      }
    }

    // Parameters and dash operators
    if (c === '-') {
      const start = i
      const next = src[i + 1]
      // cmd/argv-style numeric switches like `kill -9` count as parameters.
      if (next !== undefined && /[0-9]/.test(next)) {
        let j = i + 1
        while (j < n && /[0-9]/.test(src[j])) j++
        if (j >= n || isDelimiter(src[j]) || src[j] === '`') {
          i = j
          const text = src.slice(start, i)
          emit('param', start, i, text, { paramName: text.slice(1) })
          continue
        }
      }
      if (next !== undefined && /[A-Za-z_?]/.test(next)) {
        const scanned = scanWord(src, i + 1)
        i = scanned.end
        const raw = ('-' + scanned.value).toLowerCase()
        const colon = raw.indexOf(':')
        const paramName = colon === -1 ? raw.slice(1) : raw.slice(1, colon)
        const inline = colon === -1 ? undefined : raw.slice(colon + 1)
        emit('param', start, i, raw, { paramName, paramInlineValue: inline })
        continue
      }
      if (next === '-' ) { i += 2; emit('op', start, i, '--'); continue }
      if (next === '=') { i += 2; emit('op', start, i, '-='); continue }
      if (next === '-') { i += 2; emit('op', start, i, '--'); continue }
      i++
      emit('op', start, i, '-')
      continue
    }

    // Operators and punctuation
    if (c === '+') {
      const start = i
      if (src[i + 1] === '=') { i += 2; emit('op', start, i, '+='); continue }
      if (src[i + 1] === '+') { i += 2; emit('op', start, i, '++'); continue }
      i++
      emit('op', start, i, '+')
      continue
    }
    if (c === '&') {
      const start = i
      if (src[i + 1] === '&') { i += 2; emit('op', start, i, '&&'); continue }
      i++
      emit('op', start, i, '&')
      continue
    }
    if (c === '|') {
      const start = i
      if (src[i + 1] === '|') { i += 2; emit('op', start, i, '||'); continue }
      i++
      emit('op', start, i, '|')
      continue
    }
    if (c === '>') {
      const start = i
      if (src[i + 1] === '>') { i += 2; emit('op', start, i, '>>'); continue }
      i++
      emit('op', start, i, '>')
      continue
    }
    if (c === '<') {
      const start = i
      i++
      emit('op', start, i, '<')
      continue
    }
    if (c === '=' && src[i + 1] === '=') {
      const start = i
      i += 2
      emit('op', start, i, '==')
      continue
    }
    if (OP_CHARS.has(c)) {
      const start = i
      i++
      emit('op', start, i, c)
      continue
    }

    // Redirections like 2>, 2>>, 2>&1, *>, *>&1, 3> ...
    if ((c === '*' || isDigit(c)) && (src[i + 1] === '>' || (isDigit(c) && src[i + 1] !== undefined && /[0-9]?[>&]/.test(src.slice(i + 1, i + 3))))) {
      const start = i
      const m = /^(?:[0-9*])?(?:>>?)(?:&[12])?|^[0-9]+>&[12]/.exec(src.slice(i, i + 6))
      if (m && m[0].includes('>')) {
        i += m[0].length
        emit('op', start, i, m[0])
        continue
      }
    }

    // Bare word / number / path / command name
    {
      const start = i
      const startLine = line
      const before = i
      const scanned = scanWord(src, i)
      i = scanned.end
      if (i === before) {
        // Unknown single character; consume it as a word to guarantee progress.
        i++
        emit('word', start, i, c.toLowerCase())
        continue
      }
      const text = src.slice(start, i)
      const hasBacktick = scanned.hadBacktick
      const type = isDigit(c) ? 'number' : 'word'
      emit(type, start, i, (hasBacktick ? scanned.value : text).toLowerCase(), { hasVar: scanned.hasVar, original: text })
      void startLine
      continue
    }
  }

  return tokens
}

/**
 * Scan a bare word starting at `start`.
 * @param {string} src
 * @param {number} start
 */
function scanWord(src, start) {
  const n = src.length
  let i = start
  let value = ''
  let hasVar = false
  let hadBacktick = false
  while (i < n) {
    const c = src[i]
    if (c === '`') {
      const nx = src[i + 1]
      if (nx === undefined) { i++; break }
      if (nx === '\r' || nx === '\n') {
        i++
        if (src[i] === '\r') i++
        if (src[i] === '\n') i++
        continue
      }
      hadBacktick = true
      value += nx
      i += 2
      continue
    }
    if (c === '$') {
      const m = /^\$(?:(?:global|script|local|private|using|env|variable|function|alias):)?[A-Za-z_][A-Za-z0-9_]*|^\$[_?^$]|^\$[0-9]+/.exec(src.slice(i, i + 200))
      if (m) {
        hasVar = true
        value += m[0]
        i += m[0].length
        continue
      }
    }
    if (isDelimiter(c)) break
    value += c
    i++
  }
  return { end: i, value, hasVar, hadBacktick }
}
