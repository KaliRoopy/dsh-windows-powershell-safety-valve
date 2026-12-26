/**
 * Failure-time diagnostics for Windows PowerShell 5.1.
 *
 * DSH's pwsh tool reports a non-zero native exit as a normal tool result whose text
 * ends with `[exit code: N]` (the structured value also carries `exitCode`). This
 * module recognises the native error signatures that correspond to common Bash
 * syntax and PowerShell 7-only syntax, and returns concise hints that the plugin
 * prepends to the SAME result. It never rewrites the command, the exit code or the
 * original stdout/stderr.
 */
import { tokenize } from './lexer.js'

const MAX_HINTS = 3

const KNOWN_ERROR_IDS = [
  'CommandNotFoundException', 'NamedParameterNotFound', 'MissingArgument', 'MissingTypename',
  'InvalidEndOfLine', 'UnexpectedToken', 'AmbiguousParameterSet', 'AmbiguousParameter',
  'CannotConvertArgumentNoMessage', 'ParameterArgumentValidationError',
  'ParameterArgumentTransformationError', 'PathNotFound', 'ParameterBindingException',
  'PositionalParameterNotFound',
]

const COMMAND_SEPARATORS = new Set(['|', ';', '&&', '||', '(', '{', '&', '='])
const ARGUMENT_END_OPS = new Set(['|', ';', '&&', '||'])

// Unix `ls` flags that Windows PowerShell 5.1 does not understand. `ls -R` / `ls -r`
// are deliberately absent: those can resolve to Get-ChildItem's -Recurse abbreviation.
const UNIX_LS_FLAGS = new Set([
  '-l', '-a', '-la', '-al', '-lh', '-lah', '-lha', '-t', '-1', '-ltr', '-ltra', '-latr',
])

const PS7_CMDLETS = new Map([
  ['join-string', {
    hint: '`Join-String` 是 PowerShell 6.2+ / 7 才有的命令，5.1 不存在；请改用 `-join` 运算符，例如 `($items -join \',\')`。',
  }],
  ['test-json', {
    hint: '`Test-Json` 是 PowerShell 6.1+ / 7 才有的命令，5.1 不存在；请改用 `try { $null = $text | ConvertFrom-Json; $true } catch { $false }` 验证 JSON。',
  }],
  ['get-error', {
    hint: '`Get-Error` 是 PowerShell 7 才有的命令，5.1 不存在；请改用 `$Error[0] | Format-List * -Force`。',
  }],
  ['get-uptime', {
    hint: '`Get-Uptime` 是 PowerShell 6+ / 7 才有的命令，5.1 不存在；请改用 `(Get-CimInstance Win32_OperatingSystem).LastBootUpTime`。',
  }],
  ['convertfrom-markdown', {
    hint: '`ConvertFrom-Markdown` 是 PowerShell 6.1+ / 7 才有的命令，5.1 不存在；请改用专用 Markdown 模块或外部工具。',
  }],
  ['get-experimentalfeature', {
    hint: '`Get-ExperimentalFeature` 是 PowerShell 6.2+ / 7 才有的命令，5.1 不存在；请移除该调用。',
  }],
  ['remove-alias', {
    hint: '`Remove-Alias` 是 PowerShell 6+ / 7 才有的命令，5.1 不存在；请改用 `Remove-Item -LiteralPath Alias:\\<名称> -Force`。',
  }],
  ['start-threadjob', {
    hint: '`Start-ThreadJob` 不是 Windows PowerShell 5.1 默认自带的命令（需另装 ThreadJob 模块）；可改用 `Start-Job`（独立进程，开销更大）或 Runspace Pool。',
  }],
])

const PS7_ONLY_PARAMS = [
  {
    commands: new Set(['convertfrom-json']),
    param: '-ashashtable',
    errorIds: ['NamedParameterNotFound'],
    hint: '`ConvertFrom-Json -AsHashtable` 是 PowerShell 6+ / 7 参数，5.1 不支持；请移除 `-AsHashtable`，再手动把 `PSObject.Properties` 转成哈希表，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['convertfrom-json']),
    param: '-depth',
    errorIds: ['NamedParameterNotFound'],
    hint: '`ConvertFrom-Json -Depth` 是 PowerShell 6+ / 7 参数，5.1 不支持；请移除 `-Depth`，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['convertfrom-json']),
    param: '-noenumerate',
    errorIds: ['NamedParameterNotFound'],
    hint: '`ConvertFrom-Json -NoEnumerate` 是 PowerShell 7 参数，5.1 不支持；请移除 `-NoEnumerate`，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['convertto-json']),
    param: '-escapehandling',
    errorIds: ['NamedParameterNotFound'],
    hint: '`ConvertTo-Json -EscapeHandling` 是 PowerShell 6.2+ / 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['convertto-json']),
    param: '-enumsasstrings',
    errorIds: ['NamedParameterNotFound'],
    hint: '`ConvertTo-Json -EnumsAsStrings` 是 PowerShell 6+ / 7 参数，5.1 不支持；请移除该参数，或先手动把枚举值转成字符串，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['convertto-json']),
    param: '-noenumerate',
    errorIds: ['NamedParameterNotFound'],
    hint: '`ConvertTo-Json -NoEnumerate` 是 PowerShell 6+ / 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['measure-object']),
    param: '-standarddeviation',
    errorIds: ['NamedParameterNotFound'],
    hint: '`Measure-Object -StandardDeviation` 是 PowerShell 6+ / 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['sort-object']),
    param: '-stable',
    errorIds: ['NamedParameterNotFound'],
    hint: '`Sort-Object -Stable` 是 PowerShell 6.1+ / 7 参数，5.1 不支持；请移除 `-Stable`，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['get-content', 'set-content', 'add-content', 'gc', 'cat', 'type', 'sc', 'ac']),
    param: '-asbytestream',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-AsByteStream` 是 PowerShell 6+ / 7 参数，5.1 不支持；请改用 `-Encoding Byte`（例如 `Get-Content -Encoding Byte -ReadCount 0`、`Set-Content -Encoding Byte`）。',
  },
  {
    commands: new Set(['invoke-restmethod', 'invoke-webrequest']),
    param: '-skipcertificatecheck',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-SkipCertificateCheck` 是 PowerShell 6+ / 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod', 'invoke-webrequest']),
    param: '-skiphttperrorcheck',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-SkipHttpErrorCheck` 是 PowerShell 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod', 'invoke-webrequest']),
    param: '-statuscodevariable',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-StatusCodeVariable` 是 PowerShell 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod', 'invoke-webrequest']),
    param: '-skipheadervalidation',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-SkipHeaderValidation` 是 PowerShell 6+ / 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod', 'invoke-webrequest']),
    param: '-noproxy',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-NoProxy` 是 PowerShell 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod', 'invoke-webrequest']),
    param: '-preserveauthorizationonredirect',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-PreserveAuthorizationOnRedirect` 是 PowerShell 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod', 'invoke-webrequest']),
    param: '-responseheadersvariable',
    errorIds: ['NamedParameterNotFound'],
    hint: '`-ResponseHeadersVariable` 是 PowerShell 7 参数，5.1 不支持；请移除该参数，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod']),
    param: '-authentication',
    errorIds: ['NamedParameterNotFound'],
    hint: '`Invoke-RestMethod -Authentication` 是 PowerShell 6+ / 7 参数，5.1 不支持；请改用 `-Headers @{ Authorization = \'Bearer <token>\' }` 或 `-Credential`。',
  },
  {
    commands: new Set(['invoke-restmethod']),
    param: '-token',
    errorIds: ['NamedParameterNotFound'],
    hint: '`Invoke-RestMethod -Token` 是 PowerShell 6+ / 7 参数，5.1 不支持；请改用 `-Headers @{ Authorization = \'Bearer <token>\' }`。',
  },
  {
    commands: new Set(['invoke-restmethod']),
    param: '-form',
    errorIds: ['NamedParameterNotFound'],
    hint: '`Invoke-RestMethod -Form` 是 PowerShell 6.1+ / 7 参数，5.1 不支持；请手动构造 `-Body` 与 `-ContentType`，或改用 PowerShell 7。',
  },
  {
    commands: new Set(['invoke-restmethod']),
    param: '-multipartform',
    errorIds: ['NamedParameterNotFound'],
    hint: '`Invoke-RestMethod -MultipartForm` 是 PowerShell 6.1+ / 7 参数，5.1 不支持；请手动构造 multipart `-Body` 与 `-ContentType`，或改用 PowerShell 7。',
  },
]

/** @param {any} token */
function tokenValue(token) {
  return typeof token?.value === 'string' ? token.value : ''
}

/** @param {any} token */
function isExpressionEnd(token) {
  if (!token) return false
  if (token.type === 'var' || token.type === 'string' || token.type === 'number') return true
  if (token.type === 'op' && (token.value === ')' || token.value === '}' || token.value === ']')) return true
  return token.type === 'word'
}

/**
 * Whether a token is in a position where PowerShell would look for a command name.
 * Strings and comments never become `word` tokens, so quoted text cannot match here.
 */
function isCommandPosition(tokens, index) {
  if (index === 0) return true
  const prev = tokens[index - 1]
  if (!prev) return true
  if (prev.type === 'newline') return true
  return prev.type === 'op' && COMMAND_SEPARATORS.has(prev.value)
}

/** A command-name word, excluding PowerShell variable/property expressions such as `$obj.Prop`. */
function isCommandWord(tokens, index) {
  const token = tokens[index]
  return token?.type === 'word' && !tokenValue(token).startsWith('$') && isCommandPosition(tokens, index)
}

/** Normalise a command token: lower-case, strip a module qualifier (`Microsoft.PowerShell.Management\Get-Item`). */
function commandName(token) {
  let name = tokenValue(token).toLowerCase()
  const slash = Math.max(name.lastIndexOf('\\'), name.lastIndexOf('/'))
  if (slash >= 0) name = name.slice(slash + 1)
  return name
}

/** Arguments belonging to the command at `index`, stopping at the next pipeline/statement boundary. */
function commandArguments(tokens, index) {
  const args = []
  let depth = 0
  for (let i = index + 1; i < tokens.length; i++) {
    const t = tokens[i]
    if (t.type === 'op' && (t.value === '(' || t.value === '{' || t.value === '[')) {
      depth++
      args.push(t)
      continue
    }
    if (t.type === 'op' && (t.value === ')' || t.value === '}' || t.value === ']')) {
      if (depth === 0) break
      depth--
      args.push(t)
      continue
    }
    if (depth === 0 && (t.type === 'newline' || (t.type === 'op' && ARGUMENT_END_OPS.has(t.value)))) break
    args.push(t)
  }
  return args
}

function hasParam(args, name) {
  return args.some(t => t.type === 'param' && t.value === name)
}

function paramValues(args, name) {
  const out = []
  for (let i = 0; i < args.length; i++) {
    if (args[i].type === 'param' && args[i].value === name) {
      const next = args[i + 1]
      if (next) out.push(tokenValue(next).toLowerCase())
    }
  }
  return out
}

function addCandidate(out, seen, candidate) {
  if (seen.has(candidate.key)) return
  seen.add(candidate.key)
  out.push(candidate)
}

/**
 * Collect all syntactic candidates in source order, independent of the actual error.
 * Error IDs are applied afterwards so a pattern alone never produces a hint.
 */
function collectCandidates(tokens) {
  const candidates = []
  const seen = new Set()

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    // `&&` / `||` that survived the conservative repair (multi-segment chains or repair disabled).
    if (t.type === 'op' && (t.value === '&&' || t.value === '||')) {
      addCandidate(candidates, seen, {
        key: 'bash-command-chain', index: i, errorIds: ['InvalidEndOfLine', 'UnexpectedToken'],
        hint: 'PowerShell 5.1 不支持 `&&` / `||` 命令链（当前只自动修复单个简单链）；请拆成多条语句，或用 `; if ($?) { ... }` / `if (-not $?) { ... }` 显式判断。',
      })
      continue
    }
    if (t.type !== 'word') continue
    const value = tokenValue(t).toLowerCase()
    const atCommand = isCommandPosition(tokens, i)

    // `??` and `??=` are lexed as the word `??` (plus `=` for the assignment form).
    if (value === '??') {
      const prev = tokens[i - 1]
      const prevIsCommand = i > 0 && isCommandWord(tokens, i - 1)
      if (isExpressionEnd(prev) && !prevIsCommand && tokens[i + 1]) {
        addCandidate(candidates, seen, {
          key: 'ps7-null-coalescing', index: i, errorIds: ['UnexpectedToken'],
          hint: '`??` / `??=` 是 PowerShell 7 的空值合并运算符，Windows PowerShell 5.1 不支持；请改用 `if ($null -eq $x) { ... } else { ... }` 显式判断。',
        })
      }
      continue
    }

    // PowerShell 7 ternary `condition ? a : b`. The `?` alias for Where-Object is at a
    // command position and is therefore excluded.
    if (value === '?' && !atCommand) {
      const prev = tokens[i - 1]
      const prevIsCommand = i > 0 && isCommandWord(tokens, i - 1)
      let hasColon = false
      let depth = 0
      for (let j = i + 1; j < tokens.length; j++) {
        const n = tokens[j]
        if (n.type === 'op' && (n.value === '(' || n.value === '{' || n.value === '[')) depth++
        if (n.type === 'op' && (n.value === ')' || n.value === '}' || n.value === ']')) {
          if (depth === 0) break
          depth--
        }
        if (depth === 0 && (n.type === 'newline' || (n.type === 'op' && ARGUMENT_END_OPS.has(n.value)))) break
        if (depth === 0 && n.type === 'word' && n.value === ':') { hasColon = true; break }
      }
      if (hasColon && isExpressionEnd(prev) && !prevIsCommand) {
        addCandidate(candidates, seen, {
          key: 'ps7-ternary', index: i, errorIds: ['UnexpectedToken'],
          hint: '`? :` 三元运算符是 PowerShell 7 语法，5.1 不支持；请改用 `if (...) { ... } else { ... }`。',
        })
      }
      continue
    }

    // Bash `[ -f ... ]` test expressions are lexed as one word beginning with `[ `.
    if (atCommand && value.startsWith('[ ')) {
      const m = /^\[\s+(?:!\s+)?-([def])\b/.exec(value)
      if (m) {
        const flag = '-' + m[1]
        let suggestion = '`Test-Path -LiteralPath \'<路径>\'`'
        if (flag === '-f') suggestion = '`Test-Path -LiteralPath \'<路径>\' -PathType Leaf`'
        else if (flag === '-d') suggestion = '`Test-Path -LiteralPath \'<路径>\' -PathType Container`'
        addCandidate(candidates, seen, {
          key: 'bash-bracket-test', index: i, errorIds: ['MissingTypename'],
          hint: '`[ ' + flag + ' ... ]` 是 Bash 测试语法，Windows PowerShell 5.1 不支持；请改用 ' + suggestion + '。',
        })
      }
      continue
    }

    if (!atCommand) continue

    // Bash `NAME=value` without `export` is parsed by PowerShell as a command name.
    if (/^[a-z_][a-z0-9_]*$/i.test(value)) {
      const eq = tokens[i + 1]
      const rhs = tokens[i + 2]
      if (eq && eq.type === 'op' && eq.value === '=' && rhs &&
          t.end === eq.start && eq.end === rhs.start && rhs.type !== 'newline') {
        addCandidate(candidates, seen, {
          key: 'bash-env-assignment', index: i, errorIds: ['CommandNotFoundException'],
          hint: 'Bash 的 `NAME=value` 赋值在 PowerShell 中会报“命令无法识别”；环境变量请写成 `$env:NAME = \'value\'`，脚本变量写成 `$NAME = \'value\'`。',
        })
        continue
      }
    }

    const name = commandName(t)
    const args = commandArguments(tokens, i)

    if (name === 'grep' || name === 'grep.exe') {
      addCandidate(candidates, seen, {
        key: 'bash-grep', index: i, errorIds: ['CommandNotFoundException'],
        hint: 'PowerShell 5.1 没有 `grep` 命令；请改用 `Select-String -Pattern \'<模式>\'`（管道输入）或 `Select-String -Path <文件> -Pattern \'<模式>\'`。',
      })
      continue
    }

    if (name === 'which') {
      addCandidate(candidates, seen, {
        key: 'bash-which', index: i, errorIds: ['CommandNotFoundException'],
        hint: 'PowerShell 5.1 没有 `which` 命令；请改用 `Get-Command <命令>`（例如 `Get-Command node`）。',
      })
      continue
    }

    if (name === 'ls') {
      const flags = args.filter(a => a.type === 'param').map(a => tokenValue(a).toLowerCase())
      const unixFlag = flags.find(f => UNIX_LS_FLAGS.has(f))
      if (unixFlag) {
        let errorIds = ['NamedParameterNotFound', 'AmbiguousParameter', 'AmbiguousParameterSet']
        if (unixFlag === '-l') errorIds = ['MissingArgument']
        else if (unixFlag === '-a') errorIds = ['AmbiguousParameter', 'AmbiguousParameterSet']
        else if (unixFlag === '-1') errorIds = ['PathNotFound']
        const suggestion = unixFlag === '-1'
          ? '`Get-ChildItem -Name`（每行一个名称）'
          : '`Get-ChildItem -Force`（需要详细列表时加 `| Format-Table Mode,Length,LastWriteTime,Name`）'
        addCandidate(candidates, seen, {
          key: 'bash-ls-flags', index: i, errorIds,
          hint: 'PowerShell 的 `ls` 是 `Get-ChildItem` 的别名，不支持 Unix 参数 `' + unixFlag + '`；请改用 ' + suggestion + '。',
        })
      }
      continue
    }

    if (name === 'foreach-object' || name === 'foreach' || name === '%') {
      if (hasParam(args, '-parallel') || hasParam(args, '-throttlelimit')) {
        addCandidate(candidates, seen, {
          key: 'ps7-foreach-parallel', index: i,
          errorIds: ['AmbiguousParameterSet', 'NamedParameterNotFound', 'CannotConvertArgumentNoMessage'],
          hint: '`ForEach-Object -Parallel` / `-ThrottleLimit` 是 PowerShell 7 功能，5.1 不支持；请改用 `foreach ($item in $items) { ... }` 顺序循环，或使用 PowerShell 7 的 `pwsh`。',
        })
      }
      continue
    }

    if (name === 'join-path') {
      const positionalCount = args.filter(a => a.type === 'word' || a.type === 'string' || a.type === 'var' || a.type === 'number').length
      if (hasParam(args, '-additionalchildpath') || positionalCount >= 3) {
        addCandidate(candidates, seen, {
          key: 'ps7-join-path-multi', index: i, errorIds: ['PositionalParameterNotFound', 'NamedParameterNotFound'],
          hint: '一次向 `Join-Path` 传 3 段及以上（或使用 `-AdditionalChildPath`）是 PowerShell 7 写法，5.1 不支持；请嵌套 `Join-Path (Join-Path a b) c`，或使用 `[IO.Path]::Combine([string[]]@(...))`。',
        })
      }
      continue
    }

    const cmdletRule = PS7_CMDLETS.get(name)
    if (cmdletRule) {
      addCandidate(candidates, seen, {
        key: 'ps7-cmdlet-' + name, index: i, errorIds: ['CommandNotFoundException'],
        hint: cmdletRule.hint,
      })
      continue
    }

    for (const rule of PS7_ONLY_PARAMS) {
      if (!rule.commands.has(name) || !hasParam(args, rule.param)) continue
      // `-Authentication Bearer -Token ...` is one PS7 idiom; one hint covers both parameters.
      if (rule.param === '-token' && hasParam(args, '-authentication')) continue
      addCandidate(candidates, seen, {
        key: 'ps7-param-' + name + '-' + rule.param, index: i, errorIds: rule.errorIds,
        hint: rule.hint,
      })
    }

    // PowerShell 6+ encoding names (`utf8NoBOM`, `utf8BOM`, `ansi`) rejected by 5.1's enum.
    for (const enc of paramValues(args, '-encoding')) {
      if (enc !== 'utf8nobom' && enc !== 'utf8bom' && enc !== 'ansi') continue
      let hint
      if (enc === 'utf8nobom') {
        hint = '`-Encoding utf8NoBOM` 是 PowerShell 6+ / 7 写法，5.1 不支持；可用 `-Encoding UTF8`（5.1 会写 BOM），需要无 BOM 时用 `[System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false))`。'
      } else if (enc === 'utf8bom') {
        hint = '`-Encoding utf8BOM` 是 PowerShell 6+ / 7 写法，5.1 不支持；可用 `-Encoding UTF8`（5.1 的 UTF8 会写 BOM）。'
      } else {
        hint = '`-Encoding ansi` 是 PowerShell 7 写法，5.1 不支持；可用 `-Encoding Default`（系统 ANSI 代码页）。'
      }
      addCandidate(candidates, seen, {
        key: 'ps7-encoding-' + enc, index: i,
        errorIds: ['CannotConvertArgumentNoMessage', 'ParameterArgumentValidationError', 'ParameterArgumentTransformationError'],
        errorTest: text => text.toLowerCase().includes(enc),
        hint,
      })
    }
  }

  return candidates.sort((a, b) => a.index - b.index)
}

function collectText(result) {
  if (!result || !Array.isArray(result.content)) return ''
  return result.content
    .filter(block => block?.type === 'text' && typeof block.text === 'string')
    .map(block => block.text)
    .join('\n')
}

function stripAnsi(text) {
  return text.replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
}

/**
 * Determine whether a result represents a native, non-zero PowerShell exit.
 * DSH's pwsh tool reports native non-zero exits as a normal result with
 * `[exit code: N]` at the end and a structured `value.exitCode`; only those count.
 */
export function detectNativeFailure(result) {
  const text = collectText(result)
  const value = result?.value
  if (value && typeof value === 'object' && !Array.isArray(value) && Number.isInteger(value.exitCode)) {
    if (value.exitCode === 0) return null
    if (value.timedOut === true || value.aborted === true || value.signal != null || value.stopped != null) return null
    return { exitCode: value.exitCode, text }
  }
  const marker = /\[exit code:\s*(-?\d+)\]\s*$/.exec(text)
  if (!marker) return null
  const exitCode = Number(marker[1])
  if (!Number.isFinite(exitCode) || exitCode === 0) return null
  if (/\[(?:timed out after\s|killed by signal:|stopped:)[^\]]*\]/.test(text)) return null
  return { exitCode, text }
}

/** Extract PowerShell error IDs from FullyQualifiedErrorId lines, with a conservative fallback. */
export function extractErrorIds(text) {
  const ids = new Set()
  if (typeof text !== 'string' || text.length === 0) return ids
  const plain = stripAnsi(text)
  const lineRe = /FullyQualifiedErrorId\s*:\s*([A-Za-z0-9_.]+)(?:,([A-Za-z0-9_.]+))?/g
  let match
  while ((match = lineRe.exec(plain)) !== null) {
    if (match[1]) ids.add(match[1])
    if (match[2]) ids.add(match[2])
  }
  if (ids.size === 0) {
    for (const id of KNOWN_ERROR_IDS) {
      if (new RegExp('\\b' + id + '\\b').test(plain)) ids.add(id)
    }
  }
  return ids
}

/**
 * Return diagnostic hint strings for a native PowerShell 5.1 failure.
 * Pure and non-throwing for ordinary inputs; returns [] when nothing applies.
 *
 * @param {{ command?: unknown, result?: any }} input
 * @returns {string[]}
 */
export function diagnosePowerShellFailure({ command, result } = {}) {
  if (typeof command !== 'string' || command.trim() === '') return []
  const failure = detectNativeFailure(result)
  if (!failure) return []
  const errorIds = extractErrorIds(failure.text)
  if (errorIds.size === 0) return []

  const tokens = tokenize(command)
  const candidates = collectCandidates(tokens)
  const hints = []
  for (const candidate of candidates) {
    if (!candidate.errorIds.some(id => errorIds.has(id))) continue
    if (candidate.errorTest && !candidate.errorTest(failure.text)) continue
    if (!hints.includes(candidate.hint)) hints.push(candidate.hint)
    if (hints.length >= MAX_HINTS) break
  }
  return hints
}

/**
 * Prepend a plugin note to the first text block of a result while preserving every
 * original block, its order, and the result's `isError` / `error` / `value` fields.
 * Keeping the original text last also keeps `[exit code: N]` at the end so DSH's
 * terminal card can still parse the exit pill.
 *
 * @param {any} result
 * @param {string} prefix
 * @returns {{ kind: 'accept', content: any[] } | null}
 */
export function prependNoteToResult(result, prefix) {
  if (!result || !Array.isArray(result.content) || typeof prefix !== 'string' || prefix === '') return null
  if (result.content.length === 0) return { kind: 'accept', content: [{ type: 'text', text: prefix.replace(/\n$/, '') }] }
  const first = result.content[0]
  if (first?.type === 'text') {
    return { kind: 'accept', content: [{ ...first, text: prefix + (typeof first.text === 'string' ? first.text : '') }, ...result.content.slice(1)] }
  }
  return { kind: 'accept', content: [{ type: 'text', text: prefix.replace(/\n$/, '') }, ...result.content] }
}
