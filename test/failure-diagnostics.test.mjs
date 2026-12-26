import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  diagnosePowerShellFailure, detectNativeFailure, extractErrorIds, prependNoteToResult,
} from '../src/failure-diagnostics.js'

function nativeResult(stderr, {
  exitCode = 1, stdout = '', isError = false, timedOut = false, signal = null, stopped, aborted = false, structured = true,
} = {}) {
  let text = ''
  if (stdout) text += stdout
  if (stderr) {
    if (text && !text.endsWith('\n')) text += '\n'
    text += '[stderr]\n' + stderr
  }
  if (!text) text = '(no output)'
  if (timedOut) text += '\n[timed out after 1000ms]'
  if (stopped !== undefined) text += `\n[stopped: ${stopped}]`
  if (signal !== null) text += `\n[killed by signal: ${signal}]`
  else if (exitCode !== 0) text += `\n[exit code: ${exitCode}]`
  const result = {
    isError,
    content: [{ type: 'text', text }],
  }
  if (isError) result.error = { message: 'native tool failure' }
  if (structured) {
    result.value = {
      kind: 'foreground', exitCode, signal, timedOut, aborted, timeoutMs: 1000,
      stdout: { text: stdout, truncated: false }, stderr: { text: stderr, truncated: false },
      ...(stopped !== undefined ? { stopped } : {}),
    }
  }
  return result
}

const errorLine = id => `    + CategoryInfo          : InvalidArgument: (:) [], ParameterBindingException\r\n    + FullyQualifiedErrorId : ${id}`

test('Bash ls Unix flags produce a Get-ChildItem hint only for native parameter failures', () => {
  let hints = diagnosePowerShellFailure({ command: 'ls -la', result: nativeResult(errorLine('NamedParameterNotFound,Microsoft.PowerShell.Commands.GetChildItemCommand')) })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /Get-ChildItem -Force/)
  assert.match(hints[0], /-la/)

  hints = diagnosePowerShellFailure({ command: 'ls -l', result: nativeResult(errorLine('MissingArgument,Microsoft.PowerShell.Commands.GetChildItemCommand')) })
  assert.match(hints[0], /Get-ChildItem -Force/)

  hints = diagnosePowerShellFailure({ command: 'ls -a', result: nativeResult(errorLine('AmbiguousParameter,Microsoft.PowerShell.Commands.GetChildItemCommand')) })
  assert.match(hints[0], /-a/)

  hints = diagnosePowerShellFailure({ command: 'ls -1', result: nativeResult(errorLine('PathNotFound,Microsoft.PowerShell.Commands.GetChildItemCommand')) })
  assert.match(hints[0], /Get-ChildItem -Name/)

  assert.deepEqual(diagnosePowerShellFailure({ command: 'ls -Force', result: nativeResult(errorLine('NamedParameterNotFound')) }), [])
  assert.deepEqual(diagnosePowerShellFailure({ command: 'ls -Recurse', result: nativeResult(errorLine('PathNotFound')) }), [])
})

test('Bash grep and which produce native cmdlet replacements', () => {
  let hints = diagnosePowerShellFailure({
    command: "Write-Output 'alpha','beta' | grep beta",
    result: nativeResult(errorLine('CommandNotFoundException')),
  })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /Select-String -Pattern/)

  hints = diagnosePowerShellFailure({ command: 'which node', result: nativeResult(errorLine('CommandNotFoundException')) })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /Get-Command/)
})

test('Bash bracket tests map to Test-Path with the right path type', () => {
  let hints = diagnosePowerShellFailure({ command: "[ -f 'C:\\Windows\\win.ini' ]", result: nativeResult(errorLine('MissingTypename')) })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /Test-Path -LiteralPath/)
  assert.match(hints[0], /-PathType Leaf/)

  hints = diagnosePowerShellFailure({ command: "[ -d 'C:\\Windows' ]", result: nativeResult(errorLine('MissingTypename')) })
  assert.match(hints[0], /-PathType Container/)

  hints = diagnosePowerShellFailure({ command: "[ -e 'C:\\Windows' ]", result: nativeResult(errorLine('MissingTypename')) })
  assert.match(hints[0], /Test-Path -LiteralPath/)
  assert.doesNotMatch(hints[0], /-PathType/)
})

test('Bash NAME=value and multi-segment chains explain PowerShell 5.1 syntax', () => {
  let hints = diagnosePowerShellFailure({ command: 'VALVE_PROBE=plain', result: nativeResult(errorLine('CommandNotFoundException')) })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /\$env:NAME/)

  hints = diagnosePowerShellFailure({
    command: 'Write-Output m1 && Write-Output m2 && Write-Output m3',
    result: nativeResult(errorLine('InvalidEndOfLine')),
  })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /&&/)
  assert.match(hints[0], /if \(\$\?\)/)
})

test('PowerShell 7 null-coalescing, assignment and ternary are diagnosed on UnexpectedToken', () => {
  for (const command of ["$x = $null ?? 'fallback'", "$x = $null; $x ??= 'fallback'"]) {
    const hints = diagnosePowerShellFailure({ command, result: nativeResult(errorLine('UnexpectedToken')) })
    assert.equal(hints.length, 1, command)
    assert.match(hints[0], /\?\?/)
    assert.match(hints[0], /if \(\$null -eq/)
  }
  const ternary = diagnosePowerShellFailure({ command: "$n = $true ? 'yes' : 'no'", result: nativeResult(errorLine('UnexpectedToken')) })
  assert.equal(ternary.length, 1)
  assert.match(ternary[0], /三元运算符/)
  assert.match(ternary[0], /if \(\.\.\.\)/)

  for (const command of ["$x = $obj.Prop ?? 'fallback'", "$x = $obj.GetValue() ?? 'fallback'"]) {
    const hints = diagnosePowerShellFailure({ command, result: nativeResult(errorLine('UnexpectedToken')) })
    assert.equal(hints.length, 1, command)
    assert.match(hints[0], /\?\?/)
  }
  const propertyTernary = diagnosePowerShellFailure({ command: "$n = $obj.Flag ? 'yes' : 'no'", result: nativeResult(errorLine('UnexpectedToken')) })
  assert.equal(propertyTernary.length, 1)
  assert.match(propertyTernary[0], /三元运算符/)
})

test('PowerShell 7 parameters and cmdlets produce targeted hints', () => {
  const cases = [
    ['Write-Output 1 | ForEach-Object -Parallel { $_ } -ThrottleLimit 2', 'AmbiguousParameterSet', /ForEach-Object -Parallel/],
    ['1 | ForEach-Object { $_ } -Parallel', 'CannotConvertArgumentNoMessage', /ForEach-Object -Parallel/],
    ['1 | ForEach-Object { $_ } -ThrottleLimit 2', 'CannotConvertArgumentNoMessage', /ForEach-Object -Parallel/],
    ['1..5 | % -Parallel { $_ }', 'AmbiguousParameterSet', /ForEach-Object -Parallel/],
    ["'{}' | ConvertFrom-Json -AsHashtable", 'NamedParameterNotFound', /ConvertFrom-Json -AsHashtable/],
    ["'{}' | ConvertFrom-Json -Depth 2", 'NamedParameterNotFound', /ConvertFrom-Json -Depth/],
    ["'{}' | ConvertFrom-Json -NoEnumerate", 'NamedParameterNotFound', /ConvertFrom-Json -NoEnumerate/],
    ['@{a=1} | ConvertTo-Json -EscapeHandling EscapeHtml', 'NamedParameterNotFound', /EscapeHandling/],
    ['@{a=1} | ConvertTo-Json -EnumsAsStrings', 'NamedParameterNotFound', /EnumsAsStrings/],
    ['@(1) | ConvertTo-Json -NoEnumerate', 'NamedParameterNotFound', /ConvertTo-Json -NoEnumerate/],
    ['1,2,3 | Measure-Object -StandardDeviation', 'NamedParameterNotFound', /StandardDeviation/],
    ['2,1 | Sort-Object -Stable', 'NamedParameterNotFound', /Sort-Object -Stable/],
    ['Get-Content -LiteralPath a.bin -AsByteStream', 'NamedParameterNotFound', /-Encoding Byte/],
    ['Set-Content -LiteralPath a.bin -AsByteStream -Value 1', 'NamedParameterNotFound', /-Encoding Byte/],
    ['gc -LiteralPath a.bin -AsByteStream', 'NamedParameterNotFound', /-Encoding Byte/],
    ['Invoke-RestMethod -Uri http://127.0.0.1:9/ -SkipCertificateCheck', 'NamedParameterNotFound', /SkipCertificateCheck/],
    ['Invoke-WebRequest -Uri http://127.0.0.1:9/ -SkipHttpErrorCheck', 'NamedParameterNotFound', /SkipHttpErrorCheck/],
    ['Invoke-RestMethod -Uri http://127.0.0.1:9/ -StatusCodeVariable sc', 'NamedParameterNotFound', /StatusCodeVariable/],
    ['Invoke-WebRequest -Uri http://127.0.0.1:9/ -SkipHeaderValidation', 'NamedParameterNotFound', /SkipHeaderValidation/],
    ['Invoke-WebRequest -Uri http://127.0.0.1:9/ -NoProxy', 'NamedParameterNotFound', /NoProxy/],
    ['Invoke-WebRequest -Uri http://127.0.0.1:9/ -PreserveAuthorizationOnRedirect', 'NamedParameterNotFound', /PreserveAuthorizationOnRedirect/],
    ['Invoke-WebRequest -Uri http://127.0.0.1:9/ -ResponseHeadersVariable rh', 'NamedParameterNotFound', /ResponseHeadersVariable/],
    ['Invoke-RestMethod -Uri http://127.0.0.1:9/ -Authentication Bearer -Token x', 'NamedParameterNotFound', /-Authentication/],
    ['Invoke-RestMethod -Uri http://127.0.0.1:9/ -Token x', 'NamedParameterNotFound', /-Token/],
    ['Invoke-RestMethod -Uri http://127.0.0.1:9/ -Form @{a=1}', 'NamedParameterNotFound', /-Form/],
    ['Invoke-RestMethod -Uri http://127.0.0.1:9/ -MultipartForm @{a=1}', 'NamedParameterNotFound', /-MultipartForm/],
    ["1..3 | Join-String -Separator ','", 'CommandNotFoundException', /Join-String/],
    ["'{}' | Test-Json", 'CommandNotFoundException', /Test-Json/],
    ['Get-Error', 'CommandNotFoundException', /Get-Error/],
    ['Get-Uptime', 'CommandNotFoundException', /Get-Uptime/],
    ['ConvertFrom-Markdown -InputObject "# hi"', 'CommandNotFoundException', /ConvertFrom-Markdown/],
    ['Get-ExperimentalFeature', 'CommandNotFoundException', /Get-ExperimentalFeature/],
    ['Remove-Alias -Name foo', 'CommandNotFoundException', /Remove-Alias/],
    ['Start-ThreadJob -ScriptBlock { 1 }', 'CommandNotFoundException', /Start-ThreadJob/],
    ['Join-Path a b c', 'PositionalParameterNotFound', /Join-Path/],
    ['Join-Path a b -AdditionalChildPath c', 'NamedParameterNotFound', /Join-Path/],
  ]
  for (const [command, id, expected] of cases) {
    const hints = diagnosePowerShellFailure({ command, result: nativeResult(errorLine(id)) })
    assert.equal(hints.length, 1, `${command} -> ${JSON.stringify(hints)}`)
    assert.match(hints[0], expected, command)
  }
})

test('PowerShell 6+ encoding names are diagnosed only when 5.1 rejects that encoding', () => {
  let hints = diagnosePowerShellFailure({
    command: "'x' | Set-Content -LiteralPath a.txt -Encoding utf8NoBOM",
    result: nativeResult(errorLine('CannotConvertArgumentNoMessage') + '\n无法将标识符名称 utf8NoBOM 与有效的枚举器名称相匹配'),
  })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /UTF8Encoding/)
  assert.match(hints[0], /BOM/)

  hints = diagnosePowerShellFailure({
    command: "'x' | Out-File -FilePath a.txt -Encoding utf8BOM",
    result: nativeResult(errorLine('ParameterArgumentValidationError') + '\n参数“utf8BOM”不属于 ValidateSet 指定的集合'),
  })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /-Encoding UTF8/)

  hints = diagnosePowerShellFailure({
    command: "'x' | Set-Content -LiteralPath a.txt -Encoding ansi",
    result: nativeResult(errorLine('CannotConvertArgumentNoMessage') + '\n无法将标识符名称 ansi 与有效的枚举器名称相匹配'),
  })
  assert.match(hints[0], /-Encoding Default/)

  assert.deepEqual(diagnosePowerShellFailure({
    command: "'x' | Set-Content -LiteralPath a.txt -Encoding utf8NoBOM",
    result: nativeResult(errorLine('CannotConvertArgumentNoMessage') + '\nsome unrelated conversion failure'),
  }), [], 'error text must mention the rejected encoding')
})

test('successful exits, timeouts, signals and unrelated failures never produce diagnostics', () => {
  const command = 'grep beta'
  assert.deepEqual(diagnosePowerShellFailure({ command, result: nativeResult(errorLine('CommandNotFoundException'), { exitCode: 0 }) }), [])
  assert.deepEqual(diagnosePowerShellFailure({ command, result: nativeResult(errorLine('CommandNotFoundException'), { exitCode: 1, timedOut: true }) }), [])
  assert.deepEqual(diagnosePowerShellFailure({ command, result: nativeResult(errorLine('CommandNotFoundException'), { exitCode: 1, signal: 'SIGKILL' }) }), [])
  assert.deepEqual(diagnosePowerShellFailure({ command, result: nativeResult(errorLine('CommandNotFoundException'), { exitCode: 1, stopped: 'user' }) }), [])
  assert.deepEqual(diagnosePowerShellFailure({ command, result: nativeResult(errorLine('CommandNotFoundException'), { exitCode: 1, aborted: true }) }), [])
  assert.deepEqual(diagnosePowerShellFailure({ command, result: nativeResult(errorLine('PathNotFound')) }), [], 'unrelated error ID')
  assert.deepEqual(diagnosePowerShellFailure({ command, result: nativeResult('grep: file not found') }), [], 'native external program failure has no PowerShell error ID')
  assert.deepEqual(diagnosePowerShellFailure({ command, result: { content: [{ type: 'text', text: 'grep: file not found' }] } }), [])
})

test('quoted text, comments, aliases and unrelated commands do not trigger false hints', () => {
  const cases = [
    ["Write-Output 'grep beta'; Get-DoesNotExist", 'CommandNotFoundException'],
    ['# grep beta\nGet-DoesNotExist', 'CommandNotFoundException'],
    ['Get-Command grep', 'CommandNotFoundException'],
    ["$x = 'grep beta'; Get-DoesNotExist", 'CommandNotFoundException'],
    ["Write-Output '?? is text'", 'UnexpectedToken'],
    ["Write-Output 'a && b'", 'InvalidEndOfLine'],
    ['1..3 | Where-Object { $_ -gt 1 }', 'UnexpectedToken'],
    ['? { $_ -gt 1 }', 'UnexpectedToken'],
    ['1..3 | ForEach-Object { $_ }', 'NamedParameterNotFound'],
    ['Get-ChildItem -LiteralPath . -FollowSymlink', 'NamedParameterNotFound'],
    ['Get-ChildItem -Force', 'UnexpectedToken'],
    ["[ -r 'C:\\Windows\\win.ini' ]", 'MissingTypename'],
    ['@{a=1} | ConvertTo-Json -Depth 5', 'NamedParameterNotFound'],
    ['1,2 | Group-Object -AsHashtable', 'NamedParameterNotFound'],
    ['Join-Path a b -Resolve', 'PositionalParameterNotFound'],
  ]
  for (const [command, id] of cases) {
    assert.deepEqual(
      diagnosePowerShellFailure({ command, result: nativeResult(errorLine(id)) }), [],
      `unexpected hint for: ${command} (${id})`,
    )
  }
})

test('a repaired command that still fails keeps diagnostics for the effective command', () => {
  const effective = 'grep beta; $__dshChainOk = $?; if ($__dshChainOk) { Write-Output done } else { $host.SetShouldExit(1) }'
  const hints = diagnosePowerShellFailure({ command: effective, result: nativeResult(errorLine('CommandNotFoundException')) })
  assert.equal(hints.length, 1)
  assert.match(hints[0], /Select-String/)
})

test('hint list is deduplicated and capped at three items', () => {
  const command = 'grep x; which y; ls -la; 1..3 | Join-String'
  const stderr = errorLine('CommandNotFoundException') + '\n' + errorLine('NamedParameterNotFound')
  const hints = diagnosePowerShellFailure({ command, result: nativeResult(stderr) })
  assert.equal(hints.length, 3)
  assert.match(hints[0], /Select-String/)
  assert.match(hints[1], /Get-Command/)
  assert.match(hints[2], /Get-ChildItem -Force/)
})

test('detectNativeFailure reads structured exitCode and text fallback, but rejects clean exits', () => {
  const failed = detectNativeFailure(nativeResult(errorLine('CommandNotFoundException')))
  assert.equal(failed.exitCode, 1)
  assert.match(failed.text, /CommandNotFoundException/)

  const fallback = detectNativeFailure({ content: [{ type: 'text', text: 'boom\n[exit code: 2]' }] })
  assert.equal(fallback.exitCode, 2)

  assert.equal(detectNativeFailure({ content: [{ type: 'text', text: 'boom\n[exit code: 0]' }] }), null)
  assert.equal(detectNativeFailure({ value: { exitCode: 0 }, content: [{ type: 'text', text: 'grep\n[exit code: 1]' }] }), null)
  assert.equal(detectNativeFailure({ content: [{ type: 'text', text: 'boom\n[timed out after 10ms]\n[exit code: 1]' }] }), null)
})

test('extractErrorIds reads localized output via FullyQualifiedErrorId and tolerates ANSI colors', () => {
  const ids = extractErrorIds('\u001b[31mFullyQualifiedErrorId : AmbiguousParameterSet,Microsoft.PowerShell.Commands.ForEachObjectCommand\u001b[0m')
  assert.ok(ids.has('AmbiguousParameterSet'))
  assert.ok(ids.has('Microsoft.PowerShell.Commands.ForEachObjectCommand'))
  assert.deepEqual([...extractErrorIds('grep: not found')], [])
})

test('prependNoteToResult preserves original blocks, isError and exit marker position', () => {
  const original = {
    isError: true,
    error: { message: 'native failure', info: { code: 'NATIVE' } },
    content: [{ type: 'text', text: 'stderr body\n[exit code: 1]' }, { type: 'image', data: 'x' }],
  }
  const decision = prependNoteToResult(original, '[PowerShell 5.1 诊断提示]\n- hint\n')
  assert.equal(decision.kind, 'accept')
  assert.equal(decision.content.length, 2)
  assert.equal(decision.content[0].type, 'text')
  assert.equal(decision.content[0].text, '[PowerShell 5.1 诊断提示]\n- hint\nstderr body\n[exit code: 1]')
  assert.deepEqual(decision.content[1], { type: 'image', data: 'x' })
  assert.equal(original.content[0].text, 'stderr body\n[exit code: 1]', 'input result is not mutated')

  const nonTextFirst = prependNoteToResult({ content: [{ type: 'image', data: 'x' }] }, 'note\n')
  assert.deepEqual(nonTextFirst.content, [{ type: 'text', text: 'note' }, { type: 'image', data: 'x' }])

  assert.equal(prependNoteToResult({ content: [] }, 'note\n').content[0].text, 'note')
  assert.equal(prependNoteToResult(null, 'note\n'), null)
  assert.equal(prependNoteToResult({ content: [] }, ''), null)
})
