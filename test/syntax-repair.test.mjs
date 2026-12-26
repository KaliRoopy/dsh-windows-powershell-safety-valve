import { test } from 'node:test'
import assert from 'node:assert/strict'
import { repairPowerShell51 } from '../src/syntax-repair.js'
import { analyzeCommandText } from '../src/decision.js'

test('repairs common PowerShell 5.1 command-chain operator without flattening failure semantics', () => {
  const r = repairPowerShell51('Get-Date && Write-Output done')
  assert.equal(r.command, 'Get-Date; $__dshChainOk = $?; if ($__dshChainOk) { Write-Output done } else { $host.SetShouldExit(1) }')
  assert.equal(r.changes.length, 1)
})
test('repairs simple Bash export assignment', () => {
  const r = repairPowerShell51('export APP_MODE=test-1')
  assert.equal(r.command, "$env:APP_MODE = 'test-1'")
})
test('repairs POSIX null redirection', () => {
  assert.equal(repairPowerShell51('Get-Process 2>/dev/null').command, 'Get-Process 2> $null')
})
test('repairs Bash line continuation but preserves Windows path ending in backslash', () => {
  const source = 'Get-ChildItem ' + String.fromCharCode(92) + '\n  -Force'
  const r = repairPowerShell51(source)
  assert.equal(r.command, 'Get-ChildItem ' + String.fromCharCode(96) + '\n  -Force')
})
test('repairs indented here-string terminator only', () => {
  const r = repairPowerShell51("$x = @'\nbody\n  '@")
  assert.equal(r.command, "$x = @'\nbody\n'@")
})
test('leaves native -e nested quoting untouched unless argv semantics are proven', () => {
  const source = 'node -e "console.log(' + String.fromCharCode(92) + '\"hello world' + String.fromCharCode(92) + '\")"'
  assert.equal(repairPowerShell51(source).command, source)
})
test('leaves interpolation and ambiguous quoting unchanged', () => {
  const source = 'node -e "console.log(' + String.fromCharCode(92) + '"$env:HOME' + String.fromCharCode(92) + '")"'
  assert.equal(repairPowerShell51(source).command, source)
})

test('does not rewrite command operators inside quoted text', () => {
  const source = "Write-Output 'a && b'"
  assert.equal(repairPowerShell51(source).command, source)
})
test('does not remove indentation from here-string body text', () => {
  const source = "$x = @'\n  '@ is content\n'@"
  assert.equal(repairPowerShell51(source).command, source)
})

test('never rewrites Bash-looking data inside single-quoted here-strings', () => {
  const source = "$s = @'\n1 && 2\nexport X=1\nfoo >/dev/null\n'@\nWrite-Output $s"
  const r = repairPowerShell51(source)
  assert.equal(r.command, source)
  assert.deepEqual(r.changes, [])
})

test('never rewrites Bash-looking data inside double-quoted here-strings', () => {
  const source = '$s = @"\n1 && 2\nexport X=1\nfoo 2>/dev/null\n"@\nWrite-Output $s'
  const r = repairPowerShell51(source)
  assert.equal(r.command, source)
  assert.deepEqual(r.changes, [])
})

test('still repairs indented terminator without touching here-string body commands', () => {
  const source = "$s = @'\n1 && 2\n  '@\nWrite-Output $s"
  const r = repairPowerShell51(source)
  assert.equal(r.command, "$s = @'\n1 && 2\n'@\nWrite-Output $s")
  assert.deepEqual(r.changes, ['移除 here-string 结束符前的缩进'])
})

test('repairs a command chain after a here-string while preserving line endings', () => {
  const source = "$s = @'\n1 && 2\n'@\nGet-Date && Write-Output done\n"
  const r = repairPowerShell51(source)
  assert.equal(r.command, "$s = @'\n1 && 2\n'@\nGet-Date; $__dshChainOk = $?; if ($__dshChainOk) { Write-Output done } else { $host.SetShouldExit(1) }\n")
  assert.deepEqual(r.changes, ['将简单命令链改写为 PowerShell 5.1 条件执行'])
})

test('&& repair preserves a failed left-hand exit code while || repair does not force failure', () => {
  const and = repairPowerShell51('grep beta && Write-Output done')
  assert.match(and.command, /\} else \{ \$host\.SetShouldExit\(1\) \}$/)
  const or = repairPowerShell51('Get-Item -LiteralPath missing -ErrorAction SilentlyContinue || Write-Output fallback')
  assert.equal(or.command, 'Get-Item -LiteralPath missing -ErrorAction SilentlyContinue; $__dshChainOk = $?; if (-not $__dshChainOk) { Write-Output fallback }')
  assert.doesNotMatch(or.command, /SetShouldExit/)
})

test('repairs multi-segment Join-Path only for plain positional arguments', () => {
  assert.equal(repairPowerShell51("Join-Path 'a' 'b' 'c'").command, "Join-Path (Join-Path 'a' 'b') 'c'")
  assert.equal(repairPowerShell51("Join-Path 'a' 'b' 'c' 'd'").command, "Join-Path (Join-Path (Join-Path 'a' 'b') 'c') 'd'")
  assert.equal(repairPowerShell51("$p = Join-Path 'C:\\' 'Windows' 'System32'").command, "$p = Join-Path (Join-Path 'C:\\' 'Windows') 'System32'")
  assert.equal(repairPowerShell51("$p = Join-Path $base 'b' 'c'").command, "$p = Join-Path (Join-Path $base 'b') 'c'")
  assert.equal(
    repairPowerShell51("$p = Join-Path 'C:\\' 'Windows' 'System32'; Write-Output $p").command,
    "$p = Join-Path (Join-Path 'C:\\' 'Windows') 'System32'; Write-Output $p",
  )
  for (const source of [
    "Join-Path 'a' 'b' 'c' -Resolve",
    "Join-Path 'a' 'b' 'c' | Write-Output",
    "Join-Path -Path 'a' -ChildPath 'b' -AdditionalChildPath 'c'",
    "$p = Join-Path 'a' 'b'",
  ]) {
    assert.equal(repairPowerShell51(source).command, source, 'should stay unchanged: ' + source)
  }
})

test('repairs -AsByteStream only on content cmdlets without an existing -Encoding', () => {
  assert.equal(
    repairPowerShell51('Get-Content -LiteralPath a.bin -AsByteStream -TotalCount 2').command,
    'Get-Content -LiteralPath a.bin -Encoding Byte -TotalCount 2',
  )
  assert.equal(
    repairPowerShell51('Set-Content -LiteralPath a.bin -AsByteStream -Value $bytes').command,
    'Set-Content -LiteralPath a.bin -Encoding Byte -Value $bytes',
  )
  assert.equal(
    repairPowerShell51('Get-Content -LiteralPath a.bin -AsByteStream | Set-Content -LiteralPath b.bin -AsByteStream').command,
    'Get-Content -LiteralPath a.bin -Encoding Byte | Set-Content -LiteralPath b.bin -Encoding Byte',
  )
  assert.equal(
    repairPowerShell51('gc -LiteralPath a.bin -AsByteStream').command,
    'gc -LiteralPath a.bin -Encoding Byte',
  )
  for (const source of [
    'Get-Content -LiteralPath a.bin -Encoding UTF8 -AsByteStream',
    'Write-Output -AsByteStream',
    "Get-ChildItem -Path . | Group-Object Extension -AsHashtable",
  ]) {
    assert.equal(repairPowerShell51(source).command, source, 'should stay unchanged: ' + source)
  }
})

test('repairs only narrow standalone which / ls / head / tail forms', () => {
  assert.equal(repairPowerShell51('which node').command, 'Get-Command node')
  assert.equal(repairPowerShell51('ls -la').command, 'Get-ChildItem -Force')
  assert.equal(repairPowerShell51('ls -la valve-v0.7.3-test').command, "Get-ChildItem -Force -LiteralPath 'valve-v0.7.3-test'")
  assert.equal(repairPowerShell51("ls -la 'my folder'").command, "Get-ChildItem -Force -LiteralPath 'my folder'")
  assert.equal(repairPowerShell51('ls -l *.md').command, 'Get-ChildItem -Path *.md')
  assert.equal(repairPowerShell51('head -n 2 README.md').command, "Get-Content -LiteralPath 'README.md' -Encoding UTF8 -TotalCount 2")
  assert.equal(repairPowerShell51('tail -n 2 README.md').command, "Get-Content -LiteralPath 'README.md' -Encoding UTF8 -Tail 2")
  assert.equal(repairPowerShell51('head -n 5 $file').command, 'Get-Content -LiteralPath $file -Encoding UTF8 -TotalCount 5')
  assert.equal(repairPowerShell51("head -n 5 'my file.txt'").command, "Get-Content -LiteralPath 'my file.txt' -Encoding UTF8 -TotalCount 5")
  for (const source of [
    'which -a node',
    'which node | Out-String',
    'ls -la | Select-Object -First 3',
    'ls -lah',
    'head -c 10 file.txt',
    'head -n -2 file.txt',
    'head -n 2 a.txt b.txt',
    'tail -n +2 file.txt',
  ]) {
    assert.equal(repairPowerShell51(source).command, source, 'should stay unchanged: ' + source)
  }
})

test('repairs bracket tests only inside if conditions or with a simple command chain', () => {
  assert.equal(
    repairPowerShell51('[ -d . ] && Write-Output yes').command,
    "if (Test-Path -LiteralPath '.' -PathType Container) { Write-Output yes } else { $host.SetShouldExit(1) }",
  )
  assert.equal(
    repairPowerShell51('[ -e missing.txt ] || Write-Output fallback').command,
    "if (-not (Test-Path -LiteralPath 'missing.txt')) { Write-Output fallback }",
  )
  assert.equal(
    repairPowerShell51('if [ -f README.md ]; then Write-Output yes; fi').command,
    "if (Test-Path -LiteralPath 'README.md' -PathType Leaf) { Write-Output yes }",
  )
  for (const source of [
    '[ -d . ]',
    'if [ -f a ]; then Write-Output yes; else Write-Output no; fi',
    '[ -d . ] && Write-Output yes && Write-Output no',
    '[ -d . ] && Get-ChildItem | Select-Object -First 1',
  ]) {
    assert.equal(repairPowerShell51(source).command, source, 'should stay unchanged: ' + source)
  }
})

test('new repairs never rewrite here-string data and keep dangerous repaired commands blocked', () => {
  const here = "$s = @'\nls -la\nwhich node\nJoin-Path 'a' 'b' 'c'\nGet-Content a.bin -AsByteStream\n'@\nWrite-Output $s"
  assert.equal(repairPowerShell51(here).command, here)

  const dangerous = [
    "$p = Join-Path 'C:\\' 'Windows' 'System32'; Remove-Item -LiteralPath $p -Recurse -Force -WhatIf",
    "[ -d . ] && Remove-Item -LiteralPath 'C:\\Windows' -Recurse -Force -WhatIf",
    "if [ -f README.md ]; then Remove-Item -LiteralPath 'C:\\Windows' -Recurse -Force -WhatIf; fi",
  ]
  for (const source of dangerous) {
    const repaired = repairPowerShell51(source).command
    const rules = analyzeCommandText(repaired).map(f => f.ruleId)
    assert.ok(rules.includes('PWSH.ROOT_DELETE'), `repaired command should still be blocked: ${repaired} (got ${rules.join(',') || 'ALLOW'})`)
  }
})
