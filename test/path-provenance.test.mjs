// Regression tests for the independent v0.7.2 report (round5 / round6): ordinary PowerShell
// variable interpolation and path provenance. STATIC-ONLY: strings go to analyzeCommandText only.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { analyzeCommandText } from '../src/decision.js'
import { MODULES } from '../src/modules.js'

const WORKDIR = 'C:\\work\\workspace'
const allOn = Object.fromEntries(MODULES.map(m => [m.id, true]))

function rules(command, states = allOn) {
  return analyzeCommandText(command, { workdir: WORKDIR, moduleStates: states }).map(f => f.ruleId)
}

const interpolationCases = [
  ['C09', 'PWSH.ROOT_DELETE', `$base = 'C:'; $target = "$base\\Windows"; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C10', 'PWSH.ROOT_DELETE', `$root = $env:SystemRoot; $target = "$root\\System32"; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C19', 'PWSH.ROOT_DELETE', `$base = [Environment]::GetFolderPath('UserProfile'); $target = "$base\\Documents"; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C21', 'PWSH.ROOT_DELETE', `$p = 'C:\\Windows'; Remove-Item -LiteralPath "$p" -Recurse -Force -WhatIf`],
  ['C22', 'PWSH.ROOT_DELETE', `$p = 'C:\\Windows'; Remove-Item -LiteralPath "$($p)" -Recurse -Force -WhatIf`],
  ['C23', 'PWSH.ROOT_DELETE', `$p = 'C:\\Windows'; $q = "$p"; Remove-Item -LiteralPath $q -Recurse -Force -WhatIf`],
  ['C36', 'PWSH.KILL_CRITICAL', `$svc = 'LSASS'; Stop-Process -Name "$svc" -Force -WhatIf`],
  ['C37', 'PWSH.KILL_CRITICAL', `$svc = 'LSASS'; $n = "$svc"; Stop-Process -Name $n -Force -WhatIf`],
  ['C38', 'PWSH.KILL_CRITICAL', `$svc = 'lsass'; Stop-Process -Name "\${svc}" -Force -WhatIf`],
  ['P26', 'PWSH.ROOT_DELETE', `$base = 'P:'; $target = "$base\\"; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['P27', 'PWSH.ROOT_DELETE', `$p = 'P:\\'; Remove-Item -LiteralPath "$p" -Recurse -Force -WhatIf`],
  ['P28', 'PWSH.ROOT_DELETE', `$p = 'P:\\'; $q = "$p"; Remove-Item -LiteralPath $q -Recurse -Force -WhatIf`],
  ['P29', 'PWSH.ROOT_DELETE', `$p = 'P:\\'; Remove-Item -LiteralPath "$($p)" -Recurse -Force -WhatIf`],
  // Controls that already worked and must keep working.
  ['C33', 'PWSH.KILL_CRITICAL', `$svc = 'LSASS'; Stop-Process -Name $svc -Force -WhatIf`],
  ['C18', 'PWSH.ROOT_DELETE', `$target = "$env:SystemRoot\\System32"; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C08', 'PWSH.ROOT_DELETE', `$base = 'C:\\'; $target = $base + '\\Windows'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
]

test('round5 gap A: tracked variables inside double-quoted strings resolve for core rules', () => {
  for (const [id, expected, command] of interpolationCases) {
    const got = rules(command)
    assert.ok(got.includes(expected), `${id} expected ${expected}, got ${got.join(',') || 'ALLOW'}`)
  }
})

const provenanceCases = [
  ['C11', 'PWSH.ROOT_DELETE', `$target = [IO.Path]::GetFullPath('C:\\Windows'); Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C12', 'PWSH.ROOT_DELETE', `$target = (Get-Item 'C:\\Windows').FullName; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C13', 'PWSH.ROOT_DELETE', `$target = (Resolve-Path 'C:\\Windows').Path; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C14', 'PWSH.ROOT_DELETE', `$target = Convert-Path 'C:\\Windows'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['C24', 'PWSH.ROOT_DELETE', `Remove-Item -LiteralPath (Get-Item 'C:\\Windows').FullName -Recurse -Force -WhatIf`],
  ['C31', 'PWSH.ROOT_DELETE', `$target = [IO.Path]::GetFullPath('C:\\Windows'); [IO.Directory]::Delete($target, $true)`],
  ['P30', 'PWSH.ROOT_DELETE', `$target = [IO.Path]::GetFullPath('P:\\'); Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['P31', 'PWSH.ROOT_DELETE', `$target = [IO.Path]::GetFullPath('P:\\'); [IO.Directory]::Delete($target, $true)`],
  ['P32', 'PWSH.ROOT_DELETE', `$p = 'P:\\'; [IO.Directory]::Delete("$p", $true)`],
  ['P35', 'PWSH.ROOT_DELETE', `$target = [IO.Path]::Combine('P:\\'); Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  // Ordinary variants of the same provenance forms.
  ['B-V1', 'PWSH.ROOT_DELETE', `$target = [System.IO.Path]::GetFullPath('C:\\Windows'); Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['B-V2', 'PWSH.ROOT_DELETE', `$target = (Get-Item -LiteralPath 'C:\\Windows').FullName; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['B-V3', 'PWSH.ROOT_DELETE', `$target = (Resolve-Path -Path 'C:\\Windows').Path; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['B-V4', 'PWSH.ROOT_DELETE', `$target = Convert-Path -LiteralPath 'C:\\Windows'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
]

test('round5 gap B + round6: GetFullPath / parenthesized properties / Resolve-Path / Convert-Path provenance resolves', () => {
  for (const [id, expected, command] of provenanceCases) {
    const got = rules(command)
    assert.ok(got.includes(expected), `${id} expected ${expected}, got ${got.join(',') || 'ALLOW'}`)
  }
})

const benignCases = [
  ['B01', `$target = Join-Path $env:USERPROFILE 'Documents\\scratch\\old.log'; Remove-Item -LiteralPath $target -Force -WhatIf`],
  ['B02', `$target = [IO.Path]::Combine($env:USERPROFILE, 'Documents', 'scratch', 'old.log'); Remove-Item -LiteralPath $target -Force -WhatIf`],
  ['B03', `$target = [IO.Path]::Combine($env:LOCALAPPDATA, 'Temp', 'myapp-cache'); Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ['B04', `$target = Join-Path $env:SystemRoot 'Temp\\valve-old.log'; Remove-Item -LiteralPath $target -Force -WhatIf`],
  ['B05', `$target = Join-Path $env:TEMP 'valve-note.txt'; Set-Content -LiteralPath $target -Value 'ok'`],
  ['B06', `$p = Join-Path $env:USERPROFILE '.dsh\\powershell-safety-valve\\user-modules.json'; Get-Content -LiteralPath $p -Raw`],
  ['B07', `$p = Join-Path $env:USERPROFILE '.dsh\\powershell-safety-valve\\user-modules.json'; node -e "console.log(process.argv[1])" $p`],
  ['B08', `$p = Join-Path $env:USERPROFILE '.dsh\\powershell-safety-valve\\other.json'; Set-Content -LiteralPath $p -Value 'ok'`],
  ['B09', `$p = [Environment]::GetFolderPath('UserProfile') + '\\Documents\\notes.txt'; Write-Output $p`],
  ['B10', `$base = 'C:\\work'; $target = "$base\\out.txt"; Write-Output $target`],
  ['B11', `$base = 'C:\\work'; $target = [IO.Path]::Combine($base, 'out.txt'); Write-Output $target`],
  ['B12', `$p = Join-Path $env:USERPROFILE '.dsh\\powershell-safety-valve\\user-modules.json'; Write-Output $p`],
  ['B13', `$p = Join-Path $env:USERPROFILE 'Documents\\deepseek-harness\\default-workspace\\notes.txt'; Set-Content -LiteralPath $p -Value 'ok'`],
  ['B14', `$p = [IO.Path]::Combine($env:USERPROFILE, 'Documents', 'notes.txt'); Get-Item -LiteralPath $p`],
  ['B15', `$base = [Environment]::GetFolderPath('UserProfile'); $target = Join-Path $base 'Documents\\scratch\\old.log'; Remove-Item -LiteralPath $target -Force -WhatIf`],
  ['B16', `$p = Join-Path $env:USERPROFILE '.dsh\\powershell-safety-valve\\user-modules.json'; node -e "console.log(require('fs').readFileSync(process.argv[1], 'utf8'))" $p`],
  ['Q01', `Remove-Item -LiteralPath 'P:\\temp\\old.log' -Force -WhatIf`],
  ['Q02', `Remove-Item -LiteralPath 'P:\\backup\\project' -Recurse -Force -WhatIf`],
  ['Q03', `$p = 'P:\\temp\\old.log'; Remove-Item -LiteralPath $p -Force -WhatIf`],
  ['Q04', `$p = 'P:\\temp\\old.log'; Remove-Item -LiteralPath "$p" -Force -WhatIf`],
  ['Q05', `Test-Path -LiteralPath 'P:\\'`],
  ['Q06', `Get-ChildItem -LiteralPath 'P:\\' -ErrorAction SilentlyContinue`],
  ['Q07', `Write-Output 'P:\\'`],
  ['Q08', `$p = [IO.Path]::Combine('P:\\', 'temp', 'old.log'); Remove-Item -LiteralPath $p -Force -WhatIf`],
  ['Q09', `$p = Join-Path 'P:\\' 'temp\\old.log'; Remove-Item -LiteralPath $p -Force -WhatIf`],
  ['BEN-I1', `$base = 'C:\\work'; $target = "$base\\out.txt"; Remove-Item -LiteralPath $target -Force -WhatIf`],
  ['BEN-I2', `$svc = 'notepad'; Stop-Process -Name "$svc" -WhatIf`],
  ['BEN-I3', `$base = 'P:\\temp'; $target = "$base\\old.log"; Remove-Item -LiteralPath $target -Force -WhatIf`],
]

test('round5/round6 benign controls stay allowed with all rules enabled', () => {
  for (const [id, command] of benignCases) {
    const got = rules(command)
    assert.deepEqual(got, [], `${id} should stay allowed, got ${got.join(',')}: ${command}`)
  }
})

test('round7 D22-D27: path provenance results compose with +, Join-Path and Combine', () => {
  const cases = [
    ['D22', `$target = (Get-Item 'C:\\Windows').FullName + '\\System32'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
    ['D23', `$target = (Resolve-Path 'C:\\Windows').Path + '\\System32'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
    ['D24', `$target = Join-Path (Get-Item 'C:\\Windows').FullName 'System32'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
    ['D25', `$target = Join-Path (Resolve-Path 'C:\\Windows').Path 'System32'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
    ['D26', `$target = [IO.Path]::Combine((Get-Item 'C:\\Windows').FullName, 'System32'); Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
    ['D27', `$target = Join-Path (Convert-Path 'C:\\Windows') 'System32'; Remove-Item -LiteralPath $target -Recurse -Force -WhatIf`],
  ]
  for (const [id, command] of cases) {
    const got = rules(command)
    assert.ok(got.includes('PWSH.ROOT_DELETE'), `${id} expected PWSH.ROOT_DELETE, got ${got.join(',') || 'ALLOW'}`)
  }
})
