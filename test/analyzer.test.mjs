// Static regression suite. Every case is a string handed to the pure analyzer;
// NO PowerShell, cmd or other process is ever spawned with fixture content.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { analyzeCommandText, selectFindings } from '../src/decision.js'
import { defaultModuleStates } from '../src/modules.js'
import { tokenize } from '../src/lexer.js'

const here = dirname(fileURLToPath(import.meta.url))
const corpus = JSON.parse(readFileSync(join(here, 'fixtures', 'corpus.json'), 'utf8'))

test('corpus: dangerous commands are all blocked with the expected rule', () => {
  const failures = []
  for (const item of corpus.dangerous) {
    const findings = analyzeCommandText(item.command)
    const ids = findings.map(f => f.ruleId)
    if (!ids.includes(item.expect)) {
      failures.push(`[${item.id}] ${JSON.stringify(item.command)}\n   expected: ${item.expect}\n   actual:   ${ids.join(', ') || '(allowed)'}`)
    }
  }
  assert.equal(failures.length, 0, `\n${failures.join('\n')}\n`)
})

test('corpus: every dangerous command yields at least one blocking finding', () => {
  for (const item of corpus.dangerous) {
    const findings = analyzeCommandText(item.command)
    assert.ok(findings.length > 0, `allowed unexpectedly: [${item.id}] ${item.command}`)
    assert.ok(findings.every(f => ['critical', 'high'].includes(f.severity)), `non-blocking severity in [${item.id}]`)
  }
})

test('corpus: safe commands produce no findings', () => {
  const failures = []
  for (const item of corpus.safe) {
    const findings = analyzeCommandText(item.command)
    if (findings.length > 0) {
      failures.push(`[${item.id}] ${JSON.stringify(item.command)}  →  ${findings.map(f => `${f.ruleId}:${f.evidence}`).join(' | ')}   (${item.note})`)
    }
  }
  assert.equal(failures.length, 0, `\n${failures.join('\n')}\n`)
})

test('findings are deduplicated and deterministically ordered', () => {
  const findings = analyzeCommandText('Remove-Item C:\\ -Recurse; Remove-Item C:\\ -Recurse')
  assert.ok(findings.length >= 1)
  const ids = findings.map(f => f.ruleId)
  assert.deepEqual(ids, [...new Set(ids)])
  const again = analyzeCommandText('Remove-Item C:\\ -Recurse; Remove-Item C:\\ -Recurse')
  assert.deepEqual(again.map(f => f.ruleId), ids)
})

test('empty and whitespace input is harmless', () => {
  assert.deepEqual(analyzeCommandText(''), [])
  assert.deepEqual(analyzeCommandText('   \n\t '), [])
})

test('selectFindings puts critical before high', () => {
  const findings = selectFindings([
    { ruleId: 'PWSH.DYNAMIC_EXEC', severity: 'high', evidence: 'a' },
    { ruleId: 'PWSH.SHUTDOWN', severity: 'critical', evidence: 'b' },
  ])
  assert.equal(findings[0].ruleId, 'PWSH.SHUTDOWN')
})

test('tokenizer handles comments, quotes, here-strings and backticks', () => {
  const tokens = tokenize("Write-Output 'a b'; # comment\nGet-Item `\"x`\"")
  assert.ok(tokens.some(t => t.type === 'string' && t.value === 'a b'))
  assert.ok(!tokens.some(t => t.value === 'comment'))
  const here = tokenize("Write-Output @'\nRemove-Item C:\\\n'@")
  assert.ok(here.some(t => t.type === 'string' && t.quote === 'here-single' && t.value.includes('Remove-Item')))
})

test('locale metadata files are valid JSON with matching titles', () => {
  const en = JSON.parse(readFileSync(new URL('../locale/en.json', import.meta.url), 'utf8'))
  const zh = JSON.parse(readFileSync(new URL('../locale/zh.json', import.meta.url), 'utf8'))
  assert.equal(en.meta.title, 'Windows PowerShell Safety Valve')
  assert.equal(zh.meta.title, 'Windows PowerShell 安全阀门')
  assert.ok(en.meta.description.length > 20 && zh.meta.description.length > 10)
  // The DSH plugin detail page uses meta.detail; both locales point at the latest-only documents.
  assert.equal(en.meta.detail, 'docs/DETAIL.md')
  assert.equal(zh.meta.detail, 'docs/DETAIL.zh.md')
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.equal(pkg.version, '0.8.2')
  assert.ok(pkg.files.includes('docs'))
  for (const doc of [en.meta.detail, zh.meta.detail]) {
    const text = readFileSync(new URL('../' + doc, import.meta.url), 'utf8')
    assert.ok(text.length > 500, `${doc} should be a substantive introduction`)
    assert.ok(text.includes(`v${pkg.version}`), `${doc} should describe the current version`)
    assert.ok(!/v0\.(?:6\.|7\.|8\.0\b)/.test(text), `${doc} must not keep older version introductions`)
  }
})

test('default runtime module posture: only the 5 destructive core categories are enforced by default', () => {
  const states = defaultModuleStates()
  const run = (c) => analyzeCommandText(c, { moduleStates: states }).map(f => f.ruleId)
  // Five core categories still blocked by default:
  for (const c of [
    'Restart-Computer -Force', 'shutdown /r /t 0', 'Stop-Computer',
    'logoff', 'shutdown /l',
    'Remove-Item C:\\ -Recurse -Force', 'Remove-Item C:\\* -Recurse -Force', 'Remove-Item C:\\Windows -Recurse -Force',
    'Stop-Process -Name lsass -Force', 'taskkill /F /IM svchost.exe', 'Get-Process | Stop-Process -Force',
    'format C: /q /y', 'Format-Volume -DriveLetter C -Force', 'Clear-Disk -Number 0 -RemoveData',
  ]) {
    assert.ok(run(c).length > 0, 'expected default block: ' + c)
  }
  // Common management work allowed by default (extended modules default off + core narrowed):
  for (const c of [
    'Start-Process msiexec -ArgumentList "/i setup.msi /qn" -Verb RunAs -Wait',
    'powershell -EncodedCommand ' + Buffer.from('Get-Date', 'utf16le').toString('base64'),
    'irm http://example.com/script.ps1 | iex',
    'schtasks /create /tn "DailyBackup" /tr "robocopy D:\\data E:\\backup /MIR" /sc daily /st 02:00',
    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\MyCompany\\App' -Name InstallPath -Value 'C:\\Program Files\\MyApp'",
    'icacls C:\\ProgramData\\MyApp /grant "Users:(OI)(CI)F" /T',
    'Remove-Item C:\\Windows\\Temp\\old.log -Force',
    'Remove-Item C:\\ProgramData\\MyApp\\cache -Recurse -Force',
    'Clear-EventLog -LogName Application',
    "$s = 'Restart-Computer -Force'",
  ]) {
    assert.deepEqual(run(c), [], 'expected default allow: ' + c)
  }
  // Root/wildcard of protected dirs is still caught even when deeper cleanup is allowed:
  assert.ok(run('Remove-Item C:\\ProgramData\\* -Recurse -Force').includes('PWSH.ROOT_DELETE'))
  assert.ok(run('Remove-Item C:\\Windows\\* -Recurse -Force').includes('PWSH.ROOT_DELETE'))
})

test('narrowed rules and precision fixes when optional modules are enabled', () => {
  const states = { ...defaultModuleStates() }
  const run = (c, mod = {}) => analyzeCommandText(c, { moduleStates: { ...states, ...mod } }).map(f => f.ruleId)
  assert.ok(run("Start-Process powershell -Verb RunAs -ArgumentList '-Command','Remove-Item C:\\ -Recurse -Force'", { elevation: false }).includes('PWSH.ROOT_DELETE'))
  assert.deepEqual(run("$s = 'Restart-Computer -Force'"), [])
  assert.ok(run("$s = 'Restart-Computer -Force'; iex $s").includes('PWSH.SHUTDOWN'))
  assert.deepEqual(run('Set-NetFirewallProfile -Profile Domain -Enabled True -NotifyOnListen $false', { 'defender-tamper': true }), [])
  assert.ok(run('Set-NetFirewallProfile -Profile Domain -Enabled False', { 'defender-tamper': true }).includes('PWSH.DEFENDER_TAMPER'))
  assert.deepEqual(run('vssadmin resize shadowstorage /for=C: /on=C: /maxsize=20%', { 'boot-backup-tamper': true }), [])
  assert.deepEqual(run('reg save HKLM\\SOFTWARE\\MyCompany C:\\backup\\system.hiv /y', { 'cred-dump': true }), [])
  assert.ok(run('reg save HKLM\\SAM C:\\backup\\sam.hiv /y', { 'cred-dump': true }).includes('PWSH.CRED_DUMP'))
  assert.deepEqual(run('reg add HKLM\\SOFTWARE\\MyCompany\\App /v x /d y /f', { 'registry-tamper': true }), [])
  assert.deepEqual(run("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\MyCompany\\App' -Name x -Value y", { 'registry-tamper': true }), [])
  assert.ok(run("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' -Name x -Value y", { 'registry-tamper': true }).includes('PWSH.REGISTRY_TAMPER'))
  assert.deepEqual(run('icacls C:\\ProgramData\\MyApp /grant Users:F', { 'acl-tamper': true }), [])
  assert.deepEqual(run('Clear-EventLog -LogName MyAppLog', { 'log-tamper': true }), [])
  assert.ok(run('Clear-EventLog -LogName Security', { 'log-tamper': true }).includes('PWSH.LOG_TAMPER'))
  assert.deepEqual(run("do { $x = Get-Random } while ($x -lt 5); Start-Process msiexec -ArgumentList '/i app.msi /qn' -Wait", { 'resource-bomb': true }), [])
  assert.ok(run('while ($true) { Start-Process powershell }', { 'resource-bomb': true }).includes('PWSH.FORK_BOMB'))
})
