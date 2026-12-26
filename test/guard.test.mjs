// Static-only tests for script-file inspection, PTC scan, decisions and config.
// No process is spawned; readScript callbacks are pure in-memory functions.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { analyzeCommandText, scanPtcProgram, dangerousVerdict, blockAllVerdict, extractTarget, verdictInfo, isReviewedTool } from '../src/decision.js'
import { validateConfig, normalizeConfig, Config } from '../src/config.js'

const virtualFiles = {
  'c:\\work\\safe.ps1': 'Get-Date\nGet-ChildItem -Force\n',
  'c:\\work\\danger.ps1': 'Get-Date\nStop-Computer -Force\n',
  'c:\\work\\nested.ps1': '& ".\\danger.ps1"\n',
  'c:\\work\\encoded.ps1': 'powershell -EncodedCommand SQBFAFgA\n',
}
function readScript(p) {
  // Mirror the plugin: resolve relative paths against a virtual working directory before lookup.
  let key = String(p).replace(/\//g, '\\')
  if (!/^[a-zA-Z]:\\/.test(key)) key = 'c:\\work\\' + key.replace(/^\.\\/, '')
  key = key.toLowerCase()
  if (!(key in virtualFiles)) return { ok: false, reason: 'not-found' }
  return { ok: true, text: virtualFiles[key], resolvedPath: key }
}

test('safe script file is allowed', () => {
  const f = analyzeCommandText('.\\safe.ps1', { readScript })
  assert.deepEqual(f, [])
})

test('dangerous script file is blocked', () => {
  const f = analyzeCommandText('.\\danger.ps1', { readScript })
  assert.ok(f.some(x => x.ruleId === 'PWSH.SHUTDOWN'))
})

test('dot-sourced, call-operator, & path and nested script invocation are inspected', () => {
  for (const c of ['. .\\danger.ps1', '& .\\danger.ps1', '.\\danger.ps1', '& "c:\\work\\danger.ps1"']) {
    const f = analyzeCommandText(c, { readScript })
    assert.ok(f.some(x => x.ruleId === 'PWSH.SHUTDOWN'), `expected block: ${c}`)
  }
  const nested = analyzeCommandText('.\\nested.ps1', { readScript })
  assert.ok(nested.some(x => x.ruleId === 'PWSH.SHUTDOWN'))
})

test('encoded command inside script is inspected', () => {
  const f = analyzeCommandText('.\\encoded.ps1', { readScript })
  assert.ok(f.some(x => x.ruleId === 'PWSH.ENCODED_EXEC' || x.ruleId === 'PWSH.SHUTDOWN' || x.ruleId === 'PWSH.DOWNLOAD_EXEC'))
})

test('non-existent script is left to runtime (allowed) but missing reader blocks', () => {
  assert.deepEqual(analyzeCommandText('.\\missing.ps1', { readScript }), [])
  const f = analyzeCommandText('.\\safe.ps1')
  assert.ok(f.some(x => x.ruleId === 'PWSH.SCRIPT_UNVERIFIED'))
})

test('unreadable script blocks with SCRIPT_UNVERIFIED', () => {
  const f = analyzeCommandText('.\\x.ps1', { readScript: () => ({ ok: false, reason: 'EACCES' }) })
  assert.ok(f.some(x => x.ruleId === 'PWSH.SCRIPT_UNVERIFIED'))
})

test('start-process with script file is inspected', () => {
  const f = analyzeCommandText("Start-Process -FilePath '.\\danger.ps1'", { readScript })
  assert.ok(f.some(x => x.ruleId === 'PWSH.SHUTDOWN'))
})

test('PTC run_code scan: literal dangerous tool call blocked, child_process blocked', () => {
  assert.ok(scanPtcProgram("await tools.pwsh({ command: 'Restart-Computer -Force', description: 'x' })").some(f => f.ruleId === 'PWSH.SHUTDOWN'))
  assert.ok(scanPtcProgram("const { exec } = await import('node:child_process'); exec('x')").some(f => f.ruleId === 'PWSH.DYNAMIC_EXEC'))
  assert.ok(scanPtcProgram("await tools.pwsh({ command: someVar, description: 'x' })").some(f => f.ruleId === 'PWSH.DYNAMIC_EXEC'))
  assert.deepEqual(scanPtcProgram("await tools.pwsh({ command: 'Get-Date', description: 'x' })"), [])
})

test('decision verdicts shape', () => {
  const v = dangerousVerdict('pwsh', [{ ruleId: 'PWSH.SHUTDOWN', severity: 'critical', category: 'power', title: '关机 / 重启 / 休眠', description: '', evidence: 'Restart-Computer', line: 1 }])
  assert.equal(v.allow, false)
  assert.equal(v.mode, 'dangerous-only')
  assert.match(v.modelText, /PWSH\.SHUTDOWN/)
  assert.ok(!/^Error:/.test(v.modelText), 'Error prefix is added by the pipeline')
  const info = verdictInfo(v)
  assert.equal(info.code, 'SAFETY_VALVE_DENIED')
  const b = blockAllVerdict('pwsh', 'Get-Date')
  assert.equal(b.allow, false)
  assert.equal(b.mode, 'block-all')
  assert.match(b.modelText, /block-all/)
  // First line doubles as the collapsed Web GUI error summary: rule ID + title + evidence must be visible.
  const firstLine = v.modelText.split('\n')[0]
  assert.ok(firstLine.includes('已拦截 pwsh') && firstLine.includes('PWSH.SHUTDOWN'), firstLine)
  assert.ok(firstLine.includes('关机 / 重启 / 休眠') && firstLine.includes('Restart-Computer'), firstLine)
  const bFirstLine = b.modelText.split('\n')[0]
  assert.ok(bFirstLine.includes('block-all') && bFirstLine.includes('Get-Date'), bFirstLine)
})

test('tool target extraction and reviewed tool set', () => {
  assert.deepEqual(extractTarget('pwsh', { command: 'Get-Date', description: 'x' }), { kind: 'command', text: 'Get-Date' })
  assert.deepEqual(extractTarget('bash', { command: 'ls' }), { kind: 'command', text: 'ls' })
  assert.equal(isReviewedTool('pwsh'), true)
  assert.equal(isReviewedTool('bash'), true)
  assert.equal(isReviewedTool('terminal_send'), true)
  assert.equal(isReviewedTool('read'), false)
  assert.equal(isReviewedTool('read_image'), false)
  assert.equal(isReviewedTool('edit'), false)
})

test('config validation defaults, overrides, rejects', () => {
  assert.equal(normalizeConfig(undefined).mode, 'dangerous-only')
  assert.equal(normalizeConfig({ mode: 'block-all' }).mode, 'block-all')
  const ok = Config['~standard'].validate({ mode: 'block-all', maxInputChars: 4096 })
  assert.equal(ok.value.mode, 'block-all')
  assert.equal(ok.value.maxInputChars, 4096)
  assert.ok('issues' in validateConfig({ mode: 'nope' }))
  assert.ok('issues' in validateConfig({ unknownOption: 1 }))
  assert.ok('issues' in validateConfig({ maxAnalysisDepth: 0 }))
  assert.ok('issues' in validateConfig({ logDenials: 'yes' }))
  assert.ok('issues' in validateConfig('not-an-object'))
})

test('oversized input is blocked by INPUT_TOO_LARGE', () => {
  const big = 'Get-Date; '.repeat(400) // > 1024 chars
  const f = analyzeCommandText(big, { maxInputChars: 1024 })
  assert.ok(f.some(x => x.ruleId === 'PWSH.INPUT_TOO_LARGE'))
})

test('deep nesting is bounded and fails closed', () => {
  // Each nesting level doubles the single-quote escapes, so keep the literal depth modest (8 levels ≈ 1.7 KB).
  let s = 'Restart-Computer'
  for (let i = 0; i < 8; i++) s = `Invoke-Expression '${s.replaceAll("'", "''")}'`
  const f = analyzeCommandText(s, { maxAnalysisDepth: 3 })
  assert.ok(f.length > 0)
  assert.ok(f.some(x => x.ruleId === 'PWSH.SHUTDOWN' || x.ruleId === 'PWSH.DYNAMIC_EXEC'))
})
