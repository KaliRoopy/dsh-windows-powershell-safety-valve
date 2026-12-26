import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { ensureTestRuntime } from '../scripts/test-runtime.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const TMP_STATE = mkdtempSync(path.join(os.tmpdir(), 'valve-diag-state-'))

let runtimeInfo = { dir: null, source: 'none' }
try { runtimeInfo = ensureTestRuntime() } catch (error) { console.error('test runtime extraction failed:', error?.message ?? error) }
const RUNTIME = runtimeInfo.dir ?? ''
const available = runtimeInfo.source !== 'none'
  && existsSync(path.join(RUNTIME, 'cordis', 'lib', 'index.js'))
  && existsSync(path.join(RUNTIME, 'dsh-tools', 'lib', 'index.js'))

const describeRuntime = available ? test : test.skip
const pluginUrl = pathToFileURL(path.join(here, '..', 'index.js')).href

const errorLine = id => `    + CategoryInfo          : InvalidArgument: (:) [], ParameterBindingException\r\n    + FullyQualifiedErrorId : ${id}`

let ctx
let toolsModule
let bodyCalls = []
let seq = 0

/**
 * A stub pwsh tool that mirrors the REAL @deepseek-ai/dsh-tool-pwsh result shape:
 * native non-zero exits are successful tool results whose rendered text ends with
 * `[exit code: N]` and whose value carries structured `exitCode`.
 */
function foreground({ exitCode = 0, stdout = '', stderr = '', timedOut = false, signal = null }) {
  return { kind: 'foreground', exitCode, signal, timedOut, aborted: false, timeoutMs: 1000,
    stdout: { text: stdout, truncated: false }, stderr: { text: stderr, truncated: false } }
}

function simulatePwsh(command) {
  if (command === 'grep beta' || command === "Write-Output 'alpha','beta' | grep beta") {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: 'grep : 无法将“grep”项识别为 cmdlet、函数、脚本文件或可运行程序的名称。\r\n' + errorLine('CommandNotFoundException') }) }
  }
  if (command.startsWith('grep beta; $__dshChainOk')) {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: 'grep : 无法将“grep”项识别为 cmdlet、函数或可运行程序的名称。\r\n' + errorLine('CommandNotFoundException') }) }
  }
  if (command === 'which -a node') {
    // Exercise the post-execute path for a genuinely failed (isError) tool result.
    return { kind: 'throw', message: 'which : 无法将“which”项识别为 cmdlet、函数或可运行程序的名称。\n' + errorLine('CommandNotFoundException') + '\n[exit code: 1]' }
  }
  if (command === 'ls -lah') {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: 'Get-ChildItem : 找不到与参数名称“lah”匹配的参数。\r\n' + errorLine('NamedParameterNotFound,Microsoft.PowerShell.Commands.GetChildItemCommand') }) }
  }
  if (command === 'Write-Output m1 && Write-Output m2 && Write-Output m3') {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: '标记“&&”不是此版本中的有效语句分隔符。\r\n' + errorLine('InvalidEndOfLine') }) }
  }
  if (command === "$x = $null ?? 'fallback'") {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: '表达式或语句中包含意外的标记“??”。\r\n' + errorLine('UnexpectedToken') }) }
  }
  if (command === 'grep beta; which node') {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: 'grep : not recognized\r\n' + errorLine('CommandNotFoundException') + '\r\nwhich : not recognized\r\n' + errorLine('CommandNotFoundException') }) }
  }
  if (command === 'grep slowfile') {
    return { kind: 'return', value: foreground({ exitCode: 1, timedOut: true, stderr: 'grep : not recognized\r\n' + errorLine('CommandNotFoundException') }) }
  }
  if (command === 'grep missingfile') {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: 'grep: missingfile: No such file or directory' }) }
  }
  if (command === "Write-Output 'grep beta'; Get-DoesNotExist") {
    return { kind: 'return', value: foreground({ exitCode: 1, stderr: 'Get-DoesNotExist : not recognized\r\n' + errorLine('CommandNotFoundException') }) }
  }
  return { kind: 'return', value: foreground({ exitCode: 0, stdout: 'stub-executed' }) }
}

describeRuntime('failure diagnostics in the real Cordis + dsh-tools pipeline', () => {
  before(async () => {
    const pluginNamespace = await import(pluginUrl)
    const cordis = await import(pathToFileURL(path.join(RUNTIME, 'cordis', 'lib', 'index.js')).href)
    toolsModule = await import(pathToFileURL(path.join(RUNTIME, 'dsh-tools', 'lib', 'index.js')).href)
    const nativeRegistryModule = await import(pathToFileURL(path.join(RUNTIME, 'dsh-tool-registry-native', 'lib', 'index.js')).href)
    const llm = await import(pathToFileURL(path.join(RUNTIME, 'dsh-llm', 'lib', 'index.js')).href)

    class StubSystemPrompt {
      constructor(c) { this.ctx = c; c.provide('systemPrompt', this) }
      tools() { return () => {} }
    }
    ctx = new cordis.Context()
    new StubSystemPrompt(ctx)
    ctx.plugin(toolsModule.ToolsService)
    await ctx.start?.()
    ctx.plugin(nativeRegistryModule)

    ctx.tools.register(toolsModule.defineTool({
      name: 'pwsh',
      description: 'stub mirroring dsh-tool-pwsh result shape',
      parameters: { command: { type: 'string', required: true }, description: { type: 'string' } },
      output: {
        schema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            kind: { type: 'string', const: 'foreground' },
            exitCode: { oneOf: [{ type: 'integer' }, { type: 'null' }] },
            signal: { oneOf: [{ type: 'string' }, { type: 'null' }] },
            timedOut: { type: 'boolean' },
            aborted: { type: 'boolean' },
            timeoutMs: { type: 'number' },
            stdout: { type: 'object', additionalProperties: false, properties: { text: { type: 'string' }, truncated: { type: 'boolean' } } },
            stderr: { type: 'object', additionalProperties: false, properties: { text: { type: 'string' }, truncated: { type: 'boolean' } } },
          },
        },
        render: (_args, value) => {
          let body = value.stdout?.text ?? ''
          const err = value.stderr?.text ?? ''
          if (err.length > 0) {
            if (body.length > 0 && !body.endsWith('\n')) body += '\n'
            body += `[stderr]\n${err}`
          }
          if (body.length === 0) body = '(no output)'
          const markers = []
          if (value.timedOut) markers.push(`[timed out after ${value.timeoutMs}ms]`)
          if (value.signal !== null) markers.push(`[killed by signal: ${value.signal}]`)
          else if (value.exitCode !== 0) markers.push(`[exit code: ${value.exitCode}]`)
          if (markers.length === 0) return [{ type: 'text', text: body }]
          if (!body.endsWith('\n')) body += '\n'
          return [{ type: 'text', text: body + markers.join('\n') }]
        },
      },
      execute: async (args) => {
        bodyCalls.push({ tool: 'pwsh', args })
        const simulated = simulatePwsh(args.command)
        if (simulated.kind === 'throw') {
          const error = new llm.HarnessError(simulated.message, 'PWSH_STUB_FAILURE')
          throw error
        }
        return simulated.value
      },
    }))
    ctx.plugin(pluginNamespace, { stateDir: TMP_STATE })
    await new Promise(resolve => setTimeout(resolve, 30))
  })

  after(async () => {
    try { await ctx?.stop?.() } catch { /* ignore */ }
    try { rmSync(TMP_STATE, { recursive: true, force: true }) } catch { /* ignore */ }
  })

  async function callTool(command) {
    bodyCalls = []
    const id = `diag-${++seq}`
    const batch = await ctx.tools.execute({
      calls: [{ type: 'tool-call', id, name: 'pwsh', arguments: JSON.stringify({ description: 'diagnostic fixture', command }) }],
      signal: new AbortController().signal,
    })
    return batch.results[0]?.result ?? batch.results[0]
  }

  function texts(result) {
    return (result?.content ?? []).map(b => b?.text ?? '').join('\n')
  }

  test('native exit code 1, stderr and diagnostic hint arrive in one tool result', async () => {
    const r = await callTool("Write-Output 'alpha','beta' | grep beta")
    assert.equal(bodyCalls.length, 1, 'one tool call executes the body exactly once')
    assert.equal(r.isError ?? false, false, 'native non-zero exits are normal results in DSH')
    assert.equal(r.value.exitCode, 1, 'structured exit code is untouched')
    const t = texts(r)
    assert.ok(t.startsWith('[PowerShell 5.1 诊断提示]'), 'diagnostic is prepended')
    assert.match(t, /Select-String -Pattern/)
    assert.match(t, /\[stderr\]/)
    assert.match(t, /grep :/)
    assert.match(t, /\[exit code: 1\]$/, 'native exit marker remains last for terminal-card parsing')
  })

  test('ls -la, multi-segment && and PowerShell 7 ?? all get same-result hints', async () => {
    let r = await callTool('ls -lah')
    assert.equal(r.value.exitCode, 1)
    assert.match(texts(r), /Get-ChildItem -Force/)
    assert.match(texts(r), /\[exit code: 1\]$/)

    r = await callTool('Write-Output m1 && Write-Output m2 && Write-Output m3')
    assert.equal(r.value.exitCode, 1)
    assert.match(texts(r), /只自动修复单个简单链/)
    assert.match(texts(r), /\[exit code: 1\]$/)

    r = await callTool("$x = $null ?? 'fallback'")
    assert.equal(r.value.exitCode, 1)
    assert.match(texts(r), /空值合并运算符/)
    assert.match(texts(r), /\[exit code: 1\]$/)
  })

  test('auto-repair summary and failure diagnostic compose in the same result', async () => {
    const r = await callTool('grep beta && Write-Output done')
    assert.equal(bodyCalls.length, 1)
    assert.equal(bodyCalls[0].args.command, 'grep beta; $__dshChainOk = $?; if ($__dshChainOk) { Write-Output done } else { $host.SetShouldExit(1) }')
    assert.equal(r.value.exitCode, 1)
    const t = texts(r)
    assert.match(t, /^\[PowerShell 5\.1 自动修复\]/)
    assert.match(t, /\[PowerShell 5\.1 诊断提示\]/)
    assert.match(t, /Select-String -Pattern/)
    assert.match(t, /\[exit code: 1\]$/)
  })

  test('narrow Bash/POSIX lines are auto-repaired before analysis and reach the body once', async () => {
    const cases = [
      ['ls -la', 'Get-ChildItem -Force'],
      ['which node', 'Get-Command node'],
      ['head -n 2 README.md', "Get-Content -LiteralPath 'README.md' -Encoding UTF8 -TotalCount 2"],
      ["Join-Path 'a' 'b' 'c'", "Join-Path (Join-Path 'a' 'b') 'c'"],
      ['[ -d . ] && Write-Output yes', "if (Test-Path -LiteralPath '.' -PathType Container) { Write-Output yes } else { $host.SetShouldExit(1) }"],
      ['Get-Content -LiteralPath a.bin -AsByteStream', 'Get-Content -LiteralPath a.bin -Encoding Byte'],
    ]
    for (const [source, expected] of cases) {
      const r = await callTool(source)
      assert.equal(bodyCalls.length, 1, 'repaired command reaches the body exactly once: ' + source)
      assert.equal(bodyCalls[0].args.command, expected)
      assert.equal(r.value.exitCode, 0)
      const t = texts(r)
      assert.match(t, /^\[PowerShell 5\.1 自动修复\]/)
      assert.doesNotMatch(t, /诊断提示/)
    }
  })

  test('failed isError results keep isError/error metadata and still gain a diagnostic', async () => {
    const r = await callTool('which -a node')
    assert.equal(r.isError, true, 'the thrown tool failure stays failed')
    assert.ok(r.error, 'original error object is preserved')
    assert.equal(r.error.info?.code, 'PWSH_STUB_FAILURE')
    assert.match(r.error.message, /which :/)
    const t = texts(r)
    assert.ok(t.startsWith('[PowerShell 5.1 诊断提示]'))
    assert.match(t, /Get-Command/)
    assert.match(t, /\[exit code: 1\]$/)
  })

  test('multiple hints are shown together, but capped', async () => {
    const r = await callTool('grep beta; which node')
    assert.equal(r.value.exitCode, 1)
    const t = texts(r)
    assert.match(t, /Select-String -Pattern/)
    assert.match(t, /Get-Command/)
    assert.ok((t.match(/^- /gm) ?? []).length <= 3)
    assert.match(t, /\[exit code: 1\]$/)
  })

  test('success, unrelated failure, timeout and quoted text get no diagnostic', async () => {
    let r = await callTool('Get-ChildItem -Force')
    assert.equal(r.value.exitCode, 0)
    assert.doesNotMatch(texts(r), /诊断提示/)
    assert.equal(texts(r), 'stub-executed')

    r = await callTool('grep missingfile')
    assert.equal(r.value.exitCode, 1)
    assert.doesNotMatch(texts(r), /诊断提示/)
    assert.match(texts(r), /\[exit code: 1\]$/)

    r = await callTool('grep slowfile')
    assert.equal(r.value.exitCode, 1)
    assert.match(texts(r), /\[timed out after 1000ms\]/)
    assert.doesNotMatch(texts(r), /诊断提示/)

    r = await callTool("Write-Output 'grep beta'; Get-DoesNotExist")
    assert.equal(r.value.exitCode, 1)
    assert.doesNotMatch(texts(r), /诊断提示/)
  })
})
