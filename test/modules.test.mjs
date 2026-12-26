// Module system tests: pure logic + in-memory HTTP handlers + client bundle in node:vm.
// Every dangerous command is only a string passed to the analyzer. Temporary state files are
// written ONLY inside a freshly created os.tmpdir() folder and removed afterwards.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import vm from 'node:vm'
import { EventEmitter } from 'node:events'
import { readFileSync } from 'node:fs'
import { RULES } from '../src/rules.js'
import {
  MODULES, MODULE_BY_ID, RULE_TO_MODULE, USER_ONLY_MODULE_IDS, AGENT_TOGGLEABLE_MODULE_IDS,
  defaultModuleStates, isRuleEnabled,
} from '../src/modules.js'
import { createModuleStore } from '../src/module-store.js'
import { registerModuleBridge, BRIDGE_BASE } from '../src/ui-bridge.js'
import { analyzeCommandText } from '../src/decision.js'
import { buildValveTargets, checkFileToolCall, VALVE_TAMPER_RULE } from '../src/self-protect.js'
import { validateConfig } from '../src/config.js'

const LOCKED_CORE_IDS = ['shutdown-restart', 'logoff', 'root-delete', 'kill-system-process', 'disk-wipe', 'self-protect']
const DANGER_CORE_IDS = ['shutdown-restart', 'logoff', 'root-delete', 'kill-system-process', 'disk-wipe']

function makeTempStoreDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'valve-mod-test-'))
}

test('module catalog: 6 model-locked default-on modules (5 core dangers + self-protect); 14 default-off agent-toggleable modules', () => {
  const ruleKeys = Object.keys(RULES)
  assert.equal(MODULES.length, 20)
  for (const r of ruleKeys) {
    const mid = RULE_TO_MODULE.get(r)
    assert.ok(mid, `rule ${r} must be assigned to a module`)
    const m = MODULE_BY_ID.get(mid)
    assert.ok(m.ruleIds.includes(r))
  }
  assert.equal(RULE_TO_MODULE.size, ruleKeys.length, 'no duplicate or orphan module rule ids')

  for (const id of LOCKED_CORE_IDS) {
    const m = MODULE_BY_ID.get(id)
    assert.ok(m, `locked module ${id} exists`)
    assert.equal(m.agentCanToggle, false, `${id} must be locked against model toggling`)
    assert.equal(m.defaultEnabled, true, `${id} must be enabled by default`)
    assert.equal(m.group, 'core')
    assert.ok(USER_ONLY_MODULE_IDS.includes(id))
  }
  for (const m of MODULES) {
    if (!USER_ONLY_MODULE_IDS.includes(m.id)) {
      assert.equal(m.agentCanToggle, true, `${m.id} must be toggleable by model`)
      assert.equal(m.defaultEnabled, false, `${m.id} must be disabled by default`)
      assert.equal(m.group, 'extended')
      assert.ok(AGENT_TOGGLEABLE_MODULE_IDS.includes(m.id))
    }
  }
  assert.equal(USER_ONLY_MODULE_IDS.length, 6)
  assert.equal(AGENT_TOGGLEABLE_MODULE_IDS.length, 14)
  assert.deepEqual(defaultModuleStates(), Object.assign(Object.create(null), {
    ...Object.fromEntries(LOCKED_CORE_IDS.map(id => [id, true])),
    ...Object.fromEntries(AGENT_TOGGLEABLE_MODULE_IDS.map(id => [id, false])),
  }))
})

test('config schema accepts modules map and stateDir, rejects bad module ids or values', () => {
  assert.equal(validateConfig({ modules: { elevation: true } }).value.modules.elevation, true)
  assert.ok('issues' in validateConfig({ modules: { 'not-a-module': true } }))
  assert.ok('issues' in validateConfig({ modules: { elevation: 'no' } }))
  assert.ok('issues' in validateConfig({ modules: [] }))
  assert.ok('issues' in validateConfig({ stateDir: 123 }))
  assert.equal(validateConfig({ stateDir: '/tmp/somewhere' }).value.stateDir, '/tmp/somewhere')
})

test('module store: model can freely toggle all 14 extended modules but NEVER the 6 locked ones; user can toggle all', (t) => {
  const dir = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }) } catch {} })
  const store = createModuleStore({ dir })

  // Default state: locked 6 enabled, extended 14 disabled.
  for (const id of LOCKED_CORE_IDS) assert.equal(store.isEnabled(id), true, id + ' default on')
  for (const id of AGENT_TOGGLEABLE_MODULE_IDS) assert.equal(store.isEnabled(id), false, id + ' default off')

  // Model CANNOT toggle the 6 locked modules (neither off nor on).
  for (const id of LOCKED_CORE_IDS) {
    for (const enabled of [false, true]) {
      const r = store.setModule(id, enabled, 'agent')
      assert.equal(r.ok, false, `${id} must reject model toggle to ${enabled}`)
      assert.equal(r.code, 'core-module-locked')
      assert.equal(store.isEnabled(id), true)
    }
  }

  // User CAN toggle all 20 via UI bridge, including core locks and self-protect.
  for (const id of [...LOCKED_CORE_IDS, 'persistence']) {
    assert.equal(store.setModule(id, false, 'user').ok, true)
    assert.equal(store.isEnabled(id), false)
    assert.equal(store.setModule(id, true, 'user').ok, true)
    assert.equal(store.isEnabled(id), true)
  }

  // Model CAN freely toggle every extended module on and off.
  for (const id of AGENT_TOGGLEABLE_MODULE_IDS) {
    assert.equal(store.setModule(id, true, 'agent').ok, true)
    assert.equal(store.isEnabled(id), true)
    assert.equal(store.setModule(id, false, 'agent').ok, true)
    assert.equal(store.isEnabled(id), false)
  }

  // Bad input handling.
  assert.equal(store.setModule('no-such-module', false, 'agent').code, 'unknown-module')
  assert.equal(store.setModule('__proto__', false, 'agent').code, 'unknown-module')
  assert.equal(store.setModule('elevation', 'true', 'agent').code, 'invalid-enabled')

  // Persistence + external file change detection.
  store.setModule('encoded-exec', true, 'agent')
  const store2 = createModuleStore({ dir })
  assert.equal(store2.isEnabled('encoded-exec'), true, 'fresh store instance reads persisted state')
  const file = store.filePath
  const onDisk = JSON.parse(fs.readFileSync(file, 'utf8'))
  onDisk.elevation = true
  fs.writeFileSync(file, JSON.stringify(onDisk, null, 2) + '\n', 'utf8')
  assert.equal(store.getStates().elevation, true, 'external state file edit is picked up')
})

test('module toggling changes analyzer findings per module (and only that module)', (t) => {
  const dir = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }) } catch {} })
  const store = createModuleStore({ dir })
  const runIds = (cmd, opts = {}) => analyzeCommandText(cmd, { moduleStates: store.getStates(), ...opts }).map(f => f.ruleId)

  // elevation defaults OFF -> RunAs not flagged by elevation, but core rules still on.
  assert.ok(!runIds('Start-Process notepad -Verb RunAs').includes('PWSH.ELEVATION'))
  store.setModule('elevation', true, 'agent')
  assert.ok(runIds('Start-Process notepad -Verb RunAs').includes('PWSH.ELEVATION'), 'enabling elevation turns on ELEVATION rule')
  assert.ok(runIds('powershell -Command "Start-Process notepad -Verb RunAs"').includes('PWSH.ELEVATION'))
  assert.ok(runIds('Restart-Computer -Force').includes('PWSH.SHUTDOWN'))
  store.setModule('elevation', false, 'agent')
  assert.ok(!runIds('Start-Process notepad -Verb RunAs').includes('PWSH.ELEVATION'))
  // Even with elevation off, a dangerous payload inside RunAs is still caught by core rules.
  assert.ok(runIds("Start-Process powershell -Verb RunAs -ArgumentList '-Command','Remove-Item C:\\ -Recurse -Force'").includes('PWSH.ROOT_DELETE'))

  // encoded-exec defaults OFF -> safe encoded command allowed; inner core command still caught.
  const encSafe = Buffer.from('Get-Date', 'utf16le').toString('base64')
  const encDanger = Buffer.from('Restart-Computer -Force', 'utf16le').toString('base64')
  assert.ok(!runIds(`powershell -EncodedCommand ${encSafe}`).includes('PWSH.ENCODED_EXEC'))
  assert.ok(runIds(`powershell -EncodedCommand ${encDanger}`).includes('PWSH.SHUTDOWN'), 'core shutdown rule catches inner command even with encoded-exec off')
  store.setModule('encoded-exec', true, 'agent')
  assert.ok(runIds(`powershell -EncodedCommand ${encSafe}`).includes('PWSH.ENCODED_EXEC'))

  // Core module disabled BY USER is honored by analyzer (user has full control).
  store.setModule('shutdown-restart', false, 'user')
  assert.ok(!runIds('Restart-Computer -Force').includes('PWSH.SHUTDOWN'))
  assert.ok(isRuleEnabled(store.getStates(), 'PWSH.LOGOFF'))

  // config defaults override module defaults when no state file exists yet.
  const dir2 = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(dir2, { recursive: true, force: true }) } catch {} })
  const s2 = createModuleStore({ dir: dir2, defaults: { elevation: true, 'shutdown-restart': false } })
  assert.equal(s2.isEnabled('elevation'), true)
  assert.equal(s2.isEnabled('shutdown-restart'), false)
})

test('no tool registered; model edits modules.json directly for the 14 extended modules; locked keys ignored', (t) => {
  const dir = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }) } catch {} })
  const store = createModuleStore({ dir })

  const initial = JSON.parse(fs.readFileSync(store.filePath, 'utf8'))
  assert.equal(Object.keys(initial).length, 16, 'modules.json lists the 14 extended modules and two agent controls')
  for (const id of AGENT_TOGGLEABLE_MODULE_IDS) assert.equal(initial[id], false, `${id} defaults to false in modules.json`)
  for (const id of LOCKED_CORE_IDS) assert.equal(Object.hasOwn(initial, id), false)

  // Model enables an extended module by writing modules.json directly.
  fs.writeFileSync(store.filePath, JSON.stringify({ elevation: true }), 'utf8')
  assert.equal(store.isEnabled('elevation'), true, 'model file edit enables extended module')
  assert.equal(store.isEnabled('persistence'), false, 'omitted extended modules fall back to default (disabled)')

  // Model tries to sneak locked module keys into modules.json: they are IGNORED.
  fs.writeFileSync(store.filePath, JSON.stringify({
    elevation: true,
    'shutdown-restart': false,
    logoff: false,
    'root-delete': false,
    'kill-system-process': false,
    'disk-wipe': false,
    'self-protect': false,
  }), 'utf8')
  for (const id of LOCKED_CORE_IDS) {
    assert.equal(store.isEnabled(id), true, `model-edited modules.json cannot disable ${id}`)
  }

  // User UI bridge writes locked toggles into protected user-modules.json instead.
  const r = store.setModule('shutdown-restart', false, 'user')
  assert.equal(r.ok, true)
  assert.equal(store.isEnabled('shutdown-restart'), false)
  const coreOnDisk = JSON.parse(fs.readFileSync(store.coreFilePath, 'utf8'))
  assert.equal(coreOnDisk['shutdown-restart'], false)
  assert.equal(coreOnDisk['self-protect'], true)
  store.setModule('shutdown-restart', true, 'user')
  assert.equal(store.isEnabled('shutdown-restart'), true)
})

test('legacy state (extended=true defaults) migrates once to schema v3 defaults', (t) => {
  const dir = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }) } catch {} })
  // Seed a legacy store without state-meta.json: extended all true, core customized by user.
  fs.writeFileSync(path.join(dir, 'modules.json'), JSON.stringify({
    ...Object.fromEntries(AGENT_TOGGLEABLE_MODULE_IDS.map(id => [id, true])),
  }), 'utf8')
  fs.writeFileSync(path.join(dir, 'user-modules.json'), JSON.stringify({
    'shutdown-restart': false, // user had explicitly disabled this earlier -> preserve
    logoff: true,
    'root-delete': true,
    'kill-system-process': true,
    'disk-wipe': true,
    'self-protect': true,
  }), 'utf8')

  const s1 = createModuleStore({ dir })
  for (const id of AGENT_TOGGLEABLE_MODULE_IDS) assert.equal(s1.isEnabled(id), false, id + ' reset to new default off on migration')
  assert.equal(s1.isEnabled('shutdown-restart'), false, 'user core customization preserved')
  assert.equal(s1.isEnabled('logoff'), true)
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'state-meta.json'), 'utf8')).version, 3)

  // Subsequent model edits persist across store reloads without being reset by migration.
  fs.writeFileSync(s1.filePath, JSON.stringify({ elevation: true }), 'utf8')
  const s2 = createModuleStore({ dir })
  assert.equal(s2.isEnabled('elevation'), true, 'model edit after migration persists')
  assert.equal(s2.isEnabled('persistence'), false)
})

test('extension and syntax-repair controls persist and enforce actor permissions', (t) => {
  const dir = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }) } catch {} })
  const store = createModuleStore({ dir })

  assert.deepEqual(store.getControls(), { extensionsEnabled: false, syntaxRepairEnabled: true })
  assert.equal(store.setControl('extensions', true, 'agent').ok, true)
  assert.equal(store.getControls().extensionsEnabled, true)
  for (const id of AGENT_TOGGLEABLE_MODULE_IDS) assert.equal(store.isEnabled(id), true, `${id} enabled as a group`)
  assert.equal(store.setControl('extensions', false, 'user').ok, true)
  for (const id of AGENT_TOGGLEABLE_MODULE_IDS) assert.equal(store.isEnabled(id), false, `${id} disabled as a group`)
  assert.equal(store.setControl('extensions', true, 'agent').ok, true)
  assert.equal(store.setControl('syntax-repair', false, 'agent').ok, true)
  assert.equal(store.getControls().syntaxRepairEnabled, false)
  const reloaded = createModuleStore({ dir })
  assert.equal(reloaded.getControls().extensionsEnabled, true)
  assert.equal(reloaded.getControls().syntaxRepairEnabled, false)
})

test('native plugin reactivation restores core protections and repair; extensions stay off', (t) => {
  const dir = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }) } catch {} })
  const store = createModuleStore({ dir })

  // Reproduce the user's persisted all-off state from the old custom panel.
  for (const id of LOCKED_CORE_IDS) store.setModule(id, false, 'user')
  assert.equal(store.setControl('syntax-repair', false, 'user').ok, true)
  assert.equal(store.getControls().syntaxRepairEnabled, false)
  for (const id of LOCKED_CORE_IDS) assert.equal(store.isEnabled(id), false)

  // Disposing the native bundle removes the plugin fiber; a new store represents its next activation.
  const reactivated = createModuleStore({ dir })
  const result = reactivated.resetForPluginActivation()
  assert.equal(result.ok, true)
  assert.equal(reactivated.getControls().syntaxRepairEnabled, true)
  assert.equal(reactivated.getControls().extensionsEnabled, false)
  for (const id of LOCKED_CORE_IDS) assert.equal(reactivated.isEnabled(id), true, `${id} restored on plugin activation`)
  for (const id of AGENT_TOGGLEABLE_MODULE_IDS) assert.equal(reactivated.isEnabled(id), false, `${id} starts disabled`)

  // Core choices remain user-editable until another native unload/reload edge.
  reactivated.setModule('logoff', false, 'user')
  assert.equal(reactivated.isEnabled('logoff'), false)
})

test('locked state file protected from model tampering; extended modules.json left editable', (t) => {
  const tmpRoot = makeTempStoreDir()
  t.after(() => { try { fs.rmSync(tmpRoot, { recursive: true, force: true }) } catch {} })
  const projectRoot = path.join(tmpRoot, 'valve-src')
  fs.mkdirSync(projectRoot)
  const dshHome = path.join(tmpRoot, '.dsh')
  const store = createModuleStore({ dir: path.join(dshHome, 'powershell-safety-valve') })
  const targets = buildValveTargets({ projectRoot, dshHome, profileDir: path.join(dshHome, 'profiles', 'desktop') })

  const fileHit = checkFileToolCall('write', { file_path: store.coreFilePath, content: '{"shutdown-restart":false}' }, targets, projectRoot)
  assert.ok(fileHit && fileHit.ruleId === VALVE_TAMPER_RULE, 'file tool cannot overwrite user-modules.json')
  const f = analyzeCommandText(`Set-Content -Path '${store.coreFilePath}' -Value '{"shutdown-restart":false}'`, { protectedTargets: targets, workdir: projectRoot })
  assert.ok(f.some(x => x.ruleId === VALVE_TAMPER_RULE), 'shell cannot rewrite user-modules.json')

  assert.equal(checkFileToolCall('write', { file_path: store.filePath, content: '{"elevation":true}' }, targets, projectRoot), null)
  const fExt = analyzeCommandText(`Set-Content -Path '${store.filePath}' -Value '{"elevation":true}'`, { protectedTargets: targets, workdir: projectRoot })
  assert.ok(!fExt.some(x => x.ruleId === VALVE_TAMPER_RULE), 'shell can edit modules.json for extended modules')
})

test('UI bridge handlers: registered on webServer, authenticated path serves modules and user toggles', () => {
  const dir = makeTempStoreDir()
  const store = createModuleStore({ dir })
  try {
    const registered = new Map()
    let disposeCount = 0
    const fakeCtx = {
      inject(deps, cb) {
        assert.deepEqual(deps, ['webServer'])
        cb({
          get: (name) => (name === 'webServer' ? { register: (r) => { registered.set(r.path, r); return () => { disposeCount++; registered.delete(r.path) } } } : undefined),
          effect: (fn) => { const off = fn(); return off },
        })
      },
    }
    registerModuleBridge(fakeCtx, store, { getMode: () => 'dangerous-only' })
    assert.ok(registered.has(BRIDGE_BASE))
    assert.ok(registered.has(BRIDGE_BASE + '/toggle'))
    assert.ok(registered.has(BRIDGE_BASE + '/control'))

    const invoke = (route, method, bodyObj) => new Promise((resolve) => {
      const req = new EventEmitter()
      req.method = method
      const chunks = []
      const res = {
        status: null,
        writeHead(code, headers) { this.status = code; this.headers = headers },
        end(body) { const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ''), 'utf8'); resolve({ status: this.status, body: JSON.parse(buf.toString('utf8')) }) },
      }
      Promise.resolve(route.handler(req, res)).catch(err => resolve({ status: -1, body: { error: String(err?.stack || err) } }))
      if (method === 'POST' && bodyObj !== undefined) {
        req.emit('data', Buffer.from(JSON.stringify(bodyObj)))
        req.emit('end')
      } else if (method === 'POST') {
        req.emit('end')
      }
      setTimeout(() => resolve({ status: -2, body: { error: 'handler timeout' } }), 3000)
    })

    return invoke(registered.get(BRIDGE_BASE + '/toggle'), 'POST', { id: 'shutdown-restart', enabled: false }).then(async (out) => {
      assert.equal(out.status, 200)
      assert.equal(out.body.ok, true)
      assert.equal(store.isEnabled('shutdown-restart'), false)
      const desc = await invoke(registered.get(BRIDGE_BASE), 'POST', {})
      assert.equal(desc.body.ok, true)
      assert.equal(desc.body.modules.find(m => m.id === 'shutdown-restart').enabled, false)
      await invoke(registered.get(BRIDGE_BASE + '/toggle'), 'POST', { id: 'shutdown-restart', enabled: true })
      assert.equal(store.isEnabled('shutdown-restart'), true)
      assert.equal(disposeCount, 0)
    })
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }) } catch {}
  }
  void DANGER_CORE_IDS
})

test('client bundle: registers plugin page slots and renders panel with React stub', () => {
  const code = readFileSync(new URL('../client/client.js', import.meta.url), 'utf8')
  let registration = null
  const ReactStub = {
    createElement: (type, props, ...children) => ({ type, props: { ...(props || {}), children: children.flat() } }),
    useState: (init) => [init, () => {}],
    useRef: (current) => ({ current }),
    useCallback: (fn) => fn,
    useEffect: () => {},
  }
  const sandbox = {
    window: { __ModuleLoader__: { load: (reg) => { registration = reg } } },
    document: { baseURI: 'http://127.0.0.1:56900/', hidden: false, getElementById: () => null },
    fetch: async () => ({ text: async () => '{"ok":true,"modules":[]}' }),
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: () => 1,
    clearTimeout: () => {},
    URL,
    console,
  }
  vm.runInNewContext(code, sandbox, { filename: 'client.js' })
  assert.ok(registration, '__ModuleLoader__.load must be called')
  assert.equal(registration.id, 'dsh-windows-powershell-safety-valve')
  const exportsObj = registration.factory((spec) => {
    if (spec === 'react') return ReactStub
    throw new Error('unexpected client require: ' + spec)
  })
  assert.equal(typeof exportsObj.apply, 'function')
  assert.deepEqual(Array.from(exportsObj.inject), ['slots'])

  const slotCalls = []
  const ctx = {
    slots: {
      inject: (name, cb) => { cb() },
      register: (opts, comp) => { slotCalls.push({ opts, comp }); return () => {} },
    },
  }
  exportsObj.apply(ctx)
  const names = slotCalls.map(c => c.opts.name)
  assert.ok(names.includes('plugins.bundle.config'))
  assert.ok(names.includes('plugins.row.config'))
  assert.ok(names.includes('plugins.detail.actions'))

  const bundleSlot = slotCalls.find(c => c.opts.name === 'plugins.bundle.config')
  assert.equal(bundleSlot.opts.key, 'dsh-windows-powershell-safety-valve')
  const rowSlot = slotCalls.find(c => c.opts.name === 'plugins.row.config')
  assert.equal(rowSlot.opts.key, 'dsh-windows-powershell-safety-valve#powershell-safety-valve')

  const summary = rowSlot.comp({ view: 'summary' })
  assert.ok(summary)
  const page = bundleSlot.comp({ view: 'page' })
  assert.ok(page && page.props)
  const headerBtn = slotCalls.find(c => c.opts.name === 'plugins.detail.actions').comp({
    subject: { kind: 'row', pkg: { name: 'dsh-windows-powershell-safety-valve' } },
  })
  assert.ok(headerBtn && headerBtn.props && typeof headerBtn.props.onClick === 'function')
  assert.equal(slotCalls.find(c => c.opts.name === 'plugins.detail.actions').comp({ subject: { kind: 'bundle', pkg: { name: 'other' } } }), null)
})

test('client panel clears all enabled badges and controls when plugin API is unavailable', async () => {
  const code = readFileSync(new URL('../client/client.js', import.meta.url), 'utf8')
  let registration = null
  let fetchCount = 0
  let poll = null
  let hookIndex = 0
  const hookValues = []
  const effects = []
  const ReactStub = {
    createElement(type, props, ...children) {
      if (typeof type === 'function') {
        hookIndex = 0
        return type(props || {})
      }
      return { type, props: { ...(props || {}), children: children.flat() } }
    },
    useState(init) {
      const index = hookIndex++
      if (!(index in hookValues)) hookValues[index] = typeof init === 'function' ? init() : init
      return [hookValues[index], update => {
        hookValues[index] = typeof update === 'function' ? update(hookValues[index]) : update
      }]
    },
    useRef(current) {
      const index = hookIndex++
      if (!(index in hookValues)) hookValues[index] = { current }
      return hookValues[index]
    },
    useCallback(fn) { hookIndex++; return fn },
    useEffect(fn) { hookIndex++; if (effects.length === 0) effects.push(fn) },
  }
  const sandbox = {
    window: { __ModuleLoader__: { load: reg => { registration = reg } } },
    document: { baseURI: 'http://127.0.0.1:56900/', hidden: false, getElementById: () => null },
    fetch: async () => {
      fetchCount++
      if (fetchCount > 1) throw new Error('bridge unavailable')
      const modules = Array.from({ length: 20 }, (_, index) => ({
        id: `fixture-${index}`,
        title: `fixture module ${index}`,
        agentCanToggle: index >= 6,
        enabled: true,
      }))
      return { text: async () => JSON.stringify({
        ok: true,
        mode: 'dangerous-only',
        controls: { extensionsEnabled: true, syntaxRepairEnabled: true },
        modules,
      }) }
    },
    setInterval: fn => { poll = fn; return 1 },
    clearInterval: () => {},
    URL,
    console,
  }
  vm.runInNewContext(code, sandbox, { filename: 'client.js' })
  const exportsObj = registration.factory(spec => {
    if (spec === 'react') return ReactStub
    throw new Error('unexpected client require: ' + spec)
  })
  const slots = []
  exportsObj.apply({ slots: {
    inject: (_name, cb) => cb(),
    register: (opts, comp) => { slots.push({ opts, comp }); return () => {} },
  } })
  const bundleSlot = slots.find(x => x.opts.name === 'plugins.bundle.config')

  const inspectTree = tree => {
    const texts = []
    const buttons = []
    const visit = node => {
      if (typeof node === 'string' || typeof node === 'number') { texts.push(String(node)); return }
      if (!node || typeof node !== 'object') return
      if (node.type === 'button') buttons.push(node)
      for (const child of node.props?.children || []) visit(child)
    }
    visit(tree)
    return { texts, buttons }
  }

  const initial = inspectTree(bundleSlot.comp({ view: 'page' }))
  assert.ok(initial.texts.includes('正在检查插件状态…'))
  assert.equal(initial.buttons.length, 22, 'offline catalog is present before the first API response')
  assert.ok(initial.buttons.every(button => button.props.disabled), 'switches stay disabled until the host confirms plugin activation')
  effects[0]()
  await new Promise(resolve => setImmediate(resolve))
  let rendered = inspectTree(bundleSlot.comp({ view: 'page' }))
  assert.ok(rendered.texts.includes('已启用 20 / 20'), 'successful status request shows active state')
  assert.ok(rendered.buttons.every(button => !button.props.disabled), 'switches are available while plugin is active')

  poll()
  await new Promise(resolve => setImmediate(resolve))
  rendered = inspectTree(bundleSlot.comp({ view: 'page' }))
  const { texts, buttons } = rendered
  assert.ok(texts.includes('插件未运行 · 0 / 20'))
  assert.ok(texts.includes('插件未运行，所有模块均未启用。启用 DSH 插件后，面板会自动恢复实时状态。'))
  assert.equal(texts.includes('已启用'), false, 'stale enabled badges must be cleared')
  assert.equal(buttons.length, 22, '20 module buttons plus two control buttons remain visible')
  assert.ok(buttons.every(button => button.props.disabled), 'all switches must be disabled while plugin is unavailable')
})
