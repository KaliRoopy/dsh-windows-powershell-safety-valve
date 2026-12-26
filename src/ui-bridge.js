/**
 * Host HTTP bridge for the Plugins page module switches.
 *
 * Registered on ctx.webServer with default auth ('required'), so every request is
 * authenticated by DSH's own webserver admission before reaching our handler.
 * Requests arriving here originate from the authenticated browser UI and therefore
 * act with the 'user' actor: the user may toggle ANY module (including the six model-locked ones).
 */

export const BRIDGE_BASE = '/api/powershell-safety-valve/modules'

function writeJson(res, status, payload) {
  try {
    const body = JSON.stringify(payload)
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    })
    res.end(body)
  } catch { /* client disconnected */ }
}

function readBody(req, limit = 65536) {
  return new Promise((resolve) => {
    let size = 0
    const chunks = []
    let done = false
    const finish = (val) => { if (!done) { done = true; resolve(val) } }
    req.on('data', (chunk) => {
      if (done) return
      size += chunk.length
      if (size > limit) { finish(null); try { req.destroy() } catch {} return }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (done) return
      try { finish(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')) } catch { finish(undefined) }
    })
    req.on('error', () => finish(undefined))
    req.on('close', () => { if (!done) finish(undefined) })
  })
}

export function registerModuleBridge(ctx, store, { getMode } = {}) {
  ctx.inject(['webServer'], (wsCtx) => {
    const webServer = wsCtx.get?.('webServer') ?? wsCtx.webServer
    if (!webServer || typeof webServer.register !== 'function') return

    const routes = [
      {
        kind: 'exact',
        path: BRIDGE_BASE,
        handler: async (req, res) => {
          if (req.method !== 'GET' && req.method !== 'POST') {
            writeJson(res, 405, { ok: false, error: 'method not allowed' })
            return
          }
          writeJson(res, 200, {
            ok: true,
            mode: getMode ? getMode() : 'dangerous-only',
            controls: store.getControls(),
            modules: store.listModules(),
          })
        },
      },
      {
        kind: 'exact',
        path: BRIDGE_BASE + '/control',
        handler: async (req, res) => {
          if (req.method !== 'POST') {
            writeJson(res, 405, { ok: false, error: 'method not allowed' })
            return
          }
          const body = await readBody(req)
          if (body === null || body === undefined || typeof body !== 'object') {
            writeJson(res, 400, { ok: false, message: '请求体不是合法 JSON' })
            return
          }
          const result = store.setControl(body.id, body.enabled, 'user')
          writeJson(res, 200, {
            ok: result.ok, code: result.code, message: result.message ?? '', id: result.id,
            enabled: result.enabled, warning: result.warning, controls: result.controls,
            mode: getMode ? getMode() : 'dangerous-only', modules: result.modules,
          })
        },
      },
      {
        kind: 'exact',
        path: BRIDGE_BASE + '/toggle',
        handler: async (req, res) => {
          if (req.method !== 'POST') {
            writeJson(res, 405, { ok: false, error: 'method not allowed' })
            return
          }
          const body = await readBody(req)
          if (body === null || body === undefined || typeof body !== 'object') {
            writeJson(res, 400, { ok: false, message: '请求体不是合法 JSON' })
            return
          }
          const result = store.setModule(body.id, body.enabled, 'user')
          writeJson(res, 200, {
            ok: result.ok,
            code: result.code,
            message: result.message ?? '',
            moduleId: result.moduleId,
            enabled: result.enabled,
            warning: result.warning,
            mode: getMode ? getMode() : 'dangerous-only',
            modules: result.modules,
          })
        },
      },
    ]

    for (const route of routes) {
      wsCtx.effect(() => {
        let disposer
        try { disposer = webServer.register(route) } catch (error) {
          try { wsCtx.logger?.warn?.(`[powershell-safety-valve] bridge route ${route.path} not registered: ${error?.message ?? error}`) } catch {}
          return () => {}
        }
        return disposer
      }, `powershell-safety-valve: ${route.path}`)
    }
  })
}
