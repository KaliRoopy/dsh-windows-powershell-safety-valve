/**
 * Browser half of Windows PowerShell 安全阀门 / Windows PowerShell Safety Valve.
 *
 * Plain CJS-style factory registered on window.__ModuleLoader__ (no build step required).
 * Uses only React from the shared module base and the `slots` client service.
 * Renders module on/off buttons on:
 *   - the bundle detail page (plugins.bundle.config, key = package name)
 *   - the row detail page     (plugins.row.config, key = <package>#<row id>)
 *   - a quick "模块开关" jump button in the detail page header (plugins.detail.actions)
 */
window.__ModuleLoader__.load({
  id: 'dsh-windows-powershell-safety-valve',
  factory: (require) => {
    var module = { exports: {} }
    var exports = module.exports

    const React = require('react')
    const h = React.createElement
    const PKG = 'dsh-windows-powershell-safety-valve'
    const ROW_ID = 'powershell-safety-valve'
    const PANEL_ID = 'valve-modules-panel'
    const API_BASE = 'api/powershell-safety-valve/modules'
    // Static catalog lets a fresh page show an accurate all-off state even when the
    // host bundle is disabled and therefore cannot answer the module-state request.
    const OFFLINE_MODULES = [
      ['shutdown-restart', '关机 / 重启防护', false],
      ['logoff', '注销防护', false],
      ['root-delete', '删除磁盘根目录防护', false],
      ['kill-system-process', '杀死系统进程防护', false],
      ['disk-wipe', '磁盘格式化 / 抹除防护', false],
      ['self-protect', '自保护（防禁用）模块', false],
      ['boot-backup-tamper', '引导与卷影备份篡改防护', true],
      ['encoded-exec', '编码 / Base64 混淆执行审查', true],
      ['download-exec', '远程下载执行防护', true],
      ['dynamic-exec', '动态拼接与 WMI 执行审查', true],
      ['elevation', '提权启动审查 (RunAs)', true],
      ['persistence', '持久化 / 自启动写入防护', true],
      ['cred-dump', '凭据窃取 / LSASS 转储防护', true],
      ['defender-tamper', 'Defender / 防火墙关闭防护', true],
      ['service-tamper', '关键服务停止 / 禁用防护', true],
      ['registry-tamper', '机器级注册表篡改防护', true],
      ['acl-tamper', '系统目录权限篡改防护', true],
      ['log-tamper', '事件日志清除防护', true],
      ['resource-bomb', 'Fork 炸弹 / 资源耗尽防护', true],
      ['unverified-input', '不可审查脚本 / 输入兜底', true],
    ].map(([id, title, agentCanToggle]) => ({ id, title, agentCanToggle, enabled: false, description: '' }))

    function apiUrl(suffix) {
      const rel = API_BASE + (suffix ? '/' + suffix : '')
      try { return new URL(rel, document.baseURI).toString() } catch { return '/' + rel }
    }

    async function postJson(suffix, body, signal) {
      const res = await fetch(apiUrl(suffix), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body || {}),
        signal,
      })
      const raw = await res.text()
      try {
        return JSON.parse(raw)
      } catch {
        return { ok: false, message: '接口返回非 JSON（HTTP ' + res.status + '）：' + raw.slice(0, 120) }
      }
    }

    const styles = {
      card: {
        border: '1px solid rgba(128,128,128,0.25)',
        borderRadius: '10px',
        padding: '14px 16px',
        marginTop: '10px',
        background: 'var(--bg-card, rgba(128,128,128,0.04))',
        fontSize: '13px',
        lineHeight: 1.55,
      },
      headerRow: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' },
      title: { fontSize: '15px', fontWeight: 600, margin: 0 },
      subtitle: { margin: '6px 0 10px', opacity: 0.78, fontSize: '12.5px' },
      groupTitle: { margin: '12px 0 6px', fontWeight: 600, fontSize: '12.5px', opacity: 0.85, display: 'flex', alignItems: 'center', gap: '8px' },
      moduleRow: {
        display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px',
        padding: '10px 12px', borderRadius: '8px', border: '1px solid rgba(128,128,128,0.18)',
        marginBottom: '6px', flexWrap: 'wrap',
      },
      left: { flex: '1 1 340px', minWidth: '200px' },
      nameLine: { display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' },
      modName: { fontWeight: 600 },
      code: { fontFamily: 'ui-monospace, SFMono-Regular, Consolas, monospace', fontSize: '11px', opacity: 0.65 },
      desc: { fontSize: '12px', opacity: 0.74, marginTop: '3px' },
      btn: {
        cursor: 'pointer', borderRadius: '7px', padding: '6px 13px', fontSize: '12.5px',
        fontWeight: 600, whiteSpace: 'nowrap', transition: 'all 0.15s ease', minWidth: '104px',
      },
      btnOn: { background: 'rgba(22,163,74,0.15)', color: '#22c55e', border: '1px solid rgba(34,197,94,0.45)' },
      btnOff: { background: 'rgba(239,68,68,0.13)', color: '#f87171', border: '1px solid rgba(239,68,68,0.4)' },
      btnSmall: { cursor: 'pointer', borderRadius: '6px', padding: '4px 10px', fontSize: '12px', fontWeight: 600 },
      tagLock: {
        fontSize: '11px', padding: '1px 7px', borderRadius: '999px',
        background: 'rgba(234,179,8,0.16)', color: '#eab308', border: '1px solid rgba(234,179,8,0.3)',
      },
      tagAgent: {
        fontSize: '11px', padding: '1px 7px', borderRadius: '999px',
        background: 'rgba(59,130,246,0.15)', color: '#60a5fa', border: '1px solid rgba(59,130,246,0.3)',
      },
      statePillOn: { fontSize: '11px', padding: '1px 7px', borderRadius: '999px', color: '#22c55e', background: 'rgba(34,197,94,0.12)' },
      statePillOff: { fontSize: '11px', padding: '1px 7px', borderRadius: '999px', color: '#9ca3af', background: 'rgba(156,163,175,0.14)' },
      notice: { marginTop: '8px', fontSize: '12px', color: '#22c55e' },
      error: { marginTop: '8px', fontSize: '12px', color: '#f87171' },
      linkBtn: { cursor: 'pointer', background: 'none', border: 'none', color: 'inherit', textDecoration: 'underline', fontSize: '12px', padding: 0 },
    }

    function isValveSubject(subject) {
      if (!subject || typeof subject !== 'object') return false
      if (subject.kind === 'bundle' && subject.pkg && subject.pkg.name === PKG) return true
      if (subject.kind === 'row' && subject.pkg && subject.pkg.name === PKG) return true
      return false
    }

    function useModules() {
      const [state, setState] = React.useState({
        loading: true,
        pluginActive: false,
        modules: OFFLINE_MODULES,
        controls: { extensionsEnabled: false, syntaxRepairEnabled: false },
        mode: '', error: '', notice: '', busy: '',
      })
      const requestSeq = React.useRef(0)

      const markUnavailable = React.useCallback((requestId, message) => {
        if (requestId !== requestSeq.current) return
        setState(s => ({
          ...s,
          loading: false,
          pluginActive: false,
          // Persisted settings do not mean that rules are active while the host bundle is absent.
          modules: (s.modules.length ? s.modules : OFFLINE_MODULES).map(m => ({ ...m, enabled: false })),
          controls: { extensionsEnabled: false, syntaxRepairEnabled: false },
          mode: '',
          busy: '',
          error: message,
          notice: '',
        }))
      }, [])

      const refresh = React.useCallback(async (silent) => {
        const requestId = ++requestSeq.current
        try {
          const data = await postJson('', {}, undefined)
          if (!data || data.ok !== true || !Array.isArray(data.modules)) {
            markUnavailable(requestId, (data && (data.message || data.error)) || '插件未运行或模块状态接口不可用。')
            return
          }
          if (requestId !== requestSeq.current) return
          setState(s => ({ ...s, loading: false, pluginActive: true, busy: '', modules: data.modules,
            controls: data.controls || s.controls, mode: data.mode || '', error: '' }))
        } catch (e) {
          markUnavailable(requestId, '插件未运行或模块状态接口不可用：' + (e && e.message ? e.message : String(e)))
        }
      }, [markUnavailable])

      React.useEffect(() => {
        refresh(false)
        const timer = setInterval(() => {
          try { if (typeof document === 'undefined' || !document.hidden) refresh(true) } catch { /* ignore */ }
        }, 4000)
        return () => clearInterval(timer)
      }, [refresh])

      const toggle = React.useCallback(async (id, enabled) => {
        if (!state.pluginActive) return
        const requestId = ++requestSeq.current
        setState(s => ({ ...s, busy: id, error: '', notice: '' }))
        try {
          const data = await postJson('toggle', { id, enabled }, undefined)
          if (requestId !== requestSeq.current) return
          if (!data || !Array.isArray(data.modules)) {
            markUnavailable(requestId, (data && (data.message || data.error)) || '插件未运行或模块状态接口不可用。')
            return
          }
          if (data && Array.isArray(data.modules)) {
            setState(s => ({ ...s, pluginActive: true, modules: data.modules, mode: data.mode || s.mode }))
          }
          setState(s => ({
            ...s,
            busy: '',
            error: data && data.ok === false ? (data.message || '切换失败') : '',
            notice: data && data.ok !== false ? (data.message || '已更新') : '',
          }))
        } catch (e) {
          markUnavailable(requestId, '插件未运行或模块状态接口不可用：' + (e && e.message ? e.message : String(e)))
        }
      }, [state.pluginActive, markUnavailable])

      const toggleControl = React.useCallback(async (id, enabled) => {
        if (!state.pluginActive) return
        const requestId = ++requestSeq.current
        setState(s => ({ ...s, busy: 'control:' + id, error: '', notice: '' }))
        try {
          const data = await postJson('control', { id, enabled }, undefined)
          if (requestId !== requestSeq.current) return
          if (!data || !Array.isArray(data.modules) || !data.controls) {
            markUnavailable(requestId, (data && (data.message || data.error)) || '插件未运行或模块状态接口不可用。')
            return
          }
          setState(s => ({ ...s, busy: '', controls: data.controls || s.controls, modules: data.modules || s.modules,
            error: data && data.ok === false ? (data.message || '切换失败') : '',
            notice: data && data.ok !== false ? (data.message || '已更新') : '' }))
        } catch (e) {
          markUnavailable(requestId, '插件未运行或模块状态接口不可用：' + (e && e.message ? e.message : String(e)))
        }
      }, [state.pluginActive, markUnavailable])

      return { state, toggle, toggleControl, refresh }
    }

    function ModulePanel({ compact }) {
      const { state, toggle, toggleControl } = useModules()
      const modules = state.modules || []
      const controls = state.controls || {}
      const onCount = modules.filter(m => m.enabled).length
      const core = modules.filter(m => m.agentCanToggle === false)
      const ext = modules.filter(m => m.agentCanToggle !== false)

      const renderRow = (m) => {
        const busy = state.busy === m.id
        return h('div', { key: m.id, style: styles.moduleRow, 'data-module-id': m.id },
          h('div', { style: styles.left },
            h('div', { style: styles.nameLine },
              h('span', { style: styles.modName }, m.title),
              h('code', { style: styles.code }, m.id),
              h('span', { style: m.agentCanToggle ? styles.tagAgent : styles.tagLock }, m.agentCanToggle ? '模型可启停' : '仅用户可启停'),
              h('span', { style: m.enabled ? styles.statePillOn : styles.statePillOff }, m.enabled ? '已启用' : '已停用'),
            ),
            h('div', { style: styles.desc }, m.description || ''),
          ),
          h('button', {
            type: 'button',
            disabled: busy || !state.pluginActive,
            'aria-label': (m.enabled ? '停用 ' : '启用 ') + m.title,
            style: { ...styles.btn, ...(m.enabled ? styles.btnOn : styles.btnOff), opacity: busy || !state.pluginActive ? 0.55 : 1 },
            onClick: () => { if (!busy && state.pluginActive) toggle(m.id, !m.enabled) },
          }, busy ? '处理中…' : (m.enabled ? '停用' : '启用')),
        )
      }

      const renderControl = (id, label, description, enabled, agentCanToggle) => {
        const busy = state.busy === 'control:' + id
        return h('div', { key: id, style: styles.moduleRow, 'data-control-id': id },
          h('div', { style: styles.left },
            h('div', { style: styles.nameLine },
              h('span', { style: styles.modName }, label),
              h('span', { style: agentCanToggle ? styles.tagAgent : styles.tagLock }, agentCanToggle ? '用户与模型可启停' : '仅用户可启停'),
              h('span', { style: enabled ? styles.statePillOn : styles.statePillOff }, enabled ? '已启用' : '已停用'),
            ),
            h('div', { style: styles.desc }, description),
          ),
          h('button', { type: 'button', disabled: busy || !state.pluginActive, 'aria-label': (enabled ? '停用 ' : '启用 ') + label,
            style: { ...styles.btn, ...(enabled ? styles.btnOn : styles.btnOff), opacity: busy || !state.pluginActive ? 0.55 : 1 },
            onClick: () => { if (!busy && state.pluginActive) toggleControl(id, !enabled) },
          }, busy ? '处理中…' : (enabled ? '停用' : '启用')),
        )
      }

      return h('div', { id: compact ? undefined : PANEL_ID, style: compact ? { ...styles.card, marginTop: 0 } : styles.card, 'data-valve-panel': 'true' },
        h('div', { style: styles.headerRow },
          h('h4', { style: styles.title }, '🛡️ Windows PowerShell 安全阀门 · 模块开关'),
          h('span', { style: state.pluginActive ? styles.statePillOn : styles.statePillOff },
            state.loading ? '正在检查插件状态…' : state.pluginActive ? '已启用 ' + onCount + ' / ' + modules.length : '插件未运行 · 0 / 20'),
        ),
        h('p', { style: styles.subtitle },
          '在这里直接点击按钮启停各个防护模块，立即生效并自动保存，不需要手动修改配置文件。',
          state.mode ? '（当前策略模式：' + state.mode + (state.mode === 'block-all' ? '，该模式下所有 shell 仍会被拦截）' : '）') : '',
        ),
        h('div', { style: styles.groupTitle }, '🎛️ 功能开关'),
        renderControl('extensions', '扩展审查模块', '统一启用或停用全部 14 项扩展审查。用户和模型均可操作。', controls.extensionsEnabled === true, true),
        renderControl('syntax-repair', 'PowerShell 5.1 命令自修复', '保守转译可识别的常见语法问题；修复后的命令仍经过审查。用户和模型均可操作。', controls.syntaxRepairEnabled !== false, true),
        !state.loading && !state.pluginActive
          ? h('div', { style: { marginTop: '8px', padding: '8px 10px', borderRadius: '8px', background: 'rgba(156,163,175,0.12)', color: '#9ca3af' } },
            '插件未运行，所有模块均未启用。启用 DSH 插件后，面板会自动恢复实时状态。')
          : null,
        state.mode === 'block-all'
          ? h('div', { style: { marginTop: '8px', padding: '8px 10px', borderRadius: '8px', background: 'rgba(239,68,68,0.16)', color: '#f87171', fontWeight: 600 } },
            '⚠️ 当前处于 block-all 模式：所有 shell 命令都会被拦截（包括安全命令）。如需正常执行命令，请将 mode 改回 dangerous-only。')
          : null,
        modules.length === 0 && state.loading
          ? h('div', { style: { opacity: 0.7, padding: '8px 0' } }, '正在读取模块状态…')
          : null,
        core.length > 0
          ? h('div', null,
          h('div', { style: styles.groupTitle }, '🔒 核心防护与自保护（插件启用时生效；单项仅用户可改）'),
            core.map(renderRow),
          )
          : null,
        ext.length > 0
          ? h('div', null,
          h('div', { style: styles.groupTitle }, '⚙️ 扩展防护模块（由上方扩展开关统一控制，也可单项启停）'),
            ext.map(renderRow),
          )
          : null,
        state.notice ? h('div', { style: styles.notice }, state.notice) : null,
        state.error ? h('div', { style: styles.error }, state.error) : null,
      )
    }

    function ValveSlot(props) {
      if (props && props.view === 'summary') return h('span', null, 'Windows PowerShell 安全阀门：模块开关面板（点击配置管理各防护模块）。')
      return h(ModulePanel, {})
    }

    function HeaderJumpButton(props) {
      if (!isValveSubject(props && props.subject)) return null
      return h('button', {
        type: 'button',
        style: { ...styles.btnSmall, ...styles.btnOn },
        title: '跳转到本页的模块启停开关面板',
        onClick: () => {
          try {
            const el = document.getElementById(PANEL_ID)
            if (el && typeof el.scrollIntoView === 'function') el.scrollIntoView({ behavior: 'smooth', block: 'start' })
          } catch { /* ignore */ }
        },
      }, '模块开关')
    }

    function apply(ctx) {
      ctx.slots.inject('plugins.bundle.config', () =>
        ctx.slots.register({ name: 'plugins.bundle.config', key: PKG }, ValveSlot))
      ctx.slots.inject('plugins.row.config', () =>
        ctx.slots.register({ name: 'plugins.row.config', key: PKG + '#' + ROW_ID }, ValveSlot))
      ctx.slots.inject('plugins.detail.actions', () =>
        ctx.slots.register({ name: 'plugins.detail.actions', id: 'powershell-safety-valve-modules-btn', order: 10 }, HeaderJumpButton))
    }

    exports.apply = apply
    exports.inject = ['slots']
    return module.exports
  },
})
