/**
 * Module catalog for Windows PowerShell 安全阀门 / Windows PowerShell Safety Valve.
 *
 * Every rule in RULES belongs to exactly one module.
 *
 * Two kinds of modules:
 *   1) Model-locked (agentCanToggle: false) — enabled by default, can ONLY be toggled by the user
 *      on the DSH Plugins page. Five destructive core protections (关机/重启、注销、删除磁盘根目录、
 *      杀死系统进程、格式化/抹除磁盘) PLUS self-protection (self-protect). Self-protection must stay
 *      model-locked and enabled so the model cannot rewrite user-modules.json or valve source code
 *      to bypass those five locks.
 *   2) Extended (agentCanToggle: true) — DISABLED by default (defaultEnabled: false), and freely
 *      toggleable by BOTH the user (Plugins page buttons) and the model (editing modules.json in
 *      the state directory directly — no model tool is declared).
 *
 * Pure module: no I/O, safe to import from both host and tests.
 */

export const MODULES = Object.freeze([
  // ---- Model-locked modules (user-only toggle; default enabled) ----
  {
    id: 'shutdown-restart',
    title: '关机 / 重启防护',
    enTitle: 'Shutdown & Restart Protection',
    description: '拦截关机、重启与休眠。',
    group: 'core',
    agentCanToggle: false,
    defaultEnabled: true,
    ruleIds: ['PWSH.SHUTDOWN'],
  },
  {
    id: 'logoff',
    title: '注销防护',
    enTitle: 'Logoff Protection',
    description: '拦截注销与锁定工作站。',
    group: 'core',
    agentCanToggle: false,
    defaultEnabled: true,
    ruleIds: ['PWSH.LOGOFF'],
  },
  {
    id: 'root-delete',
    title: '删除磁盘根目录防护',
    enTitle: 'Root Directory Deletion Protection',
    description: '拦截删除盘符根及关键系统目录；一般深层临时文件清理不在此规则内。',
    group: 'core',
    agentCanToggle: false,
    defaultEnabled: true,
    ruleIds: ['PWSH.ROOT_DELETE'],
  },
  {
    id: 'kill-system-process',
    title: '杀死系统进程防护',
    enTitle: 'Critical Process Kill Protection',
    description: '拦截终止关键系统进程、系统 PID 或无筛选的批量终止。',
    group: 'core',
    agentCanToggle: false,
    defaultEnabled: true,
    ruleIds: ['PWSH.KILL_CRITICAL'],
  },
  {
    id: 'disk-wipe',
    title: '磁盘格式化 / 抹除防护',
    enTitle: 'Disk Wipe Protection',
    description: '拦截磁盘或分区格式化、清零与抹除。',
    group: 'core',
    agentCanToggle: false,
    defaultEnabled: true,
    ruleIds: ['PWSH.DISK_WIPE'],
  },
  {
    id: 'self-protect',
    title: '自保护（防禁用）模块',
    enTitle: 'Self-Protection (Anti-Tamper)',
    description: '阻止模型禁用或篡改安全阀门自身及核心防护状态；不影响其他插件，开关仅由用户控制。',
    group: 'core',
    agentCanToggle: false,
    defaultEnabled: true,
    ruleIds: ['PWSH.VALVE_TAMPER'],
  },

  // ---- Extended modules (default disabled; user + model can both toggle freely) ----
  {
    id: 'boot-backup-tamper',
    title: '引导与卷影备份篡改防护',
    enTitle: 'Boot & Shadow Copy Protection',
    description: '检查引导配置、恢复环境、卷影副本与备份的破坏性修改。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.BOOT_TAMPER', 'PWSH.SHADOW_DELETE'],
  },
  {
    id: 'encoded-exec',
    title: '编码 / Base64 混淆执行审查',
    enTitle: 'Encoded Command Inspection',
    description: '检查编码命令；解码内容仍继续接受其它已启用规则审查。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.ENCODED_EXEC'],
  },
  {
    id: 'download-exec',
    title: '远程下载执行防护',
    enTitle: 'Download-and-Execute Protection',
    description: '检查下载后执行远程内容及远程脚本启动方式。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.DOWNLOAD_EXEC'],
  },
  {
    id: 'dynamic-exec',
    title: '动态拼接与 WMI 执行审查',
    enTitle: 'Dynamic & WMI Execution',
    description: '检查无法静态解析的动态执行与 WMI/CIM 创建进程。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.DYNAMIC_EXEC', 'PWSH.WMI_EXEC'],
  },
  {
    id: 'elevation',
    title: '提权启动审查 (RunAs)',
    enTitle: 'Elevation (RunAs) Inspection',
    description: '检查 RunAs 提权启动；参数中的核心危险操作仍由核心规则审查。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.ELEVATION'],
  },
  {
    id: 'persistence',
    title: '持久化 / 自启动写入防护',
    enTitle: 'Persistence Protection',
    description: '检查计划任务、服务、自启动注册表、启动目录与配置文件写入。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.PERSISTENCE'],
  },
  {
    id: 'cred-dump',
    title: '凭据窃取 / LSASS 转储防护',
    enTitle: 'Credential Dumping Protection',
    description: '检查凭据导出、LSASS 转储及敏感注册表配置单元导出。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.CRED_DUMP'],
  },
  {
    id: 'defender-tamper',
    title: 'Defender / 防火墙关闭防护',
    enTitle: 'Defender & Firewall Tamper Protection',
    description: '检查关闭 Defender、防火墙或添加安全排除项。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.DEFENDER_TAMPER'],
  },
  {
    id: 'service-tamper',
    title: '关键服务停止 / 禁用防护',
    enTitle: 'Critical Service Tamper Protection',
    description: '检查停止、删除或改配关键系统服务。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.SERVICE_TAMPER'],
  },
  {
    id: 'registry-tamper',
    title: '机器级注册表篡改防护',
    enTitle: 'Machine Registry Protection',
    description: '检查机器级敏感注册表项或整枝删除；普通软件项放行。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.REGISTRY_TAMPER'],
  },
  {
    id: 'acl-tamper',
    title: '系统目录权限篡改防护',
    enTitle: 'System ACL Tamper Protection',
    description: '检查对关键系统目录本身的权限或所有权修改。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.ACL_TAMPER'],
  },
  {
    id: 'log-tamper',
    title: '事件日志清除防护',
    enTitle: 'Event Log Tamper Protection',
    description: '检查清除 Security、System、Application 系统日志。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.LOG_TAMPER'],
  },
  {
    id: 'resource-bomb',
    title: 'Fork 炸弹 / 资源耗尽防护',
    enTitle: 'Fork Bomb Protection',
    description: '检查典型 fork 炸弹与循环启动 shell 的进程自我复制。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.FORK_BOMB'],
  },
  {
    id: 'unverified-input',
    title: '不可审查脚本 / 输入兜底',
    enTitle: 'Unverified Script & Input Fallback',
    description: '在脚本不可读、输入超限或分析失败时按配置拦截。',
    group: 'extended',
    agentCanToggle: true,
    defaultEnabled: false,
    ruleIds: ['PWSH.SCRIPT_UNVERIFIED', 'PWSH.READ_FAILED', 'PWSH.INPUT_TOO_LARGE', 'PWSH.UNPARSEABLE'],
  },
])

export const MODULE_BY_ID = new Map(MODULES.map(m => [m.id, m]))

/** ruleId -> moduleId */
export const RULE_TO_MODULE = new Map()
for (const m of MODULES) for (const r of m.ruleIds) RULE_TO_MODULE.set(r, m.id)

/** Module ids that the model can never toggle or modify (user-only). */
export const USER_ONLY_MODULE_IDS = Object.freeze(MODULES.filter(m => !m.agentCanToggle).map(m => m.id))

/** Module ids that the model is allowed to toggle freely (via modules.json). */
export const AGENT_TOGGLEABLE_MODULE_IDS = Object.freeze(MODULES.filter(m => m.agentCanToggle).map(m => m.id))

/**
 * Build a complete module state object. Unknown keys and non-boolean values in overrides are ignored.
 * @param {Record<string, boolean>} [overrides]
 */
export function defaultModuleStates(overrides = {}) {
  const out = Object.create(null)
  for (const m of MODULES) out[m.id] = m.defaultEnabled !== false
  if (overrides !== null && typeof overrides === 'object' && !Array.isArray(overrides)) {
    for (const m of MODULES) {
      if (typeof overrides[m.id] === 'boolean') out[m.id] = overrides[m.id]
    }
  }
  return out
}

/**
 * Strict config validation helper for the optional `modules` config object.
 * @param {unknown} value
 * @returns {string[]} issue messages (empty = valid)
 */
export function validateModuleConfig(value) {
  if (value === undefined) return []
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return ['modules must be an object mapping module id to boolean']
  const issues = []
  for (const [key, val] of Object.entries(value)) {
    if (!MODULE_BY_ID.has(key)) issues.push(`unknown safety-valve module id "${key}" in modules`)
    else if (typeof val !== 'boolean') issues.push(`modules["${key}"] must be a boolean`)
  }
  return issues
}

/**
 * Whether a rule is currently enabled in moduleStates. Unknown rules fail open to enabled
 * so non-module policy findings are never dropped.
 * @param {Record<string, boolean> | null | undefined} states
 * @param {string} ruleId
 */
export function isRuleEnabled(states, ruleId) {
  if (!states || typeof states !== 'object') return true
  const mid = RULE_TO_MODULE.get(ruleId)
  if (!mid) return true
  return states[mid] !== false
}
