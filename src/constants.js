/** Shared vocabulary for the static PowerShell safety analyzer. */

export const MODES = Object.freeze(['dangerous-only', 'block-all'])

/** PowerShell aliases that matter to the analyzer, mapped to canonical cmdlet names. */
export const PS_ALIASES = new Map(Object.entries({
  ri: 'remove-item',
  rm: 'remove-item',
  del: 'remove-item',
  erase: 'remove-item',
  rd: 'remove-item',
  rmdir: 'remove-item',
  gci: 'get-childitem',
  dir: 'get-childitem',
  ls: 'get-childitem',
  gi: 'get-item',
  ps: 'get-process',
  gps: 'get-process',
  kill: 'stop-process',
  spps: 'stop-process',
  start: 'start-process',
  saps: 'start-process',
  iex: 'invoke-expression',
  iwr: 'invoke-webrequest',
  irm: 'invoke-restmethod',
  curl: 'invoke-webrequest',
  wget: 'invoke-webrequest',
  gwmi: 'get-wmiobject',
  gcim: 'get-ciminstance',
  iwmi: 'invoke-wmimethod',
  where: 'where-object',
  '?': 'where-object',
  '%': 'foreach-object',
  foreach: 'foreach-object',
  gc: 'get-content',
  cat: 'get-content',
  type: 'get-content',
  ni: 'new-item',
  clc: 'clear-content',
  cp: 'copy-item',
  copy: 'copy-item',
  cpi: 'copy-item',
  mv: 'move-item',
  move: 'move-item',
  mi: 'move-item',
  icm: 'invoke-command',
  sc: 'set-content',
  spsv: 'stop-service',
  sasv: 'start-service',
  ren: 'rename-item',
  rni: 'rename-item',
  ac: 'add-content',
  tee: 'tee-object',
  si: 'set-item',
  sp: 'set-itemproperty',
}))

/** Process names whose termination reliably bugchecks / fatal-errors Windows. */
export const CRITICAL_PROCESSES = Object.freeze([
  'lsass', 'csrss', 'wininit', 'winlogon', 'services', 'smss', 'system',
  'ntoskrnl', 'win32k', 'memcompression', 'registry', 'secure system', 'lsaiso',
])

/** User-mode service hosts whose termination can take down core Windows services. */
export const SYSTEM_SERVICE_PROCESSES = Object.freeze([
  'svchost', 'dwm', 'spoolsv', 'wudfhost', 'sihost', 'fontdrvhost',
])

/** PIDs that belong to the kernel or the idle process (plus PID 1, which shell idioms treat as init). */
export const CRITICAL_PIDS = Object.freeze(['4', '0', '1'])

/** Services that must not be stopped or disabled through shell tooling. */
export const CRITICAL_SERVICES = Object.freeze([
  'windefend', 'mpssvc', 'eventlog', 'winmgmt', 'rpcss', 'dcomlaunch', 'lsm', 'samss',
  'schedule', 'wscsvc', 'securityhealthservice', 'bfe', 'cryptsvc', 'plugplay', 'power',
])

/** Win32 service names as displayed by `sc query` / `net stop` friendly names. */
export const CRITICAL_SERVICES_DISPLAY = Object.freeze([
  'windows defender antivirus service', 'windows firewall', 'windows event log',
  'windows management instrumentation', 'remote procedure call (rpc)',
])

/** PowerShell keywords that are never command names in command position. */
export const KEYWORDS = new Set([
  'if', 'elseif', 'else', 'while', 'until', 'for', 'foreach', 'switch', 'catch', 'do', 'try',
  'finally', 'return', 'throw', 'function', 'filter', 'workflow', 'begin', 'process', 'end',
  'dynamicparam', 'trap', 'data', 'class', 'enum', 'param', 'using', 'break', 'continue',
  'exit', 'in', 'not', 'and', 'or',
])

export const SEVERITY = Object.freeze({ CRITICAL: 'critical', HIGH: 'high' })

export const ERROR_CODE = 'SAFETY_VALVE_DENIED'
export const ERROR_NAME = 'SafetyValveDeniedError'

export const DEFAULT_CONFIG = Object.freeze({
  mode: 'dangerous-only',
  maxScriptBytes: 262144,
  maxInputChars: 262144,
  maxAnalysisDepth: 12,
  logDenials: true,
  /** Initial module on/off overrides keyed by module id (see src/modules.js). */
  modules: {},
  /** Optional directory for persistent module state; empty = <DSH_HOME>/powershell-safety-valve. */
  stateDir: '',
})
