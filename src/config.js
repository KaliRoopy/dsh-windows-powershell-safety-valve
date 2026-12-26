import { DEFAULT_CONFIG, MODES } from './constants.js'
import { validateModuleConfig } from './modules.js'

const LIMITS = Object.freeze({
  maxScriptBytes: [1024, 8 * 1024 * 1024],
  maxInputChars: [1024, 8 * 1024 * 1024],
  maxAnalysisDepth: [1, 64],
})

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/**
 * Validate and normalize plugin configuration.
 * Pure and synchronous; also used as the Standard Schema validator exported as `Config`.
 * @param {unknown} raw
 * @returns {{ value: typeof DEFAULT_CONFIG } | { issues: Array<{ message: string, path?: PropertyKey[] }> }}
 */
export function validateConfig(raw) {
  const value = raw === undefined || raw === null ? {} : raw
  const issues = []
  if (!isPlainObject(value)) {
    return { issues: [{ message: 'powershell-safety-valve config must be an object', path: [] }] }
  }
  const allowed = new Set(Object.keys(DEFAULT_CONFIG))
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) issues.push({ message: `unknown powershell-safety-valve option "${key}"`, path: [key] })
  }
  const mode = value.mode === undefined ? DEFAULT_CONFIG.mode : value.mode
  if (typeof mode !== 'string' || !MODES.includes(mode)) {
    issues.push({ message: `mode must be one of ${MODES.join(' | ')}`, path: ['mode'] })
  }
  const out = { ...DEFAULT_CONFIG, mode }
  for (const message of validateModuleConfig(value.modules)) issues.push({ message, path: ['modules'] })
  out.modules = { ...(value.modules || {}) }
  const stateDir = value.stateDir === undefined ? DEFAULT_CONFIG.stateDir : value.stateDir
  if (typeof stateDir !== 'string') issues.push({ message: 'stateDir must be a string', path: ['stateDir'] })
  else out.stateDir = stateDir.trim()
  for (const [key, [min, max]] of Object.entries(LIMITS)) {
    const candidate = value[key] === undefined ? DEFAULT_CONFIG[key] : value[key]
    if (!Number.isInteger(candidate) || candidate < min || candidate > max) {
      issues.push({ message: `${key} must be an integer between ${min} and ${max}`, path: [key] })
    } else {
      out[key] = candidate
    }
  }
  const logDenials = value.logDenials === undefined ? DEFAULT_CONFIG.logDenials : value.logDenials
  if (typeof logDenials !== 'boolean') {
    issues.push({ message: 'logDenials must be a boolean', path: ['logDenials'] })
  } else {
    out.logDenials = logDenials
  }
  return issues.length > 0 ? { issues } : { value: out }
}

/** Normalize trusted internal config; throws on programmer error. */
export function normalizeConfig(raw) {
  const result = validateConfig(raw)
  if ('issues' in result) {
    throw new TypeError(result.issues.map(issue => issue.message).join('; '))
  }
  return result.value
}

/** Standard Schema v1 facade so Cordis validates the row's config before apply(). */
export const Config = Object.freeze({
  '~standard': Object.freeze({
    version: 1,
    vendor: 'dsh-windows-powershell-safety-valve',
    validate: value => validateConfig(value),
  }),
})
