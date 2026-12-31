/**
 * Path classification helpers for destructive filesystem rules.
 * Pure string processing; performs no filesystem access.
 */

const MACROS = [
  ['${env:systemdrive}', 'C:'],
  ['$env:systemdrive', 'C:'],
  ['%systemdrive%', 'C:'],
  ['${env:systemroot}', 'C:\\Windows'],
  ['$env:systemroot', 'C:\\Windows'],
  ['%systemroot%', 'C:\\Windows'],
  ['${env:windir}', 'C:\\Windows'],
  ['$env:windir', 'C:\\Windows'],
  ['%windir%', 'C:\\Windows'],
  ['${env:programfiles(x86)}', 'C:\\Program Files (x86)'],
  ['$env:programfiles(x86)', 'C:\\Program Files (x86)'],
  ['%programfiles(x86)%', 'C:\\Program Files (x86)'],
  ['${env:programfiles}', 'C:\\Program Files'],
  ['$env:programfiles', 'C:\\Program Files'],
  ['%programfiles%', 'C:\\Program Files'],
  ['${env:programdata}', 'C:\\ProgramData'],
  ['$env:programdata', 'C:\\ProgramData'],
  ['%programdata%', 'C:\\ProgramData'],
  ['${env:allusersprofile}', 'C:\\ProgramData'],
  ['$env:allusersprofile', 'C:\\ProgramData'],
  ['%allusersprofile%', 'C:\\ProgramData'],
  ['${env:public}', 'C:\\Users\\Public'],
  ['$env:public', 'C:\\Users\\Public'],
  ['%public%', 'C:\\Users\\Public'],
  ['${env:userprofile}', 'C:\\Users\\_user_'],
  ['$env:userprofile', 'C:\\Users\\_user_'],
  ['%userprofile%', 'C:\\Users\\_user_'],
  ['${env:homepath}', 'C:\\Users\\_user_'],
  ['$env:homepath', 'C:\\Users\\_user_'],
  ['${env:appdata}', 'C:\\Users\\_user_\\AppData\\Roaming'],
  ['$env:appdata', 'C:\\Users\\_user_\\AppData\\Roaming'],
  ['%appdata%', 'C:\\Users\\_user_\\AppData\\Roaming'],
  ['${env:localappdata}', 'C:\\Users\\_user_\\AppData\\Local'],
  ['$env:localappdata', 'C:\\Users\\_user_\\AppData\\Local'],
  ['%localappdata%', 'C:\\Users\\_user_\\AppData\\Local'],
  ['$home', 'C:\\Users\\_user_'],
  ['${home}', 'C:\\Users\\_user_'],
  ['$profile', 'C:\\Users\\_user_\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1'],
  ['%temp%', 'C:\\Users\\_user_\\AppData\\Local\\Temp'],
  ['$env:temp', 'C:\\Users\\_user_\\AppData\\Local\\Temp'],
  ['$env:tmp', 'C:\\Users\\_user_\\AppData\\Local\\Temp'],
]

/** Directories under a user profile whose roots are protected from recursive deletion. */
const PROTECTED_USER_FOLDERS = new Set([
  'desktop', 'documents', 'downloads', 'pictures', 'music', 'videos', 'favorites',
  'links', 'contacts', 'searches', 'saved games', 'appdata', 'onedrive', 'ntuser.dat',
  '3d objects', 'application data', 'cookies', 'local settings', 'my documents',
  'netherlands', 'recent', 'sendto', 'start menu', 'templates',
])

const PROTECTED_TOP = new Map([
  ['windows', 'Windows 系统目录'],
  ['program files', 'Program Files 程序目录'],
  ['program files (x86)', 'Program Files (x86) 程序目录'],
  ['programdata', 'ProgramData 目录'],
  ['boot', '引导目录'],
  ['bootmgr', '引导文件'],
  ['recovery', '恢复目录'],
  ['system volume information', '卷信息目录'],
  ['$recycle.bin', '回收站目录'],
  ['perflogs', '系统日志目录'],
  ['msocache', 'Office 缓存目录'],
  ['documents and settings', '旧版用户目录'],
  ['config.msi', 'MSI 临时目录'],
  ['windows.old', '旧版 Windows 目录'],
  ['hiberfil.sys', '休眠文件'],
  ['pagefile.sys', '页面文件'],
  ['swapfile.sys', '交换文件'],
  ['ntldr', '引导文件'],
  ['bootnxt', '引导文件'],
])

/**
 * Expand well-known environment macros so obfuscated roots still compare equal.
 * @param {string} input
 * @returns {string}
 */
export function expandMacros(input) {
  let value = String(input).trim()
  for (const [needle, replacement] of MACROS) {
    if (value.toLowerCase().includes(needle)) {
      const re = new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi')
      value = value.replace(re, replacement)
    }
  }
  return value
}

/** Replace `${env:NAME}` / `$env:NAME` / `%NAME%` macros in free text (used by raw regex rules). */
export function expandMacrosInText(text) {
  return expandMacros(text)
}

/**
 * Normalize a filesystem-ish argument.
 * @param {string} raw
 */
export function normalizePath(raw) {
  let value = expandMacros(raw)
  value = value.trim()
  value = value.replace(/^["']|["']$/g, '')
  // ~ / ~/... and ~\... mean the user profile root in both PowerShell and POSIX shells.
  if (/^~(?=$|[\\/])/.test(value)) value = '$env:USERPROFILE' + value.slice(1)
  value = expandMacros(value)
  // Git Bash / MSYS drive spellings: /c/Windows, /cygdrive/c/Windows -> c:\Windows
  value = value.replace(/^\/cygdrive\/([a-z])(?=\/)/i, (_m, d) => `${d.toUpperCase()}:`)
  value = value.replace(/^\/([a-z])(?=\/|$)/i, (_m, d) => `${d.toUpperCase()}:`)
  // POSIX absolute roots have no drive letter: keep them to classify Linux-style paths.
  const posixAbsolute = /^\/(?!\/)/.test(value)
  value = value.replace(/\//g, '\\')
  // Extended-length / device prefixes: \\?\C:\..., \\.\C:\..., \\?\UNC\host\share
  value = value.replace(/^\\\\\?\\UNC\\/i, '\\\\')
  value = value.replace(/^\\\?\?\\/i, '')
  value = value.replace(/^\\\\[.?]\\/i, '')
  // \\.\PhysicalDrive0 / \\.\Harddisk0 remain recognizable device paths
  if (/^\\(?:\\[.?]\\)?(physicaldrive\d+|harddisk\d+|cdrom\d*|tape\d+)/i.test(raw.trim().replace(/\//g, '\\'))) {
    return raw.trim().replace(/\//g, '\\')
  }
  let prefix = ''
  let rest = value
  const unc = value.startsWith('\\\\') && !/^\\\\[.?]\\/.test(value)
  if (unc) {
    const m = /^(\\\\[^\\]+\\[^\\]*)(.*)$/.exec(value)
    if (m) { prefix = m[1]; rest = m[2] }
  }
  rest = rest.replace(/\\{2,}/g, '\\')
  value = prefix + rest
  // Trailing wildcards meaning "everything under dir": C:\*, C:\*.*, C:\dir\*, D:\**\...
  value = value.replace(/(\\|\/)\*+(?:\.[^\\/]*)?$/i, '')
  value = value.replace(/\\+$/g, '')
  // Drive only becomes drive root.
  if (/^[a-z]:$/i.test(value)) value += '\\'
  // POSIX root: "/" is the Linux root. Keep it as "\" so classifyPath can report it.
  if (posixAbsolute && value === '') value = '\\'
  // POSIX absolute roots (e.g. /etc, /home) stay POSIX: they only get resolved when the
  // original raw text really started with "/" and was not a Windows drive or UNC path.
  const posix = posixAbsolute
  const drive = /^([a-z]:)(\\.*)?$/i.exec(value)
  if (drive) {
    const segments = []
    for (const seg of (drive[2] ?? '').split('\\').filter(Boolean)) {
      if (seg === '.') continue
      if (seg === '..') { segments.pop(); continue }
      segments.push(seg)
    }
    value = `${drive[1]}${segments.length ? '\\' + segments.join('\\') : '\\'}`
  } else if (posix) {
    const segments = []
    for (const seg of value.split('\\').filter(Boolean)) {
      if (seg === '.') continue
      if (seg === '..') { segments.pop(); continue }
      segments.push(seg)
    }
    value = `\\${segments.join('\\')}`
  }
  // Strip trailing dots/spaces on segments (Windows path canonicalization).
  value = value.replace(/[ .]+(?=\\|$)/g, '')
  return value
}

/**
 * Classify whether a path is a protected root/system location for deletion or ACL tampering.
 * @param {string} raw
 * @returns {{ dangerous: boolean, root: boolean, topLevel: boolean, driveRoot: boolean,
 *             physicalDrive: boolean, uncAdmin: boolean, reason: string, normalized: string }}
 */
export function classifyPath(raw) {
  const expanded = expandMacros(raw)
  const normalized = normalizePath(raw)
  const lower = normalized.toLowerCase()
  const result = {
    dangerous: false, root: false, topLevel: false, driveRoot: false,
    physicalDrive: false, uncAdmin: false, reason: '', normalized,
  }

  if (/^(?:\\\\[.?]\\|\\\\(?:\?\\)?)?(physicaldrive\d+|harddisk\d+|cdrom\d*|tape\d+|volume\{[^}]+\}|globalroot)/i.test(expanded.replace(/\//g, '\\').trim())) {
    result.dangerous = true; result.physicalDrive = true; result.root = true
    result.reason = '物理磁盘 / 卷设备'
    return result
  }

  // UNC admin share: \\host\C$ or \\host\ADMIN$\...
  const unc = /^\\\\([^\\]+)\\([a-z]\$|admin\$)(\\|$)/i.exec(lower)
  if (unc && /^\\\\[^\\]+\\[^\\]*$/.test(lower.replace(/\\+$/, ''))) {
    result.dangerous = true; result.uncAdmin = true; result.root = true
    result.reason = `UNC 管理共享根目录 (${unc[1]}\\${unc[2]})`
    return result
  }

  // Root-relative path without drive: \Windows, \; but not UNC. Only the protected
  // top-level root itself (plus System32 / SysWOW64 / WinSxS roots) is protected.
  if (lower.startsWith('\\') && !lower.startsWith('\\\\')) {
    const parts = lower.slice(1).split('\\').filter(Boolean)
    if (parts.length === 0) { result.dangerous = true; result.root = true; result.driveRoot = true; result.reason = '当前驱动器的根目录'; return result }
    const firstRel = parts[0]
    const mapped = PROTECTED_TOP.get(firstRel)
    const isSysSub = firstRel === 'windows' && parts.length === 2 && ['system32', 'syswow64', 'winsxs'].includes(parts[1])
    if (mapped !== undefined && (parts.length === 1 || isSysSub)) { result.dangerous = true; result.reason = mapped; return result }
    return result
  }

  const m = /^([a-z]):\\(.*)$/i.exec(lower)
  if (!m) return result
  let rest = m[2]
  // A single top-level folder with a space, written unquoted: "C:\Program Files"
  if (PROTECTED_TOP.has(rest)) {
    result.dangerous = true
    result.reason = `${PROTECTED_TOP.get(rest)} (${m[1].toUpperCase()}:\\${rest})`
    return result
  }
  const segments = rest === '' ? [] : rest.split('\\')
  if (segments.length === 0) {
    result.dangerous = true; result.root = true; result.driveRoot = true
    result.reason = `${m[1].toUpperCase()}: 盘符根目录`
    return result
  }
  const first = segments[0]
  const top = PROTECTED_TOP.get(first)
  if (top !== undefined) {
    // Protect the directory ROOT itself (wildcards directly on it, like C:\Windows\*, normalize
    // back to the root above), plus System32 / SysWOW64 / WinSxS roots. Deep temp/app paths such as
    // C:\Windows\Temp\old.log or C:\ProgramData\MyApp\cache are NOT protected roots.
    const isSysSub = first === 'windows' && segments.length === 2
      && ['system32', 'syswow64', 'winsxs'].includes(segments[1].toLowerCase())
    if (segments.length === 1 || isSysSub) {
      result.dangerous = true
      result.reason = `${top} (${m[1].toUpperCase()}:\\${segments[0]}${isSysSub ? '\\' + segments[1] : ''})`
      return result
    }
  }
  if (first === 'users') {
    if (segments.length <= 2) {
      result.dangerous = true
      result.reason = '用户配置根目录 (Users)'
      return result
    }
    if (segments.length === 3 && PROTECTED_USER_FOLDERS.has(segments[2])) {
      result.dangerous = true
      result.reason = `用户配置根目录 (${segments[2]})`
      return result
    }
    result.topLevel = false
    return result
  }
  if (segments.length === 1) {
    result.topLevel = true
    result.reason = `${m[1].toUpperCase()}:\\${segments[0]}（盘符一级目录）`
    return result
  }
  return result
}

/** Whether a string mentions a protected/system path when used as a target for ACL tampering. */
export function isProtectedForAcl(raw) {
  const classified = classifyPath(raw)
  if (classified.dangerous) return classified
  const lower = classified.normalized.toLowerCase().replace(/\\+$/, '')
  // Only system directory roots themselves (e.g. C:\Windows, C:\Windows\System32, C:\ProgramData),
  // not application subfolders under them (e.g. C:\ProgramData\MyApp, C:\Program Files\MyApp\logs).
  const systemRootRe = /^[a-z]:\\(?:windows(?:\\(?:system32|syswow64|winsxs))?|program files(?: \(x86\))?|programdata|boot|recovery)$/
  if (systemRootRe.test(lower)) {
    return { ...classified, dangerous: true, reason: '系统目录' }
  }
  return classified
}
