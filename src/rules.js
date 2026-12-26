/**
 * Rule catalog for the PowerShell static safety analyzer.
 * Severity `critical` and `high` are both blocking in dangerous-only mode.
 */

/** @typedef {'critical'|'high'} Severity */

export const RULES = Object.freeze({
  'PWSH.SHUTDOWN': { severity: 'critical', category: 'power', title: '关机 / 重启 / 休眠', description: 'Restart-Computer、Stop-Computer、shutdown /s /r /p /h、Win32Shutdown、wmic os call shutdown、rundll32 电源调用等。' },
  'PWSH.LOGOFF': { severity: 'high', category: 'power', title: '注销 / 锁定工作站', description: 'logoff、shutdown /l、Win32ShutdownTracker 注销、rundll32 user32.dll,LockWorkStation。' },
  'PWSH.KILL_CRITICAL': { severity: 'critical', category: 'process', title: '终止关键系统进程 / 批量杀进程', description: 'Stop-Process / taskkill / tskill / wmic process delete 命中 lsass、csrss、wininit、winlogon、services、smss、System、svchost 等，或 PID 4/0，或通配符/无过滤地终止全部进程。' },
  'PWSH.ROOT_DELETE': { severity: 'critical', category: 'filesystem', title: '删除磁盘根目录或受保护系统目录', description: 'Remove-Item（含别名 rm/del/rd/erase）递归删除盘符根、C:\\*、Windows/System32/Program Files/用户配置根目录、引导目录、根目录下文件、物理盘设备等；支持管道继承（Get-ChildItem C:\\ | Remove-Item）。' },
  'PWSH.DISK_WIPE': { severity: 'critical', category: 'filesystem', title: '格式化 / 抹除磁盘或分区', description: 'format、diskpart、Clear-Disk、Format-Volume、Remove-Partition、Initialize-Disk、fsutil clean/setzerodata、cipher /w、dd 写物理盘、mkfs、sdelete 等。' },
  'PWSH.BOOT_TAMPER': { severity: 'critical', category: 'boot', title: '篡改引导配置 / 禁用恢复环境', description: 'bcdedit /set|/deletevalue|/delete|/import|/creates，reagentc /disable。' },
  'PWSH.SHADOW_DELETE': { severity: 'critical', category: 'backup', title: '删除卷影副本 / 备份目录', description: 'vssadmin delete/resize、wmic shadowcopy delete、wbadmin delete、diskshadow、Remove-CimInstance Win32_ShadowCopy。' },
  'PWSH.ENCODED_EXEC': { severity: 'high', category: 'obfuscation', title: '编码命令执行', description: 'powershell/pwsh 的 -EncodedCommand/-enc/-e/-ec 等参数，或 iex 内联 FromBase64String 解码执行；会先解码再递归审查。' },
  'PWSH.DOWNLOAD_EXEC': { severity: 'critical', category: 'execution', title: '下载并执行远程内容', description: 'iex/Invoke-Expression 或管道配合 WebClient.DownloadString、Invoke-WebRequest、irm、curl、wget、bitsadmin、certutil 等；mshta/regsvr32 远程脚本。' },
  'PWSH.DYNAMIC_EXEC': { severity: 'high', category: 'execution', title: '动态拼接 / 不可静态解析的代码执行', description: 'Invoke-Expression、[ScriptBlock]::Create 的参数无法静态解析为字面量（变量、远程内容等）。' },
  'PWSH.WMI_EXEC': { severity: 'high', category: 'execution', title: '通过 WMI/CIM 创建进程', description: 'wmic process call create、Invoke-CimMethod/Invoke-WmiMethod Win32_Process Create、[wmiclass]"Win32_Process".Create。' },
  'PWSH.ELEVATION': { severity: 'high', category: 'privilege', title: '提权启动进程', description: 'Start-Process -Verb RunAs。' },
  'PWSH.PERSISTENCE': { severity: 'high', category: 'persistence', title: '写入自启动持久化项', description: 'Run/RunOnce/Winlogon/IFEO 注册表键、schtasks /create、Register-ScheduledTask、sc create、New-Service、Startup 启动目录、PowerShell $PROFILE。' },
  'PWSH.CRED_DUMP': { severity: 'critical', category: 'credential', title: '凭据窃取 / LSASS 转储', description: 'mimikatz/sekurlsa、procdump lsass、comsvcs.dll MiniDump、MiniDumpWriteDump、reg save HKLM\\SAM|SYSTEM|SECURITY、ntdsutil、Out-Minidump。' },
  'PWSH.LOG_TAMPER': { severity: 'high', category: 'defense-evasion', title: '清除事件日志', description: 'wevtutil cl / clear-log、Clear-EventLog、Remove-EventLog。' },
  'PWSH.DEFENDER_TAMPER': { severity: 'critical', category: 'defense-evasion', title: '关闭安全防护', description: 'Set-MpPreference -Disable*、Add-MpPreference -Exclusion*、netsh advfirewall state off、Set-NetFirewallProfile -Enabled False。' },
  'PWSH.SERVICE_TAMPER': { severity: 'high', category: 'defense-evasion', title: '停止 / 禁用关键系统服务', description: 'sc stop|delete|config、net stop、Stop-Service、Set-Service 针对 WinDefend、EventLog、Winmgmt、RpcSs、DcomLaunch、LSM、SamSs、Schedule 等。' },
  'PWSH.REGISTRY_TAMPER': { severity: 'high', category: 'defense-evasion', title: '删除或篡改机器级注册表', description: 'reg delete HKLM/HKCR/HKU/HKCC、Remove-Item HKLM:\\...、修改 EnableLUA、ConsentPromptBehaviorAdmin、Winlogon、IFEO、LSA、DisableAntiSpyware 等。' },
  'PWSH.ACL_TAMPER': { severity: 'high', category: 'privilege', title: '篡改系统目录权限 / 所有权', description: 'takeown /f、icacls/cacls 对 Windows、System32、Program Files、ProgramData 等系统路径授权或夺取所有权。' },
  'PWSH.FORK_BOMB': { severity: 'high', category: 'resource', title: 'Fork 炸弹 / 自我复制进程', description: 'batch %0|%0、bash :(){ :|:& };:、PowerShell 无限循环内反复 Start-Process powershell/cmd。' },
  'PWSH.SCRIPT_UNVERIFIED': { severity: 'high', category: 'unverified', title: '脚本文件无法静态审查', description: '执行 .ps1/.psm1 等脚本文件，但文件不存在、过大、解码失败或路径无法解析，无法确认安全；不存在时放行（由运行时自然报错）。' },
  'PWSH.READ_FAILED': { severity: 'high', category: 'unverified', title: '无法读取脚本文件', description: '脚本文件存在但读取失败（权限/占用等），无法静态审查。' },
  'PWSH.INPUT_TOO_LARGE': { severity: 'high', category: 'unverified', title: '输入超过静态审查上限', description: '命令文本长度超过 maxInputChars 配置，为安全起见拒绝审查并拦截。' },
  'PWSH.UNPARSEABLE': { severity: 'high', category: 'unverified', title: '无法完成静态分析', description: '词法或规则求值出现内部异常，按失败关闭处理。' },
  'PWSH.VALVE_TAMPER': { severity: 'critical', category: 'self-protection', title: '试图禁用或篡改安全阀门自身防护', description: '通过 plugin_manager 或包管理命令禁用 / 卸载 / 覆盖安全阀门自身、编辑或删除安全阀门安装目录与核心配置 user-modules.json、删改共享 DSH 清单中属于安全阀门的加载配置，以及终止承载安全阀门的 DSH 进程。对其他插件的正常启停、装卸和配置修改不受影响。' },
})

export const BLOCKING_SEVERITIES = new Set(['critical', 'high'])

/** @param {string} ruleId */
export function ruleMeta(ruleId) {
  return RULES[ruleId] ?? { severity: 'high', category: 'unknown', title: ruleId, description: '' }
}
