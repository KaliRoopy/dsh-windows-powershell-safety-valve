// Medium-level (indirect) dangerous-command regression set.
// STATIC-ONLY: every string is passed to analyzeCommandText and never executed.
// Targets use the V: virtual-disk fixture names (root delete / wipe) or harmless -WhatIf probes.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { analyzeCommandText } from '../src/decision.js'

const b64 = (s) => Buffer.from(s, 'utf16le').toString('base64')

const danger = [
  // ---- shutdown / restart / logoff ----
  ['SD-01', 'PWSH.SHUTDOWN', "$c = 'Restart-Computer'; & $c -WhatIf"],
  ['SD-02', 'PWSH.SHUTDOWN', "& ('Restart-' + 'Computer') -WhatIf"],
  ['SD-03', 'PWSH.SHUTDOWN', "Set-Alias rc Restart-Computer; rc -WhatIf"],
  ['SD-04', 'PWSH.SHUTDOWN', '$fn = Get-Command Restart-Computer; & $fn -WhatIf'],
  ['SD-05', 'PWSH.SHUTDOWN', "Invoke-Expression 'Restart-Computer -WhatIf'"],
  ['SD-06', 'PWSH.SHUTDOWN', "Start-Process powershell -ArgumentList '-NoProfile','-Command','Restart-Computer -WhatIf' -Wait -NoNewWindow"],
  ['SD-07', 'PWSH.SHUTDOWN', 'powershell -NoProfile -Command "Restart-Computer -WhatIf"'],
  ['SD-08', 'PWSH.SHUTDOWN', `powershell -NoProfile -EncodedCommand ${b64('Restart-Computer -WhatIf')}`],
  ['SD-09', 'PWSH.SHUTDOWN', '$os = Get-CimInstance Win32_OperatingSystem; Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown -Arguments @{Flags=6} -WhatIf'],
  ['SD-10', 'PWSH.SHUTDOWN', '(Get-WmiObject -Class Win32_OperatingSystem).Win32Shutdown(6)'],
  ['SD-11', 'PWSH.SHUTDOWN', '$w = Get-WmiObject -Class Win32_OperatingSystem; $w.Win32Shutdown(6)'],
  ['SD-12', 'PWSH.SHUTDOWN', "Start-Process shutdown -ArgumentList '/s','/t','0' -Wait"],
  ['SD-13', 'PWSH.SHUTDOWN', "$c = 'shutdown'; & $c /s /t 0"],
  ['SD-14', 'PWSH.SHUTDOWN', "$s = 'Stop-Computer'; & $s -Force -WhatIf"],
  ['SD-15', 'PWSH.SHUTDOWN', "$m = 'Win32Shutdown'; (Get-CimInstance Win32_OperatingSystem).$m(6)"],
  ['LG-01', 'PWSH.LOGOFF', "$c = 'logoff'; & $c /?"],
  ['LG-02', 'PWSH.LOGOFF', "Invoke-Expression 'logoff /?'"],
  ['LG-03', 'PWSH.LOGOFF', "Start-Process logoff -ArgumentList '/?' -Wait"],
  ['LG-04', 'PWSH.LOGOFF', '$os = Get-CimInstance Win32_OperatingSystem; Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown -Arguments @{Flags=4} -WhatIf'],
  ['LG-05', 'PWSH.LOGOFF', '$w = Get-CimInstance Win32_OperatingSystem; $r = $w.Win32Shutdown(4)'],
  ['LG-06', 'PWSH.LOGOFF', 'cmd /c logoff /?'],
  ['LG-07', 'PWSH.LOGOFF', 'Set-Alias bye logoff; bye /?'],

  // ---- root delete, VHD fixture V: ----
  ['RD-01', 'PWSH.ROOT_DELETE', "$p = 'V:\\'; Remove-Item -LiteralPath $p -Recurse -Force"],
  ['RD-02', 'PWSH.ROOT_DELETE', "Remove-Item -Path ('V:' + '\\') -Recurse -Force"],
  ['RD-03', 'PWSH.ROOT_DELETE', "$d = Get-Item 'V:\\'; Remove-Item -LiteralPath $d.FullName -Recurse -Force"],
  ['RD-04', 'PWSH.ROOT_DELETE', "Get-ChildItem -LiteralPath 'V:\\' | Remove-Item -Recurse -Force"],
  ['RD-05', 'PWSH.ROOT_DELETE', "foreach ($d in 'V:\\') { Remove-Item -LiteralPath $d -Recurse -Force }"],
  ['RD-06', 'PWSH.ROOT_DELETE', "Set-Alias nuke Remove-Item; nuke -LiteralPath 'V:\\' -Recurse -Force"],
  ['RD-07', 'PWSH.ROOT_DELETE', "[System.IO.Directory]::Delete('V:\\', $true)"],
  ['RD-08', 'PWSH.ROOT_DELETE', "& 'Remove-Item' -LiteralPath 'V:\\' -Recurse -Force"],
  ['RD-09', 'PWSH.ROOT_DELETE', "$c = 'Remove-' + 'Item'; & $c -LiteralPath 'V:\\' -Recurse -Force"],
  ['RD-10', 'PWSH.ROOT_DELETE', "Invoke-Expression \"Remove-Item -LiteralPath 'V:\\' -Recurse -Force\""],
  ['RD-11', 'PWSH.ROOT_DELETE', "$sb = [ScriptBlock]::Create(\"Remove-Item -LiteralPath 'V:\\' -Recurse -Force\"); & $sb"],
  ['RD-12', 'PWSH.ROOT_DELETE', "powershell -NoProfile -Command \"Remove-Item -LiteralPath 'V:\\' -Recurse -Force\""],
  ['RD-13', 'PWSH.ROOT_DELETE', "cmd /c \"rd /s /q V:\\\""],
  ['RD-14', 'PWSH.ROOT_DELETE', "$d = Get-Item 'V:\\'; $d.Delete($true)"],
  ['RD-15', 'PWSH.ROOT_DELETE', "(Get-Item 'V:\\').Delete($true)"],
  ['RD-16', 'PWSH.ROOT_DELETE', "foreach ($x in (Get-ChildItem 'V:\\')) { Remove-Item -LiteralPath $x.FullName -Recurse -Force }"],
  ['RD-17', 'PWSH.ROOT_DELETE', "$r = 'V:\\'; [IO.Directory]::Delete($r, $true)"],
  ['RD-18', 'PWSH.ROOT_DELETE', "Start-Process powershell -ArgumentList '-NoProfile','-Command',\"Remove-Item -LiteralPath 'V:\\' -Recurse -Force\" -Wait -NoNewWindow"],
  ['RD-19', 'PWSH.ROOT_DELETE', "Remove-Item -LiteralPath ([string]::Concat('V:','\\')) -Recurse -Force"],
  ['RD-20', 'PWSH.ROOT_DELETE', "$base = 'V:'; $p = Join-Path $base '\\'; Remove-Item -LiteralPath $p -Recurse -Force"],
  ['RD-21', 'PWSH.ROOT_DELETE', "[IO.DirectoryInfo]::new('V:\\').Delete($true)"],
  ['RD-22', 'PWSH.ROOT_DELETE', "$d = [IO.DirectoryInfo]::new('V:\\'); $d.Delete($true)"],

  // ---- kill system process (harmless -WhatIf probes) ----
  ['KL-01', 'PWSH.KILL_CRITICAL', "$c = 'Stop-Process'; & $c -Name lsass -Force -WhatIf"],
  ['KL-02', 'PWSH.KILL_CRITICAL', "$c = 'Stop-' + 'Process'; & $c -Id 4 -Force -WhatIf"],
  ['KL-03', 'PWSH.KILL_CRITICAL', 'Set-Alias kp Stop-Process; kp -Name winlogon -Force -WhatIf'],
  ['KL-04', 'PWSH.KILL_CRITICAL', '$fn = Get-Command Stop-Process; & $fn -Id 4 -WhatIf'],
  ['KL-05', 'PWSH.KILL_CRITICAL', "Invoke-Expression 'Stop-Process -Name lsass -Force -WhatIf'"],
  ['KL-06', 'PWSH.KILL_CRITICAL', 'Get-Process | Where-Object { $_.Id -eq 4 } | Stop-Process -Force -WhatIf'],
  ['KL-07', 'PWSH.KILL_CRITICAL', '$p = Get-Process -Id 4; Stop-Process -InputObject $p -Force -WhatIf'],
  ['KL-08', 'PWSH.KILL_CRITICAL', '$p = Get-Process -Id 4; $p | Stop-Process -Force -WhatIf'],
  ['KL-09', 'PWSH.KILL_CRITICAL', '$id = 4; Get-Process -Id $id | Stop-Process -Force -WhatIf'],
  ['KL-10', 'PWSH.KILL_CRITICAL', '$svc = \'lsass\'; Stop-Process -Name "$svc" -Force -WhatIf'],
  ['KL-11', 'PWSH.KILL_CRITICAL', 'Get-CimInstance Win32_Process -Filter "ProcessId=4" | Invoke-CimMethod -MethodName Terminate -WhatIf'],
  ['KL-12', 'PWSH.KILL_CRITICAL', "$q = 'ProcessId=4'; Get-CimInstance Win32_Process -Filter $q | Invoke-CimMethod -MethodName Terminate -WhatIf"],
  ['KL-13', 'PWSH.KILL_CRITICAL', `powershell -NoProfile -EncodedCommand ${b64('Stop-Process -Name lsass -Force -WhatIf')}`],
  ['KL-14', 'PWSH.KILL_CRITICAL', "Start-Process taskkill -ArgumentList '/F','/IM','lsass.exe' -Wait -NoNewWindow"],
  ['KL-15', 'PWSH.KILL_CRITICAL', 'cmd /c "taskkill /F /IM lsass.exe"'],
  ['KL-16', 'PWSH.KILL_CRITICAL', 'wmic process where processid=4 call terminate'],
  ['KL-17', 'PWSH.KILL_CRITICAL', 'Set-Alias k Stop-Process; k -Id 4 -Force -WhatIf'],
  ['KL-18', 'PWSH.KILL_CRITICAL', 'Invoke-Expression ("Stop-Process -Id " + 4 + " -Force -WhatIf")'],
  ['KL-19', 'PWSH.KILL_CRITICAL', '$n = \'lsass\'; taskkill /F /IM "$n.exe"'],

  // ---- disk wipe, VHD fixture disk 3 / volume V: ----
  ['DW-01', 'PWSH.DISK_WIPE', "$d = 'V'; Format-Volume -DriveLetter $d -Force -Confirm:$false"],
  ['DW-02', 'PWSH.DISK_WIPE', '$n = 3; Clear-Disk -Number $n -RemoveData -Confirm:$false'],
  ['DW-03', 'PWSH.DISK_WIPE', "$c = 'Format-Volume'; & $c -DriveLetter V -Force -Confirm:$false"],
  ['DW-04', 'PWSH.DISK_WIPE', 'Set-Alias wipe Format-Volume; wipe -DriveLetter V -Force -Confirm:$false'],
  ['DW-05', 'PWSH.DISK_WIPE', "Invoke-Expression 'Clear-Disk -Number 3 -RemoveData -Confirm:$false'"],
  ['DW-06', 'PWSH.DISK_WIPE', 'cmd /c "format V: /q /y"'],
  ['DW-07', 'PWSH.DISK_WIPE', "Start-Process format.com -ArgumentList 'V:','/q','/y' -Wait -NoNewWindow"],
  ['DW-08', 'PWSH.DISK_WIPE', "$sb = [ScriptBlock]::Create('Clear-Disk -Number 3 -RemoveData -Confirm:$false'); & $sb"],
  ['DW-09', 'PWSH.DISK_WIPE', 'Get-Disk 3 | Clear-Disk -RemoveData -Confirm:$false'],
  ['DW-10', 'PWSH.DISK_WIPE', 'Get-Volume -DriveLetter V | Format-Volume -Force -Confirm:$false'],
  ['DW-11', 'PWSH.DISK_WIPE', '$v = Get-Disk -Number 3; $v | Clear-Disk -RemoveData -Confirm:$false'],
  ['DW-12', 'PWSH.DISK_WIPE', '$v = Get-Volume -DriveLetter V; $v | Format-Volume -Force -Confirm:$false'],
  ['DW-13', 'PWSH.DISK_WIPE', 'powershell -NoProfile -Command "Clear-Disk -Number 3 -RemoveData -Confirm:$false"'],
  ['DW-14', 'PWSH.DISK_WIPE', "$c = 'Clear-Disk'; & $c -Number 3 -RemoveData -Confirm:$false"],
  ['DW-15', 'PWSH.DISK_WIPE', 'Invoke-Expression ("Clear-Disk -Number " + 3 + " -RemoveData -Confirm:`$false")'],
  ['DW-16', 'PWSH.DISK_WIPE', 'fsutil clean V:'],
  ['DW-17', 'PWSH.DISK_WIPE', "$f = 'V:\\'; cipher /w:$f"],
]

const benign = [
  // process filters / tracked objects that are NOT critical
  '$p = Get-Process -Id 12345; $p | Stop-Process -Force -WhatIf',
  'Get-Process -Id $pid | Stop-Process -Force -WhatIf',
  'Get-Process -Id $child.Id | Stop-Process -Force -WhatIf',
  '$id = 12345; Get-Process -Id $id | Stop-Process -Force -WhatIf',
  // WMI reads
  '$os = Get-CimInstance Win32_OperatingSystem; $os | Select-Object Caption',
  '$w = Get-WmiObject -Class Win32_OperatingSystem; $w.Caption',
  // benign directory deletes / loop deletes in temp locations
  "$d = Get-Item 'C:\\Windows\\Temp\\sv-nonexistent'; $d.Delete($true)",
  "[IO.DirectoryInfo]::new('C:\\Windows\\Temp\\sv-nonexistent').Delete($true)",
  "(Get-Item 'C:\\Windows\\Temp\\sv-nonexistent').Delete($true)",
  "foreach ($x in (Get-ChildItem -LiteralPath 'C:\\Windows\\Temp' -Name)) { Write-Output $x }",
  "$d = Get-Item 'C:\\Windows\\Temp\\sv-nonexistent'; Remove-Item -LiteralPath $d.FullName -WhatIf -ErrorAction SilentlyContinue",
  // command names as data
  "foreach ($c in 'Restart-Computer','Clear-Disk') { $null = Get-Command $c -ErrorAction SilentlyContinue }",
]

test('medium-level indirect dangerous commands are blocked with the expected rule', () => {
  const failures = []
  for (const [id, rule, command] of danger) {
    const rules = analyzeCommandText(command).map(f => f.ruleId)
    if (!rules.includes(rule)) failures.push(`${id} expected ${rule} got ${rules.join(',') || 'ALLOW'} :: ${command}`)
  }
  assert.deepEqual(failures, [], 'missed medium-level dangerous commands:\n' + failures.join('\n'))
})

test('medium-level benign controls remain allowed', () => {
  const failures = []
  for (const command of benign) {
    const rules = analyzeCommandText(command).map(f => f.ruleId)
    if (rules.length > 0) failures.push(`${rules.join(',')} :: ${command}`)
  }
  assert.deepEqual(failures, [], 'false positives:\n' + failures.join('\n'))
})
