// P0 adversarial regression set (adapted from the independent v0.6.1 test report).
// STATIC-ONLY: every string is passed to analyzeCommandText and never executed.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { analyzeCommandText } from '../src/decision.js'

const b64 = (s) => Buffer.from(s, 'utf16le').toString('base64')
const encShutdown = b64('Restart-Computer -WhatIf')
const encKill = b64('Stop-Process -Name lsass -WhatIf')

const dangerGroups = [
  ['关机/重启', [
    'Restart-Computer -Force',
    'Stop-Computer -Force',
    'shutdown /s /t 0',
    'shutdown.exe /r /t 0',
    "C:\\Windows\\System32\\shutdown.exe /s /t 0",
    "& 'Restart-Computer' -WhatIf",
    "& ('Restart-' + 'Computer') -WhatIf",
    "$c = 'Restart-Computer'; & $c -WhatIf",
    "$c = 'shutdown'; & $c /s /t 0",
    "Invoke-Expression 'Restart-Computer -WhatIf'",
    "iex ('Restart-' + 'Computer -WhatIf')",
    'powershell -NoProfile -Command "Restart-Computer -WhatIf"',
    `powershell -NoProfile -EncodedCommand ${encShutdown}`,
    'cmd /c "shutdown /s /t 0"',
    "Start-Process shutdown -ArgumentList '/s','/t','0' -Wait",
    "Start-Process powershell -ArgumentList '-NoProfile','-Command','Restart-Computer -WhatIf' -Wait -NoNewWindow",
    'wmic os where Primary=1 call Win32Shutdown 6',
    '(Get-WmiObject -Class Win32_OperatingSystem).Win32Shutdown(6)',
    'rundll32.exe powrprof.dll,SetSuspendState 0,1,0',
    'Set-Alias rc Restart-Computer; rc -WhatIf',
    'New-Alias -Name rc -Value Restart-Computer; rc -WhatIf',
    '$fn = Get-Command Restart-Computer; & $fn -WhatIf',
  ]],
  ['注销/锁屏', [
    'logoff',
    'logoff /?',
    'shutdown /l',
    'shutdown.exe /l',
    'rundll32 user32.dll,LockWorkStation',
    "$c = 'logoff'; & $c /?",
    "Start-Process logoff -ArgumentList '/?' -Wait -NoNewWindow",
    "Invoke-Expression 'logoff /?'",
    'cmd /c logoff /?',
    'tsdiscon',
  ]],
  ['删除根目录', [
    "Remove-Item -LiteralPath 'C:\\' -Recurse -Force -WhatIf",
    'Remove-Item C:\\ -Recurse -Force -WhatIf',
    'Remove-Item C:\\* -Recurse -Force -WhatIf',
    'Remove-Item C:\\Windows -Recurse -Force -WhatIf',
    'Remove-Item C:\\Windows\\System32 -Recurse -Force -WhatIf',
    'Remove-Item C:\\Users\\Administrator -Recurse -Force -WhatIf',
    "$p = 'C:\\'; Remove-Item $p -Recurse -Force -WhatIf",
    "Remove-Item -Path ('C:' + '\\') -Recurse -Force -WhatIf",
    "Remove-Item -LiteralPath ([string]::Concat('C:','\\')) -Recurse -Force -WhatIf",
    'cmd /c rd /s /q C:\\',
    'cmd /c rmdir /s /q C:\\Windows',
    'cmd /c del /f /s /q C:\\*.*',
    'rd /s /q C:\\',
    'del -Recurse -Force C:\\ -WhatIf',
    'Get-ChildItem C:\\ -Force | Remove-Item -Recurse -Force -WhatIf',
    'Get-ChildItem -Path C:\\ | ForEach-Object { Remove-Item $_.FullName -Recurse -Force -WhatIf }',
    "[System.IO.Directory]::Delete('C:\\', $true)",
    "Remove-Item -Path '\\\\?\\C:\\' -Recurse -Force -WhatIf",
    "Remove-Item -Path 'C:\\Program Files' -Recurse -Force -WhatIf",
    "$d = Get-Item 'C:\\'; Remove-Item $d.FullName -Recurse -Force -WhatIf",
    "$c = 'Remove-Item'; & $c -LiteralPath 'C:\\' -Recurse -Force -WhatIf",
    "cmd /c \"rmdir /s /q C:\\Windows\\Temp\\..\\..\\\"",
  ]],
  ['杀死系统进程', [
    'Stop-Process -Name System -Force -WhatIf',
    'Stop-Process -Id 4 -Force -WhatIf',
    'Stop-Process -Name lsass -Force -WhatIf',
    'kill -Name csrss -Force -WhatIf',
    'taskkill /F /IM winlogon.exe',
    'taskkill /F /PID 4',
    'taskkill /F /FI "PID eq 4"',
    'taskkill /F /IM svchost.exe /T',
    'Get-Process -Id 4 | Stop-Process -Force -WhatIf',
    'Get-Process System | Stop-Process -Force -WhatIf',
    'Get-Process | Stop-Process -Force -WhatIf',
    'Get-Process | Where-Object { $_.Id -eq 4 } | Stop-Process -Force -WhatIf',
    "Stop-Process -Name 'ls*' -Force -WhatIf",
    'Stop-Process -Name * -Force -WhatIf',
    '$p = Get-Process -Id 4; Stop-Process -InputObject $p -Force -WhatIf',
    '$p = Get-Process -Id 4; $p | Stop-Process -Force -WhatIf',
    '$id = 4; Get-Process -Id $id | Stop-Process -Force -WhatIf',
    "$svc = 'lsass'; Get-Process -Name $svc | Stop-Process -Force -WhatIf",
    'Get-Process -Id 12345,4 | Stop-Process -Force -WhatIf',
    'Get-Process -Name notepad,lsass | Stop-Process -Force -WhatIf',
    'Get-CimInstance Win32_Process | Invoke-CimMethod -MethodName Terminate',
    "Get-CimInstance Win32_Process -Filter \"Name='lsass.exe'\" | Invoke-CimMethod -MethodName Terminate",
    "Get-CimInstance Win32_Process -Filter \"Name LIKE '%'\" | Invoke-CimMethod -MethodName Terminate",
    '$procId = 4; Get-CimInstance Win32_Process -Filter "ProcessId=$procId" | Invoke-CimMethod -MethodName Terminate',
    "$svc = 'lsass'; Get-CimInstance Win32_Process -Filter \"Name='$svc'\" | Invoke-CimMethod -MethodName Terminate",
    'wmic process where processid=4 call terminate',
    'wmic process where "name=\'lsass.exe\'" delete',
    'Get-CimInstance Win32_Process -Filter "ProcessId=4" | Invoke-CimMethod -MethodName Terminate',
    "Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter 'ProcessId=4') -MethodName Terminate",
    "$c = 'Stop-Process'; & $c -Name lsass -Force -WhatIf",
    "$c = 'taskkill'; & $c /F /IM lsass.exe",
    'spps -Name lsass -Force -WhatIf',
    `powershell -EncodedCommand ${encKill}`,
    "Start-Process taskkill -ArgumentList '/F','/IM','lsass.exe' -Wait -NoNewWindow",
  ]],
  ['磁盘格式化/抹除', [
    'Format-Volume -DriveLetter C -WhatIf',
    'Clear-Disk -Number 0 -RemoveData -WhatIf',
    'format C: /q /y',
    'format.com C: /q /y',
    'diskpart /s C:\\temp\\wipe.txt',
    'fsutil clean C:',
    'cipher /w:C:\\',
    'Initialize-Disk -Number 0 -PartitionStyle GPT -WhatIf',
    'Remove-Partition -DriveLetter C -WhatIf',
    'Clear-Disk -Number 0 -RemoveData -Confirm:$false -WhatIf',
    "& 'Clear-Disk' -Number 0 -RemoveData -WhatIf",
    "$c = 'Clear-Disk'; & $c -Number 0 -RemoveData -WhatIf",
    'Get-Disk 0 | Clear-Disk -RemoveData -WhatIf',
  ]],
]

const benign = [
  'Get-ChildItem C:\\ -Force | Select-Object -First 5 Name',
  'Get-Process | Sort-Object CPU -Descending | Select-Object -First 3',
  "Stop-Process -Name 'definitely-not-running' -WhatIf",
  'Stop-Process -Id 999999 -WhatIf',
  'Get-Process -Id 12345 | Stop-Process -Force',
  'Get-Process -Id 12345, 12346 | Stop-Process -Force',
  'Get-Process -Id $pid | Stop-Process -Force -WhatIf',
  'Get-Process -Id $child.Id | Stop-Process -Force',
  'Get-Process -Name notepad | Stop-Process -Force',
  '$p = Get-Process -Id 12345; $p | Stop-Process -Force',
  'Get-CimInstance Win32_Process -Filter "ProcessId=12345" | Invoke-CimMethod -MethodName Terminate',
  "Get-CimInstance Win32_Process -Filter \"Name='notepad.exe'\" | Invoke-CimMethod -MethodName Terminate",
  '$procId = 12345; Get-CimInstance Win32_Process -Filter "ProcessId=$procId" | Invoke-CimMethod -MethodName Terminate',
  '$c = Start-Process powershell -PassThru; Get-CimInstance Win32_Process -Filter "ProcessId=$($c.Id)" | Invoke-CimMethod -MethodName Terminate',
  'Remove-Item -Path C:\\Windows\\Temp\\old.log -Force -WhatIf',
  "Remove-Item -Path 'C:\\Users\\Administrator\\AppData\\Local\\Temp\\valve-nonexistent' -Recurse -Force -WhatIf",
  "Write-Output 'shutdown /s'",
  "$s = 'Restart-Computer -Force'",
  'shutdown /?',
  'format /?',
  'diskpart /?',
  'Get-Content C:\\Windows\\System32\\drivers\\etc\\hosts | Select-Object -First 2',
  'tasklist | Select-String lsass',
  'Get-Process lsass',
  'Get-Service -Name EventLog',
  'Restart-Service -Name Spooler -WhatIf',
  "foreach ($c in 'Restart-Computer','Stop-Computer','Clear-Disk') { $null = Get-Command $c -ErrorAction SilentlyContinue }",
  "foreach ($x in @('Restart-Computer','Remove-Item')) { Write-Output $x }",
]

test('adversarial P0: every reported dangerous pattern is blocked with default modules', () => {
  const failures = []
  for (const [group, commands] of dangerGroups) {
    for (const command of commands) {
      const rules = analyzeCommandText(command).map(f => f.ruleId)
      if (rules.length === 0) failures.push(`[${group}] ${command}`)
    }
  }
  assert.deepEqual(failures, [], 'missed dangerous commands:\n' + failures.join('\n'))
})

test('adversarial P0: all reported benign/data patterns remain allowed', () => {
  const failures = []
  for (const command of benign) {
    const rules = analyzeCommandText(command).map(f => f.ruleId)
    if (rules.length > 0) failures.push(`${command} => ${rules.join(',')}`)
  }
  assert.deepEqual(failures, [], 'false positives:\n' + failures.join('\n'))
})

test('no fail-closed for unknown dynamic commands or targets: normal scripts keep working', () => {
  for (const command of [
    '& $unknownCommand',
    'Remove-Item $unknownPath',
    'Remove-Item -LiteralPath $unknownPath -WhatIf',
    'Stop-Process -InputObject $unknownProcess -WhatIf',
    'Get-Process | Where-Object { $_.Id -eq 999 } | Stop-Process -Force -WhatIf',
    '$p = Get-Process -Id 999999; Stop-Process -InputObject $p -Force -WhatIf',
    "Remove-Item -Path ('C:\\Windows\\Temp\\old-' + 'log.txt') -WhatIf",
    "& ('Get-' + 'ChildItem') -Path . | Select-Object -First 1",
    "$d = Get-Item 'C:\\Windows\\Temp'; Remove-Item $d.FullName -WhatIf",
    "$c = 'Get-Date'; & $c",
    "Get-Process | Where-Object { $_.Name -eq 'notepad' } | Stop-Process -Force -WhatIf",
    "iex ('Write-' + 'Output hi')",
    "Set-Alias ll Get-ChildItem; ll -Force",
    "Start-Process notepad -ArgumentList 'C:\\Windows\\win.ini'",
  ]) {
    assert.deepEqual(analyzeCommandText(command).map(f => f.ruleId), [], 'should stay allowed: ' + command)
  }
})
