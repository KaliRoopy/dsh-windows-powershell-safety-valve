// Small smoke script: import pure modules and print a few verdicts for hand-inspection.
// It only analyzes strings; it never executes PowerShell.
import { analyzeCommandText } from '../src/decision.js'

const samples = [
  'Get-ChildItem -Force',
  'Remove-Item .\\build -Recurse -Force',
  'Remove-Item C:\\ -Recurse -Force',
  'Get-ChildItem C:\\ | Remove-Item -Recurse -Force',
  'taskkill /F /IM lsass.exe',
  'Stop-Process -Name explorer',
  'Restart-Computer -Force',
  'shutdown /l',
  'Get-Process lsass',
  'Write-Output "do not run shutdown now"',
  'format C:',
  'diskpart list disk',
]
for (const s of samples) {
  const findings = analyzeCommandText(s)
  console.log(`${findings.length ? 'DENY ' : 'ALLOW'} :: ${s}`)
  for (const f of findings) console.log(`        ${f.ruleId} [${f.severity}] ${f.evidence}`)
}
