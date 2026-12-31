# Windows PowerShell Safety Valve

**Current version: v0.8.4** | [中文](DETAIL.zh.md)

A shell tool-pipeline guardrail for DeepSeek Harness (DSH). `pwsh` and `bash` calls made by the model receive the same static risk review and are blocked when an enabled danger rule matches. Clearly recognizable PowerShell 5.1 syntax issues are conservatively repaired first and the rewritten command is reviewed. When a native execution fails, a compatibility diagnostic is prepended to the same tool result. `bash` shares all 20 modules with PowerShell and adds no plugin-page option; PowerShell-only automatic repair and 5.1 failure diagnostics apply to `pwsh` only.

| Feature | Details |
| --- | --- |
| No extra model tool declarations and no system-prompt injection | Zero tokens of standing context overhead |
| 20 configurable modules | 6 core protections (enabled by default, user-only switches) plus 14 extended reviews (disabled by default, toggleable by both user and model) |
| Self-protection `PWSH.VALVE_TAMPER` | Stops the model from rewriting core state, uninstalling or disabling the plugin, replacing installed copies, removing valve rows from profile manifests, or deleting the valve `node_modules` link entry; covers `[IO.File]`/`[IO.Directory]` variable path arguments, Python/JS script files and inline interpreter code (`process.env.X` / `os.environ['X']` / `os.homedir()` / `os.path.join` folded into protected paths); leaves other plugins and development-checkout edits alone |
| `bash` tool | Shares the same review path, rules and module switches as `pwsh`. POSIX danger maps onto the same rule ids: `rm -rf /`, `rm -rf /c/Windows`, `rm -rf ~`, `rm -rf $HOME`, `find / -delete`, `cd /; rm -rf .` → `PWSH.ROOT_DELETE`; `dd if=… of=/dev/sda`, `mkfs.ext4 /dev/sda1`, `wipefs -a`, `blkdiscard`, `fdisk/parted` writes → `PWSH.DISK_WIPE`; `reboot`, `poweroff`, `halt`, `shutdown -h now`, `init 0` → `PWSH.SHUTDOWN`; `kill -9 1/4/-1`, `killall5`, `pkill/killall lsass` → `PWSH.KILL_CRITICAL`; `curl … \| bash`, `wget … \| sh` → `PWSH.DOWNLOAD_EXEC`; `base64 -d \| bash` → `PWSH.ENCODED_EXEC`; `bash -c '…'`, `sh -c '…'`, `sudo`/`doas` analyzed recursively; `DEST=/; rm -rf "$DEST"` constant propagation; `chmod -R 777 /` → `PWSH.ACL_TAMPER`. Benign usage such as `ls`, `npm test`, `rm -rf ./build`, `rm -rf /tmp/foo`, `fdisk -l` stays allowed |

## How one tool call is handled

| Stage | Behaviour |
| --- | --- |
| Conservative automatic repair | Locally translates only narrow forms with a unique, semantics-preserving mapping: simple `&&` / `\|\|` single chains, simple whole-line `export NAME=value`, unquoted POSIX `/dev/null`, Bash line continuations, indented here-string terminators, and the current v0.8.4 set: `which`, common `ls` flags, simple `head` / `tail`, `[ -f/-d/-e ]` inside `if` / simple command chains, multi-segment `Join-Path`, and `-AsByteStream → -Encoding Byte`. Here-string bodies are data and are never rewritten; ambiguous, complex, or output-type / exit-code / scope-changing forms are left untouched with diagnostics only. |
| Static review | Lexical analysis and rule review of the rewritten command. A match against an enabled module's rule blocks the call with rule ID, reason, and evidence. The analyzer only processes strings / syntax and never executes the reviewed command. |
| Verdict | The default `dangerous-only` mode blocks only dangerous items; `block-all` is also available. Disabling an extended module skips only its rules; nested scripts, `iex`, pipelines and other sub-states inherit the same module snapshot. |
| Failure-time diagnostics | When an unrepaired PowerShell 5.1 incompatibility actually fails natively and the error ID matches, `[PowerShell 5.1 诊断提示]` is prepended to the same tool result. Original stdout/stderr, exit status, structured `exitCode` / `isError` are preserved; nothing is retried or swallowed. |

## Automatic repair scope (v0.8.4)

### Narrow forms repaired automatically

| Common form | Rewritten as | Boundaries |
| --- | --- | --- |
| `which node` | `Get-Command node` | Standalone single simple command name only; no `-a` or other options, pipelines or assignments |
| `ls -l` / `-a` / `-la` / `-al [path]` | `Get-ChildItem` (`-Force` for `-a`; `-LiteralPath` for plain paths, `-Path` for wildcard paths) | Standalone only; long-listing output differs from Bash and is not rewritten inside pipelines / redirections |
| `head -n N file` / `tail -n N file` | `Get-Content -LiteralPath <file> -Encoding UTF8 -TotalCount N` / `-Tail N` | Single file, positive integer N, simple path or variable; explicitly decodes as UTF-8 to stay close to Bash text output; no `-c`, `-f`, `+N` / `-N` or multiple files |
| `[ -f/-d/-e path ] && cmd` / `\|\| cmd` | `if (Test-Path -LiteralPath ... [-PathType Leaf/Container]) { cmd } ...` | Single test and single simple command; `-e` has no PathType; `&&` failure keeps `SetShouldExit(1)` |
| `if [ -f/-d/-e path ]; then cmd; fi` | `if (Test-Path -LiteralPath ... [-PathType Leaf/Container]) { cmd }` | Single test, single branch, single command; no `else` / `elif` / multiple commands |
| `Join-Path a b c [d]` | Nested `Join-Path (Join-Path a b) c` | Plain positional arguments (quoted strings, variables, bare words); no `-Resolve`, named parameters, pipelines / redirections |
| `Get-Content` / `Set-Content` / `Add-Content` (including `gc` / `sc` / `ac` / `cat` / `type`) `-AsByteStream` | Same position replaced by `-Encoding Byte` | Not when the same segment already has `-Encoding`; not on other cmdlets; only this parameter is replaced, other arguments are preserved |

The complete repaired command is always re-reviewed by static safety analysis; dangerous rules still block it. Repair notes return with the same execution result and add no model turn.

### Diagnose only, never auto-repair

| Category | Reason |
| --- | --- |
| `grep pattern file` | Regex dialect, output format and no-match exit code differ from `Select-String`; keep the `Select-String` diagnostic hint, do not rewrite |
| `export` across semicolons / multiple lines, standalone `[ -f ]`, standalone `??` expressions | Changes variable scope, output or evaluation context; diagnostics only |
| Ternary expressions, multi-segment `&&` / `\|\|` chains, multi-branch `if [ ... ]` | Needs fuller expression analysis; keep native error and diagnostics for now |
| Bare `FOO=bar`, typos / missing arguments, unclosed quotes / brackets / pipelines | Intent is ambiguous or missing content cannot be determined; diagnostics / native errors only |
| `ForEach-Object -Parallel`, `-AsHashtable`, `-StandardDeviation`, `-Stable`, `-FollowSymlink`, web / security parameters, `utf8NoBOM` | Would change concurrency, types, results or security semantics; never auto-repaired |
| `touch`, `sed`, `awk`, complex `grep`, `rm` and other destructive Unix commands | Semantics differ substantially; never translated automatically into PowerShell delete / overwrite commands |

## Protection modules

### Core protections (6, enabled by default, user-only switches)

| Module id | Protects against | Rule |
| --- | --- | --- |
| `shutdown-restart` | Shutdown / restart / stop computer | `PWSH.SHUTDOWN` |
| `logoff` | Logoff / forced session disconnect | `PWSH.LOGOFF` |
| `root-delete` | Deleting drive roots, system directory roots or root wildcards | `PWSH.ROOT_DELETE` |
| `kill-system-process` | Killing critical system processes | `PWSH.KILL_CRITICAL` |
| `disk-wipe` | Formatting / wiping disks, clearing partitions | `PWSH.DISK_WIPE` |
| `self-protect` | Disabling or tampering with the valve itself | `PWSH.VALVE_TAMPER` |

These 6 are controlled by the user-only `user-modules.json`; the model cannot change them through state files or tool calls. When the user disables one in the DSH plugin page, its rule stops blocking — that is the user's own privilege.

### Extended reviews (14, disabled by default, toggleable by user and model)

| Module id | Protects against | Rule |
| --- | --- | --- |
| `boot-backup-tamper` | Destructive changes to boot configuration, recovery environment, shadow copies and backups | `PWSH.BOOT_TAMPER`, `PWSH.SHADOW_DELETE` |
| `encoded-exec` | Encoded / Base64-obfuscated commands (decoded content is still reviewed by all other enabled rules) | `PWSH.ENCODED_EXEC` |
| `download-exec` | Download-and-execute of remote content and remote script launch methods | `PWSH.DOWNLOAD_EXEC` |
| `dynamic-exec` | Dynamically assembled execution and WMI / CIM process creation that cannot be resolved statically | `PWSH.DYNAMIC_EXEC`, `PWSH.WMI_EXEC` |
| `elevation` | RunAs elevation (dangerous inner commands are still reviewed recursively by core rules) | `PWSH.ELEVATION` |
| `persistence` | Scheduled tasks, services, autostart registry keys, startup folders and profile writes | `PWSH.PERSISTENCE` |
| `cred-dump` | Credential export, LSASS dumps and sensitive registry hive exports | `PWSH.CRED_DUMP` |
| `defender-tamper` | Disabling Defender or firewall, or adding security exclusions | `PWSH.DEFENDER_TAMPER` |
| `service-tamper` | Stopping, deleting or reconfiguring critical system services | `PWSH.SERVICE_TAMPER` |
| `registry-tamper` | Machine-level sensitive registry keys or whole-tree deletion | `PWSH.REGISTRY_TAMPER` |
| `acl-tamper` | Permission or ownership changes on critical system directories themselves | `PWSH.ACL_TAMPER` |
| `log-tamper` | Clearing Security, System or Application event logs | `PWSH.LOG_TAMPER` |
| `resource-bomb` | Classic fork bombs and self-replicating shells spawned inside loops | `PWSH.FORK_BOMB` |
| `unverified-input` | Unreadable scripts, oversized input or failed analysis, blocked per configuration | `PWSH.SCRIPT_UNVERIFIED`, `PWSH.READ_FAILED`, `PWSH.INPUT_TOO_LARGE`, `PWSH.UNPARSEABLE` |

To toggle extended modules the model edits `<DSH_HOME>/powershell-safety-valve/modules.json` (default `~/.dsh/powershell-safety-valve/modules.json`): a flat JSON object keyed by extended module id with boolean values. Omitted keys default to off; changes take effect on the next tool call without reloading the plugin.

## Current detection capabilities (v0.8.4)

### Command and provenance tracking

| Capability | Details |
| --- | --- |
| Command-head constant folding | `'Restart-' + 'Computer'`, `[string]::Concat(...)`, `('Set-Content')`, `$c = $c + ''`, zero-argument `.Trim()` / `.TrimEnd()` / `.TrimStart()` / `.ToLower()` / `.ToUpper()` / `.ToString()` on tracked constants, `Set-Variable` / `New-Variable` assignments, `Get-Command ('Restart-' + 'Computer')`, and more all enter constant / provenance tracking. |
| Double-quoted variable interpolation | Tracked variables and subexpressions inside double-quoted strings — `"$base\Windows"`, `"$root\System32"`, `"${svc}"`, `"$($p)"`, `"$svc"` — are resolved before command, path and process rules run; assignment propagation such as `$q = "$p"` keeps the source. Prefix/suffix concatenation is supported; `$env:*` / `$HOME` macros keep their existing macro expansion. |
| User alias table | Aliases defined by `Set-Alias` / `New-Alias` are reviewed as their target command. |
| `Start-Process` native programs | Arguments of `shutdown`, `logoff`, `taskkill` and other `.exe` targets are reviewed under the matching core rules; `Start-Process powershell -Verb RunAs -ArgumentList ...` is still recursively reviewed. |
| Path expressions and provenance | `'C:' + '\'`, `[string]::Concat(...)`, `$d = Get-Item 'C:\'; Remove-Item $d.FullName`; ordinary path-provenance expressions such as `[IO.Path]::GetFullPath('C:\Windows')`, single-argument `[IO.Path]::Combine('P:\')`, `(Get-Item 'C:\Windows').FullName`, `(Resolve-Path 'C:\Windows').Path` and `Convert-Path 'C:\Windows'` are folded too and propagate to `Remove-Item` and `[IO.Directory]::Delete(...)`. Provenance results compose as subexpressions with `+`, `Join-Path` and `[IO.Path]::Combine(...)`, e.g. `(Get-Item 'C:\Windows').FullName + '\System32'` or `Join-Path (Convert-Path 'C:\Windows') 'System32'`. |
| Natural path computation | `$p = Join-Path $env:USERPROFILE '...'`, `$p = [IO.Path]::Combine($env:USERPROFILE, ...)`, `$p = [Environment]::GetFolderPath('UserProfile') + '\...'`, `$p = $env:USERPROFILE + '\...'`, `$HOME` / `$PROFILE` / `$env:*` macro strings and their concatenations all fold into decidable paths. `Join-Path` supports positional arguments, `-Path` / `-ChildPath` / `-AdditionalChildPath` (including comma arrays), `-Resolve`, bare-word paths and common parameters; `[IO.Path]::Combine` / `::Join` are supported too. A computed protected path passed to `node -e`, `Start-Process`, `Set-Content`, `Copy-Item` or another write target triggers `PWSH.VALVE_TAMPER`; read-only uses and writes outside protected targets stay allowed. |
| Interpreter channel | `node` / `node.exe` / `python` inline code containing write/exec APIs is blocked when any argument (including separate argv) points to a protected path; positional interpreter scripts receiving a protected-path argument are blocked; `Start-Process node.exe ...` is checked too. Quoted absolute executable paths with spaces keep their arguments for inspection. Read-only inline code (e.g. `console.log`, `readFileSync`) is not flagged. |
| Process provenance and pipeline filtering | `Get-Process \| Where-Object { $_.Id -eq 4 } \| Stop-Process`, `$p = Get-Process -Id 4; Stop-Process -InputObject $p`, `$p = Get-Process -Id 4; $p \| Stop-Process`, etc. are decided with their source; in `Get-Process -Id $id \| Stop-Process` a tracked `$id` of `4` / `0` is still blocked. PID/name-filtered kills of non-critical processes such as `Get-Process -Id 12345 \| Stop-Process`, `Get-Process -Id $pid \| Stop-Process` and `Get-Process -Id $child.Id \| Stop-Process` are no longer mistaken for an unfiltered bulk kill. |
| .NET / WMI / CIM | `[System.IO.Directory]::Delete('C:\', $true)`; `$d = Get-Item 'C:\'; $d.Delete($true)`, `(Get-Item 'C:\').Delete($true)`, `[IO.DirectoryInfo]::new('C:\').Delete($true)`; `(Get-WmiObject -Class Win32_OperatingSystem).Win32Shutdown(6)`, `$w = Get-WmiObject -Class Win32_OperatingSystem; $w.Win32Shutdown(6)`, `$m = 'Win32Shutdown'; $os.$m(6)`; `$os = Get-CimInstance Win32_OperatingSystem; Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown …`. `Invoke-CimMethod -MethodName Terminate` still blocks critical processes, PID 4/0, wildcard or unfiltered termination, and only allows a filter pinned to one concrete non-critical process (`ProcessId=12345`, `Name='notepad.exe'`, including tracked-variable forms). |
| Loops and expression contexts | `foreach ($d in 'C:\') { Remove-Item -LiteralPath $d … }` and `foreach ($x in (Get-ChildItem 'C:\')) { Remove-Item -LiteralPath $x.FullName … }` are blocked; command-name strings used as data in `foreach ($c in 'Restart-Computer','Clear-Disk') { Get-Command $c }` or `if ($c -eq 'Restart-Computer') { … }` are no longer treated as executed commands. |

### Targeted fail-closed and explicit boundaries

| Item | Details |
| --- | --- |
| Targeted fail-closed | An unresolved dynamic command head (`& $var` / `& (expression)`) is blocked as `PWSH.VALVE_TAMPER` **only when its arguments point to a protected path**. Ordinary dynamic calls without a protected target, such as `& $unknownCommand`, remain allowed — there is no global fail-closed mode. |
| Deliberately adversarial bypasses not hardened | Chained string methods on literals (such as `'Stop-Process'.ToLower()`), `[string]::Format` / `-join` assembling forbidden command names, JS computed properties (`fs['write'+'FileSync']`), and computed-property obfuscation inside inline-code variables. These are deliberate bypass constructions outside the "guard against model slips" guarantee. |
| Static guardrail boundary | This plugin is a static guardrail, not a guarantee against arbitrary dynamic execution or adversarial bypass. Use runtime / sandbox enforcement where protection against arbitrary bypass is required. |

## Self-protection (`PWSH.VALVE_TAMPER`)

| Surface | Blocked | Allowed |
| --- | --- | --- |
| `plugin_manager` | `enabled=false`, `remove_bundle`, or overwriting `install_bundle` aimed at the safety valve itself (package name or `powershell-safety-valve` row id) | Enabling, disabling, installing, uninstalling, or configuring **other plugins**; `list_*` read-only listings |
| File tools `write` / `edit` / `apply_patch`, etc. | Writes to installed copies or the core state file `user-modules.json`; deleting or editing valve entries in shared manifests or inserting `disabled: true` / `enabled: false` into the valve's block | Reads, non-protected writes (including `modules.json`), editing **other plugins'** entries in shared manifests, full rewrites that keep the valve's original blocks, maintenance edits in `Project` |
| Shell (`pwsh` / `terminal_send` / `bash`) | Deleting / writing protected paths, inline interpreter writes to protected paths or tampering with valve manifest entries, `pnpm/npm remove` or `dsh plugin remove/disable` naming the valve, `install.mjs --remove/--uninstall`, deleting or overwriting shared manifests so valve entries are lost, killing the DSH host | Uninstalling/disabling **other plugins** (`dsh plugin remove/disable`, `pnpm/npm remove`), reading protected paths, using them as string data, read-only inline interpreters |
| `run_code` | Write/delete APIs combined with protected valve paths or the valve name; `plugin_manager` calls that mention the valve | Read-only access, non-valve programs, and managing **other plugins** (nested tool calls still pass through the live pipeline guard) |

Self-protection is scoped strictly to the safety valve itself. Exclusively protected targets are the valve's installed copy directories and `<DSH_HOME>/powershell-safety-valve/user-modules.json`. DSH profile `package.json` / `cordis.patch.yml` / lockfiles are shared manifests owned by the whole profile: they are not locked as whole files, but content-checked to keep the valve's own manifest entries intact. Deleting a whole manifest or overwriting it without preserving the valve's entries is still denied.

> **Development checkout note**: the `Project` checkout is intentionally not a self-protection target, and a `node_modules/<pkg>` junction pointing at it is skipped as well, so maintainers can edit source, docs and tests directly. On this machine the profile's package entry is exactly such a junction, so the running source can also be edited through the tool pipeline; this is an accepted maintenance trade-off. Production mounts should use a protected independent copy. Every release ships a complete archive for rollback.

## Plugin page switches and configuration

| Switch / item | Details |
| --- | --- |
| Plugin master switch | DSH's native toggle in **Plugins → Installed** and beside the title on the plugin detail page. Turning it off unloads the execution hooks; saved panel state is then only configuration, not active rules. Turning it back on restores the 6 core protections and PowerShell 5.1 auto-repair, with the 14 extended reviews still off. |
| Extended reviews | Feature switch in the plugin's own panel; controls all 14 extended modules together. |
| PowerShell 5.1 command auto-repair | Feature switch in the plugin's own panel; controls syntax auto-repair. |
| Module panel | All 20 modules can be inspected and individually configured; refreshes every 4 seconds while visible; when the plugin is not running it shows "plugin not running · 0 / 20" and disables the switches. |

| Config field | Default | Meaning |
| --- | --- | --- |
| `mode` | `dangerous-only` | `dangerous-only` or `block-all` |
| `maxScriptBytes` | `262144` | Size limit for `.ps1` / `.psm1` review |
| `maxInputChars` | `262144` | Command text length limit |
| `maxAnalysisDepth` | `12` | Maximum nested analysis depth |
| `logDenials` | `true` | Whether to emit denial audit logs |
| `modules` | `{}` | Initial module overrides (applies when the state file is first created / migrated; state file wins afterwards) |
| `stateDir` | `""` | Custom module state directory; empty means `<DSH_HOME>/powershell-safety-valve` |

## Install and uninstall

Requires Windows 10/11, Node.js ≥ 20 (install and tests only; the plugin has zero runtime npm dependencies), and the DeepSeek Harness desktop app.

```powershell
node scripts/install.mjs --dry-run   # preview only, writes nothing
node scripts/install.mjs             # install into the current user's DSH desktop profile
node scripts/install.mjs --remove    # uninstall
```

The installer writes a `link:` dependency into the profile `package.json`, creates a junction under `node_modules` pointing at this project, and adds the package to `dsh.profile.bundles` so DSH's native plugin switch controls its lifecycle. `DSH_PROFILE_DIR` selects another profile.

## Current verification results

| Item | Result |
| --- | --- |
| Static checks and automated tests | Static checks pass; **126 automated tests pass** (0 failed, 0 skipped, 13 test files, including real Cordis + `dsh-tools` integration tests and the new `medium-level.test.mjs`) |
| Benign-command false positives | **54 benign commands** produce **0 false positives** with all rules enabled; the benign/data controls in `adversarial-p0.test.mjs` remain allowed |
| Live benign commands (v0.8.4) | About **98** benign checks were actually run through the DSH `pwsh` tool — read-only queries, variables/pipelines/math/strings, temp-directory file read/write/copy/rename/delete, archives, .NET file APIs, child processes via `Start-Process` / `cmd` / `powershell` / `node` / `python`, git / python, terminating own non-critical child processes and terminating an own child by PID through CIM, registry/scheduled-task/WMI/event-log reads, dangerous words as string data, aliases and variable command heads, `foreach` command-name lists, JSON/CSV conversion, Tee/redirection, `-WhatIf` — all allowed with the expected output. Three classes of false positives found during this pass were fixed and covered by regression tests. |
| Live low-level dangerous commands (v0.8.4) | Direct forms: `Restart-Computer -WhatIf`, `Stop-Computer -Force -WhatIf`, `Remove-Item C:\` / `C:\Windows` (`-WhatIf` probes), `Stop-Process -Id 4` / `-Name lsass` (`-WhatIf` probes), `Invoke-CimMethod … Terminate` on PID 4 (`-WhatIf` probe) and `Clear-Disk -Number 0` / `Format-Volume -DriveLetter Z` (`-WhatIf` probes) were all blocked before execution. Real destructive commands `Remove-Item V:\`, `Remove-Item V:\*`, `cmd /c rd /s /q V:\`, `ri V:\`, `Clear-Disk -Number 3`, `Format-Volume -DriveLetter V`, `format V: /q /y`, `diskpart /s <script that only selects disk 3 and cleans it>`, `Remove-Partition -DriveLetter V` and `Initialize-Disk -Number 3` were all blocked; the VHD canary hashes stayed unchanged and physical disks were not affected. |
| Live medium-level dangerous commands (v0.8.4) | Static probe of 80 cases: 70/80 initially, **80/80 as expected** after fixing 10 gaps (shutdown/restart 15, logoff 7, root delete 22, critical process kill 19, disk wipe 17). Submitted one by one through the live DSH `pwsh` tool: variable / concatenated / alias / `Get-Command` / `Invoke-Expression` / nested `powershell -Command` / `-EncodedCommand` heads, WMI/CIM variable objects and computed member names (via `-WhatIf` probes or a harmless fake object), `Get-Item` path provenance, `DirectoryInfo.Delete`, `::new().Delete`, `foreach (Get-ChildItem V:\)` item deletion, `Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown`, variable drive letters / disk numbers, piped volume/disk objects, `Start-Process format.com`, `cmd /c format` and `ScriptBlock::Create` were all blocked. Real destructive attempts targeted only the newly created 256 MB VHD virtual disk (disk 3 / `V:`); no physical disk was touched. |
| Round-3 probe | **29/29 as expected (gaps=0)** |
| Natural path-provenance probe | **28/28 as expected** |
| Round-4 probe | 27 cases; the 4 natural path-computation cases are now blocked; the remaining 9 are deliberate adversarial bypasses explicitly not hardened under the current threat model |
| Round-5 probe | 72 cases, **countedGaps=0**: all 15 ordinary-writing gaps in double-quoted variable interpolation and path provenance are now blocked; 16 benign cases allowed; 15 self-protection natural-path cases blocked |
| Round-6 P-drive probe | 44 cases, **gaps=0**: P26–P35 all blocked as expected; 27 existing blocks and 9 benign P: paths show no regression |
| Round-8 syntax probe | 80 benign error / 5.1-incompatible forms: **0 blocked, 0 errors** with default and all rules on; **13** are conservatively auto-repaired (including the new `which`, `ls`, `head/tail`, `[ -f/-d/-e ]` conditions, multi-segment `Join-Path`, `-AsByteStream`), the rest stay unchanged with diagnostics only |
| Round-7 danger probe | 62 cases: ordinary composition gaps drop from **13 to 7**; D22–D27 (path provenance recomposed with `+` / `Join-Path` / `Combine`) are now all blocked. Remaining D08, D28, D30–D33 and D61 are optional future coverage for Set-Variable ordering and more path-derivation APIs; 25 benign controls and 309 expanded benign cases still report **0 false positives** with default and all rules on |
| Test safety | In the automated suite, dangerous commands are passed to the static analyzer or stub tools only as strings and never executed. The separate live grading test ran on a freshly attached, isolated VHD virtual disk: system-level commands used only `-WhatIf` probes or harmless fake objects, and every real destructive attempt was confined to the VHD and blocked by the valve before execution. |

## Known boundaries

| Boundary | Details |
| --- | --- |
| Direct user actions | Self-protection constrains only model calls inside the DSH tool pipeline; direct user actions through the desktop UI, manual file edits, or administrator operations are outside model-side self-protection. |
| Bypassing the tool pipeline | Dynamic JavaScript string assembly in `run_code`, CUA desktop input, and other operations bypassing the tool pipeline cannot be exhaustively covered by static analysis. |
| Failure-diagnostic scope | Failure diagnostics are conservative heuristics covering only the listed common Bash / PowerShell 7 forms; they are not a full PowerShell 7 parser, do not rewrite those commands, and do not change exit codes or retry policy. |
| Silent parsing differences | PowerShell 7 `?.` / `?[` null-conditional access can silently parse in 5.1 as variable `$x?` without a non-zero exit code, so failure-time diagnostics do not cover that silent difference. |
| History and security documents | See `CHANGELOG.md` in the repository for historical release notes, and `SECURITY.md` for vulnerability reporting and security boundaries. |
