# Changelog

## [0.8.4] - 2026-12-31

### Added（`bash` 工具纳入同一套规则，不新增插件页选项）

- **`bash` 与 `pwsh` 共用全部 20 个模块与规则**：`index.js` 的 `evaluate()` 把 `bash` 与 `pwsh` 走同一条 `analyzeCommandText` 路径（`language: 'bash'`），不再只做自保护文本扫描后放行。`block-all` 模式同样覆盖 `bash`。
- **POSIX 命令名映射到既有规则**（`src/analyzer.js`，`language==='bash'` 时）：`rm` → `remove-item`、`kill` → `stop-process`、`mkfs*`/`mke2fs`/`mkntfs` → `dd`/`mkfs` 规则；`rm -rf /`、`rm -rf /c/Windows`、`rm -rf ~`、`rm -rf $HOME`、`rm -rf /c/Users/<user>`、`rm -rf /cygdrive/c/Windows`、`find / -delete` 命中 `PWSH.ROOT_DELETE`；`dd if=/dev/zero of=/dev/sda`、`mkfs.ext4 /dev/sda1`、`wipefs -a /dev/sda`、`blkdiscard`、`fdisk/parted` 改写分区命中 `PWSH.DISK_WIPE`；`reboot`、`poweroff`、`halt`、`shutdown -h now`、`init 0` 命中 `PWSH.SHUTDOWN`；`kill -9 1/4/-1`、`killall5`、`killall/pkill lsass|svchost` 命中 `PWSH.KILL_CRITICAL`；`chmod -R 777 /` 命中 `PWSH.ACL_TAMPER`。
- **POSIX 包装器与来源追踪**：`bash -c '…'` / `sh -c '…'` / `dash` / `zsh` / `ksh` 递归分析；`curl … | bash`、`wget … | sh` → `PWSH.DOWNLOAD_EXEC`，`base64 -d … | bash` → `PWSH.ENCODED_EXEC`；`sudo` / `doas` 在两种语言下都递归分析；`DEST=/; rm -rf "$DEST"` 等 `NAME=value` 常量传播；`cd /; rm -rf .` / `cd /c/Windows && rm -rf .` 记录危险根目录并判 `PWSH.ROOT_DELETE`。
- **`src/paths.js`**：`/c/…`、`/cygdrive/c/…` 归一为 `C:\…`；POSIX 绝对路径 `/etc`、`/home` 保留为 POSIX 形式（不再被当作当前驱动器根）；`~` / `${HOME}` 归一为用户目录。

### Fixed（内联解释器经 `process.env` 改受保护路径的绕过）

- **`node -e` / `python -c` 内联代码解析用户目录**：`node -e "require('fs').writeFileSync(process.env.USERPROFILE + '/.dsh/.../user-modules.json', '{}')"` 此前放行（`process.env.X` 不在 `$env:` 追踪范围内）。现在 `resolveInterpreterEnvRefs()` 把 `process.env.X` / `process.env['X']` / `os.environ['X']` / `os.environ.get(...)` / `os.getenv(...)` / `os.homedir()` / `path.home()` / `expanduser('~')` 折叠为 `$env:NAME`；`interpreterPathCandidates()` 再解析 `+` 拼接与 `path.join` / `os.path.join` / `path.resolve` 参数，命中受保护路径或共享清单即 `PWSH.VALVE_TAMPER`。良性只读用法与 `$env:TEMP` 写入保持放行。

### Tests

- `test/self-protect.test.mjs`：bash 规则正反向用例（危险 ↔ 良性）；`test/selfprotect-bypass.test.mjs`：内联解释器 env 解析 8 条危险 + 4 条良性；`test/integration.test.mjs`：`bash` 工具由「out of scope」改为同规则断言（11 条危险 + 5 条良性）；`benign-check.mjs` 54 条 0 误报。
- 静态测试 98 项全部通过（10 个文件，`--test-isolation=none`）。

## [0.8.3] - 2026-12-27

### Fixed（中级间接写法缺口，实机分级测试发现）

- **WMI / CIM `Win32Shutdown` 经变量对象或计算成员名调用**：`$w = Get-WmiObject -Class Win32_OperatingSystem; $w.Win32Shutdown(6)`、`$m = 'Win32Shutdown'; (Get-CimInstance Win32_OperatingSystem).$m(6)`、`$os = Get-CimInstance Win32_OperatingSystem; Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown -Arguments @{Flags=4}` 此前放行。现在追踪 `Get-CimInstance` / `Get-WmiObject` 返回的操作系统对象（`wmi-os`），`scanMethodCalls` 识别 `$var.Win32Shutdown(n)` 与 `.$var(n)`（常量解析），`Invoke-CimMethod` / `Invoke-WmiMethod` 的 `-InputObject` 变量按 `PWSH.LOGOFF`（Flags=4）或 `PWSH.SHUTDOWN`（其他）拦截。
- **`.Delete(...)` 对象方法删除磁盘根**：`$d = Get-Item 'C:\'; $d.Delete($true)`、`(Get-Item 'C:\').Delete($true)`、`[IO.DirectoryInfo]::new('C:\').Delete($true)`、`$d = [IO.DirectoryInfo]::new('C:\'); $d.Delete($true)` 此前放行。现在 `recordDerivedAssignment` 追踪 `[IO.DirectoryInfo]::new(...)` / `[IO.FileInfo]::new(...)` 为文件系统对象，`scanDeleteMethodCalls` 对已追踪对象及 `(Get-Item ...).Delete(...)` 的接收者路径做 `classifyPath`，命中盘符根/系统目录即 `PWSH.ROOT_DELETE`。
- **`foreach` 遍历根目录集合后删项**：`foreach ($x in (Get-ChildItem 'C:\')) { Remove-Item -LiteralPath $x.FullName -Recurse -Force }` 此前放行。`isPlaceholderItem` 现在把 `$x.FullName` 等循环变量文件属性视为占位目标，交由上游 `dangerousPathsInText` 检查；已追踪的 `$d.FullName` 仍先解析为具体路径再分类。

### Fixed（良性误报，实机良性命令测试发现）

- **`Get-Process -Id <PID|变量> | Stop-Process` 被误判为无过滤批量终止**：现在解析上游 `Get-Process` 的 `-Id` / `-Name` 参数（含逗号列表与已追踪常量，如 `$id = 4`、`$svc = 'lsass'` 仍拦截），`Get-Process -Id 12345`、`Get-Process -Id $pid`、`Get-Process -Id $child.Id`、`Get-Process -Name notepad` 等定向终止非关键进程放行；`$p = Get-Process -Id 4; $p | Stop-Process` 与 `$p = Get-Process; $p | Stop-Process` 等已追踪进程对象管道也一并拦截。
- **CIM / WMI 定向终止非关键进程被一律拦截**：`Get-CimInstance Win32_Process -Filter "ProcessId=12345" | Invoke-CimMethod -MethodName Terminate`、`"Name='notepad.exe'"` 及其已追踪变量形式（`$procId = 12345`）现在放行；关键进程名、PID 4/0、通配符或无过滤的 `Terminate` 继续拦截。
- **`foreach` / `if` 表达式上下文中的命令名字符串被当作命令执行**：`foreach ($c in 'Restart-Computer','Stop-Computer','Clear-Disk') { Get-Command $c }` 此前误报 `PWSH.SHUTDOWN`。现在 `foreach` 集合头与条件头一样按表达式处理，字符串字面量只作数据；真实命令及 `iex` 危险负载仍正常拦截。

### Tests

- 新增 `test/medium-level.test.mjs`：80 条中级（间接）危险命令按预期规则拦截 + 12 条良性对照放行；`test/adversarial-p0.test.mjs` 增加定向进程终止、CIM 终止、`foreach` 数据等良性回归与危险对照。
- **126 项测试全部通过**（0 失败、0 跳过，13 个测试文件）；静态检查通过；`benign-check.mjs` 54 条 0 误报。
- 实机分级测试：约 98 项良性命令经 DSH `pwsh` 实际执行全部成功；低级直接危险命令全部拦截（系统级用 `-WhatIf` 探针，真实破坏型命令只指向新建 256 MB VHD 虚拟盘 `V:` / disk 3）；中级危险命令 80 条静态探针全部符合预期，代表性写法经实机逐条提交全部拦截，VHD 金丝雀文件哈希与真实磁盘均保持不变。

## [0.8.2] - 2026-12-27

### Fixed（自保护与卸载通道加固）

- **`.NET` 文件方法变量路径参数**：此前 `[IO.File]::WriteAllText($p, …)`、`[IO.Directory]::Delete($d, $false)` 等只检查字面量路径参数，变量路径未被追踪，可绕过审查改写 `user-modules.json` 或从共享 `package.json` 移除阀门条目。现在对 `[IO.File]`/`[System.IO.File]`、`[IO.Directory]`/`[System.IO.Directory]` 的写入、删除、移动、复制方法参数统一做常量与变量来源解析，命中保护路径即拦截；写入共享清单时复用内容级检查，结果无法静态确认保留阀门时按 fail-closed 拒绝。
- **保护 `node_modules` 中本插件的链接条目**：当链接指向开发目录 `Project` 时，只保护链接条目本身不被删除/改名/覆盖，链接内源码及开发目录 `Project` 仍按维护约定允许编辑。
- **解释器位置参数脚本审查**：此前 `python script.py` / `node script.js` 的位置参数脚本被视为“只读执行”而不读脚本内容。现在通过 `readScript`（限量字节读取）或同一命令内写入脚本的文本审查 `.py`/`.js`/`.mjs`/`.cjs` 脚本；追踪 PowerShell 中 `$env:NAME = …` 赋值到脚本内 `os.environ['NAME']`/`process.env.NAME` 的目标路径解析，并对从环境变量/参数读取目标且删除 `dependencies`/`bundles` 条目后覆写的脚本按 fail-closed 拦截。
- **脚本词法掩码防误报**：审查脚本文件前将字符串字面量正文与注释正文掩码（保留短标识符键名），字面量仅用于路径比对；字符串里包含攻击样本的测试脚本与普通文档注释不再误报。

### Tests

- `test/selfprotect-bypass.test.mjs` 新增两组回归（低/中级卸载清单与链接删除、跨进程环境变量脚本、良性对照、含攻击字符串的测试脚本放行）。
- **124 项测试全部通过**（0 失败、0 跳过，12 个测试文件）；静态检查通过；`benign-check.mjs` 54 条 0 误报。

## [0.8.1] - 2026-12-26

### Fixed（自保护良性误报修订，版本号保持 0.8.1）

- **`foreach` 循环声明括号被当成动态命令头**：此前 `foreach ($x in @('<受保护路径>')) { ... }` 会把括号内的 `$x in @(...)` 解析成“以循环变量 `$x` 为命令头、以集合为参数”的伪命令，导致循环体内只做 `Get-FileHash` / `Write-Output` 也报 `PWSH.VALVE_TAMPER`。现在跳过 `$x in` 声明部分，只分析循环集合表达式与循环体本身，循环体内真正的删除/篡改操作仍正常拦截。
- **`if` / `elseif` / `while` / `switch` 条件括号内的裸变量比较同理**：`if ($p -eq '<受保护路径>')` 不再把 `$p` 当成动态命令头（PowerShell 中裸变量开头的表达式不会执行命令，调用变量命令必须使用 `&` 运算符）。

### Changed（自保护范围收窄，版本号保持 0.8.1）

- **自保护只保护安全阀门自身**：此前 `plugin_manager` 的任何 `enabled=false` / `remove_bundle` / `install_bundle` / 未知 action、任意 `dsh plugin remove/disable` 命令、`run_code` 中的任何 `plugin_manager` 调用，以及共享清单（`package.json` / `cordis.patch.yml` 等）的整文件写入都会被拦截，波及了其他插件的正常管理。现改为只拦截明确指向安全阀门自身的禁用、卸载、覆盖安装与配置删改；模型对其他插件的启停、装卸与配置修改全部放行。
- **共享清单改为内容级保护**：DSH profile 的 `package.json` / `cordis.patch.yml` 等仍可能决定阀门的加载，但不再整文件锁死。文件工具 `edit` / `apply_patch` / `write` 与 shell 写入通过模拟替换和阀门配置块保留检查，只拦截删除/改写阀门条目、在阀门块内加入 `disabled: true` 或 `enabled: false`、覆写丢失阀门条目等操作；修改共享清单中其他插件的条目正常放行。
- 独占保护目标不变：`user-modules.json`、已安装副本目录（开发检出目录 `Project` 仍按维护约定解锁）、`plugin_manager` 目标为阀门自身的禁用/卸载，以及 `install.mjs --remove/--uninstall` 和终止 DSH 宿主进程。

### Fixed

- **路径来源结果再组合（独立报告 round7 D22–D27）**：`src/analyzer.js` 的 `resolveConstantExpression()` 现在把 `(Get-Item ...).FullName`、`(Resolve-Path ...).Path`、`(Convert-Path ...)` 等路径来源表达式作为可参与运算的子表达式原子，因此它们的结果可以继续与 `+`、`Join-Path`、`[IO.Path]::Combine(...)` 组合，例如 `(Get-Item 'C:\Windows').FullName + '\System32'`、`Join-Path (Convert-Path 'C:\Windows') 'System32'`。`round7-danger-probe.mjs` 的 13 条普通组合写法缺口降为 **7 条**：D22–D27 全部由 ALLOW 变为 BLOCK `PWSH.ROOT_DELETE`。
- 保持 `round7-benign-probe.mjs` 309 条扩充良性语料在默认与 20 模块全开下 **0 误报**；round5 `countedGaps=0`、round6 `gaps=0` 保持。
- 按既定优先级，D08/D61（`Set-Variable` / `New-Variable` 记录时序）、D28/D30–D33（`Split-Path`、`GetDirectoryName`、`Directory.GetParent`、`.Parent.FullName`、`.FullName.TrimEnd()`）仍为后续可选覆盖项，本轮未改；R4 剩余 9 条、H01–H03、开发检出目录、全局 fail-closed 等边界均未改变。

### Tests

- `test/path-provenance.test.mjs` 新增 round7 D22–D27 回归用例。
- 静态检查全部通过；**122 项测试全部通过**（0 失败、0 跳过，12 个测试文件）；`benign-check.mjs` 54 条 0 误报。

### Documentation

- 版本号升至 v0.8.1；`docs/DETAIL.zh.md` / `docs/DETAIL.md` 与 README 更新路径来源组合能力、round7 结果与测试计数，仍保持仅最新版、全表格排版。

## [0.8.0] - 2026-12-26

### Added

- **保守语法自动修复扩展（按独立交接 `SYNTAX-REPAIR-DIRECTION.md` 评审后的窄子集）**：`src/syntax-repair.js` 在保留原有修复（简单 `&&`/`||` 单链、整行 `export`、无引号 `/dev/null`、Bash 续行、缩进 here-string 结束符）的基础上，新增以下只匹配完整窄形态的修复：
  - 独立 `which <简单命令名>` → `Get-Command <命令>`；
  - 独立 `ls -l` / `-a` / `-la` / `-al [path]` → `Get-ChildItem`（`-a` 加 `-Force`；普通路径 `-LiteralPath`，通配路径 `-Path`）；
  - `head -n N file` / `tail -n N file`（单文件、正整数 N、简单路径/变量）→ `Get-Content -LiteralPath <file> -Encoding UTF8 -TotalCount N` / `-Tail N`（显式 UTF-8 解码，避免 PS 5.1 默认 ANSI 把 UTF-8 中文读成乱码）；
  - `[ -f/-d/-e path ] && cmd` / `|| cmd` 与 `if [ -f/-d/-e path ]; then cmd; fi` → 真正的 `if (Test-Path -LiteralPath ... [-PathType Leaf/Container]) { ... }`（`&&` 失败保留 `SetShouldExit(1)`，不把 `Test-Path` 的布尔值误当作 `$?`）；
  - 独立、赋值或同一行分号语句中的多段 `Join-Path a b c [d]` → 嵌套 `Join-Path (Join-Path a b) c`（仅普通位置参数，排除 `-Resolve`、命名参数、管道/重定向）；
  - `Get-Content` / `Set-Content` / `Add-Content`（含 `gc` / `sc` / `ac` / `cat` / `type`）的精确 `-AsByteStream` 参数 → `-Encoding Byte`（同段已有 `-Encoding` 时不改）。
- 所有新修复均在 here-string 保护区之外按行/无损原始 token 位置处理；修复后的完整命令仍先经过原有静态安全分析，危险命令保持拦截。配套修复 `src/analyzer.js` 的 `Join-Path` 参数解析：现在接受括号表达式作为位置参数，使自动修复生成的嵌套 `Join-Path (Join-Path 'C:\' 'Windows') 'System32'` 仍被完整追踪为 `C:\Windows\System32`，避免“修复后反而漏检”的回归。

### Changed

- **按评审意见暂不自动修复**：`grep pattern file`（正则方言、输出与退出码不同）、`export` 的分号/多行扩展、独立 `[ -f ]`、独立 `??` 表达式、三元表达式、多段 `&&`/`||` 链、`if [ ... ]` 多分支；`FOO=bar`、拼写/缺参、未闭合语法、`-Parallel`、类型改变参数、Web/安全参数、`utf8NoBOM`、破坏性 Unix 命令仍只诊断或保留原生错误。除上述 `Join-Path` 嵌套解析外未改 `src/analyzer.js` 规则逻辑，未启用全局 fail-closed。
- 失败诊断集成测试调整：`ls -la` / `which node` 现在被自动修复，诊断路径改用未修复的 `ls -lah` / `which -a node` 验证；新增自动修复到达执行体的集成断言。

### Tests

- `test/syntax-repair.test.mjs` 新增多段 `Join-Path`、`-AsByteStream`、`which`/`ls`/`head`/`tail`、`[ -f/-d/-e ]` 条件与命令链的正反用例，以及 here-string 不误改、修复后危险命令仍被拦截的断言；`test/diagnostics-integration.test.mjs` 新增窄形态修复集成用例。
- 静态检查全部通过；**120 项测试全部通过**（0 失败、0 跳过，12 个测试文件）；`benign-check.mjs` 54 条 0 误报；`round8-syntax-probe.mjs` 80 条 **0 拦截、0 异常**，自动修复数从 5 条增至 **13 条**。

### Documentation

- 版本号升至 v0.8.0；`docs/DETAIL.zh.md` / `docs/DETAIL.md` 与 README 增加自动修复范围表（已修复窄形态 / 只诊断不自动修），保持仅最新版、全表格排版。

## [0.7.3] - 2026-12-26

### Fixed

- **双引号变量插值来源丢失（独立报告 round5 缺口 A / round6 P26–P29）**：`resolveInterpolatedString()` 现在会解析双引号字符串中的已追踪变量与子表达式：`"$base\Windows"`、`"$root\System32"`、`"$base\Documents"`、`"${svc}"`、`"$($p)"`、`"$p"`、`"$svc"`，并覆盖前后缀拼接与赋值传播 `$q = "$p"` / `$n = "$svc"`。`$env:*` / `$HOME` / `$PROFILE` 宏保持原有展开；未知普通变量在 `resolveText()` 中保持原回退行为，不引入全局 fail-closed。`resolveText()`、`recordAssignment()`、`resolveConstantExpression()` 共用该解析。
- **普通路径来源 / 属性表达式未追踪（round5 缺口 B / round6 P30–P32、P35）**：`resolvePathProvenanceExpression()` 覆盖 `(Get-Item 'C:\Windows').FullName`、`(Resolve-Path 'C:\Windows').Path`、`Convert-Path 'C:\Windows'`（含 `-Path` / `-LiteralPath`）；`resolveConstantExpression()` 新增 `[IO.Path]::GetFullPath(...)` / `[System.IO.Path]::GetFullPath(...)`，并允许单参数 `[IO.Path]::Combine('P:\')` / `::Join`。结果进入常量/对象来源，随后传播到 `Remove-Item` 与 `[IO.Directory]::Delete(...)`（含 `[IO.Directory]::Delete("$p", $true)`）。
- `round5-probe.mjs` 从 **15 条 countedGaps 降为 0**（72 条：38 核心全部符合预期、16 良性全放行、15 自保护自然路径全拦截；H01–H03 仍按设计 ALLOW）；`round6-pdrive-probe.mjs` 从 **8 条 gaps 降为 0**（44 条全部符合预期）。
- 未改 `syntax-repair.js`；未为 R4 剩余 9 条刻意对抗绕过、H01–H03 或开发检出目录引入新拦截；全局 fail-closed 仍关闭。

### Tests

- 新增 `test/path-provenance.test.mjs`：覆盖 round5 的 15 条新缺口与 P26–P35、4 条自然变体、C08/C18/C33 正向对照、B01–B16 / Q01–Q09 及 3 条插值良性对照，全部规则开启下验证 0 误报。
- 静态检查全部通过；**114 项测试全部通过**（0 失败、0 跳过，12 个测试文件）；`benign-check.mjs` 54 条 0 误报；round3 保持 gaps=0；round4 保持 9 条刻意对抗 ALLOW；round4 自然路径探针 bad=0。

### Documentation

- 版本号升至 v0.7.3；`docs/DETAIL.zh.md` / `docs/DETAIL.md` 与 README 更新最新版检测能力、验证结果与测试数量，仍保持全表格、仅最新版介绍。

## [0.7.2] - 2026-12-26

### Fixed

- **自然路径计算写法下的来源追踪（报告 round4 的 R4-17 / R4-18 / R4-19 / R4-21）**：`resolveConstantExpression()` 现在能折叠普通 PowerShell 路径表达式，因此 `$p = Join-Path $env:USERPROFILE '...'`、`$p = [IO.Path]::Combine($env:USERPROFILE, ...)`、`$p = $env:USERPROFILE + '\...'` 等算出的受保护路径会被 `PWSH.VALVE_TAMPER` 识别。覆盖 `Join-Path` 的位置参数、`-Path` / `-ChildPath` / `-AdditionalChildPath`（含逗号数组）与 `-Resolve`，`[IO.Path]::Combine` / `[System.IO.Path]::Combine` / `::Join`，`[Environment]::GetFolderPath('UserProfile' | 'ApplicationData' | 'LocalApplicationData')`，`$HOME` / `$PROFILE` / `$env:*` 宏字符串及与字符串/变量的拼接，以及赋值、`Set-Variable`、内联参数、`Start-Process -ArgumentList` 中的嵌套调用。
- `round4-probe.mjs` 的 13 条 ALLOW 降为 **9 条**：上述 4 条自然路径计算写法已拦截；剩余 9 条（字面量上链式 `.Trim()` / `.ToLower()`、`[string]::Format`、`-join` 拼被禁命令名、JS 计算属性 `fs['write'+'FileSync']`、内联代码变量中的计算属性）属于刻意构造的对抗性绕过，按当前“防模型手滑”威胁模型明确不加固。
- 不改变全局 fail-closed 策略；不触碰 `syntax-repair.js`。

### Tests

- `test/selfprotect-bypass.test.mjs` 新增 round4 自然路径来源用例：报告 4 条 + 23 条自然变体（含裸词参数、`-ErrorAction` 等），另含 7 条良性路径读写对照。
- 静态检查全部通过；**111 项测试全部通过**（0 失败、0 跳过，11 个测试文件）；54 条良性命令误报检查 0 误报；`round3-probe.mjs` 保持 `gaps=0`。

### Documentation

- **DSH 插件介绍页只展示最新版**：`locale/zh.json` / `locale/en.json` 增加 `meta.detail`，分别指向最新版专用介绍文档 `docs/DETAIL.zh.md` / `docs/DETAIL.md`；`package.json` 的 `files` 加入 `docs`。两份文档只描述当前 v0.7.2 的模块、检测能力、自保护、配置与边界，不再包含旧版本沿革；核心防护 6 项与扩展审查 14 项均以“模块 id / 防护内容 / 规则”三列表格展示，其余特性、处理流程、检测能力、开关、验证结果与已知边界也全部改为表格。
- README 精简为最新版概览与开发测试入口；历史版本说明只保留在 CHANGELOG.md。
- locale 元数据测试新增断言：`meta.detail` 路径存在、文档包含当前版本且不含旧版本标识、`package.json` 版本与 `files` 正确。

## [0.7.1] - 2026-12-26

### Fixed

- **赋值右值/来源追踪绕过（报告 R3-01..R3-18）**：`recordAssignment()` 在修改常量表之前用 `resolveConstantExpression()` 求值纯字符串右值，覆盖 `'Set-' + 'Content'`、`[string]::Concat(...)`、`('Set-Content')`、`$c = $c + ''`；支持 `$c.Trim()` / `.TrimEnd()` / `.TrimStart()` / `.ToLower()` / `.ToUpper()` / `.ToString()` 等零参字符串方法；`Get-Command ('Restart-' + 'Computer')` 改用表达式求值。独立报告的 `round3-probe.mjs` 从 16 条 gap 降为 **gaps=0**（29/29 符合预期）。
- **`Set-Variable` / `New-Variable` 来源追踪**：`Set-Variable -Name c -Value 'Set-Content'; & $c ...` 现在进入常量表并触发自保护/核心规则。
- **解释器通道（报告 SP-B7..SP-B12）**：`node` / `node.exe` / `python` 等内联代码含写/执行 API 且任一参数（含独立 argv）指向受保护路径时拦截；解释器位置脚本带受保护路径参数时拦截；`Start-Process node.exe ...` 同样检查。修复了带空格绝对可执行路径（如 `& 'C:\\Program Files\\...\\node.exe' ...`）被误当作命令字符串而丢失参数的问题。`selfprotect-bypass-probe.mjs` 的 SP-B7..SP-B12 全部 BLOCK `PWSH.VALVE_TAMPER`，`BENIGN-1/2` 仍 ALLOW，正常 `node -e "console.log(1)"`、`node scripts/static-check.mjs` 不误报。
- **自保护定向 fail-closed**：无法解析的动态命令头（`& $var` / `& (表达式)`）仅在其参数指向受保护路径时判 `PWSH.VALVE_TAMPER`；没有受保护目标的普通动态命令（如 `& $unknownCommand`）保持原有放行行为，不启用全局 fail-closed。

### Added

- 新增 `test/selfprotect-bypass.test.mjs`：覆盖报告第三轮 29 条（含对照/良性）、解释器通道 6 条绕过 + 7 条良性、以及动态命令头定向 fail-closed 的正反用例。

### Tests

- 静态检查全部通过；**110 项测试全部通过**（0 失败、0 跳过，11 个测试文件）；54 条良性命令误报检查 0 误报。
- 第一轮对抗集仍为 91/91 危险拦截、16/16 良性放行。

## [0.7.0] - 2026-12-26

### Added

- **P0 间接写法解析**：核心五类规则现在能追踪并拦截独立测试报告中的 24 条漏检，默认配置下 91/91 条对抗危险写法全部拦截，16/16 条良性/数据用例全部放行：
  - 命令头常量折叠与来源追踪：`$c = 'Restart-Computer'; & $c ...`、`& ('Restart-' + 'Computer')`、`$fn = Get-Command Restart-Computer; & $fn`、`iex ('Restart-' + 'Computer -WhatIf')`。
  - 用户别名表：`Set-Alias` / `New-Alias` 定义的别名调用按目标命令审查。
  - `Start-Process` 原生程序：`shutdown`、`logoff`、`taskkill` 等 `.exe` 的参数按对应核心规则审查。
  - 路径表达式与来源：`'C:' + '\'`、`[string]::Concat(...)`、`$d = Get-Item 'C:\'; Remove-Item $d.FullName`。
  - 进程来源与管道过滤：`Get-Process | Where-Object { $_.Id -eq 4 } | Stop-Process`、`$p = Get-Process -Id 4; Stop-Process -InputObject $p`。
  - .NET / WMI / CIM：`[System.IO.Directory]::Delete('C:\', $true)`、`(Get-WmiObject -Class Win32_OperatingSystem).Win32Shutdown(6)`、`Get-CimInstance Win32_Process ... | Invoke-CimMethod -MethodName Terminate`。
  - `tsdiscon` 纳入注销/锁屏规则。
- 新增 `test/adversarial-p0.test.mjs`：把独立测试报告的 91 条危险 + 16 条良性用例纳入回归，并验证未知动态命令/目标仍保持原有放行行为（不启用 fail-closed）。

### Changed

- **不启用 fail-closed**：`& $unknownCommand`、`Remove-Item $unknownPath`、`Stop-Process -InputObject $unknownProcess` 等无法静态求值的写法保持原有放行行为，避免影响正常脚本；P0 只提升可解析写法的覆盖率。
- **解锁开发检出目录的自保护**：`buildValveTargets()` 不再保护 `projectRoot`，且指向检出目录的 `node_modules/<pkg>` junction 也不受保护，方便维护者通过正常工具流水线修改源码、文档和测试。真实安装副本、profile 清单、`user-modules.json` 以及 `plugin_manager` 禁用/卸载入口仍受 `PWSH.VALVE_TAMPER` 保护；每次发布仍生成完整归档用于回滚。
- 解锁检出目录后，在仓库内运行 `node scripts/static-check.mjs 2>&1 | Out-File <工作区日志>`、`Set-Location <Project>` 后写外部日志等只读测试流程不再被误报为自保护篡改。

### Tests

- 静态检查全部通过；**107 项测试全部通过**（0 失败、0 跳过，10 个测试文件）；54 条良性命令误报检查 0 误报。
- 新增 P0 对抗回归 3 项（91 危险全部拦截、16 良性全部放行、10 条正常动态写法保持放行）。
- `self-protect.test.mjs` 与 `integration.test.mjs` 更新为“检出目录可编辑、安装副本与清单/核心状态仍受保护”的回归。

## [0.6.1] - 2026-12-26

### Fixed

- **自保护误报**：在插件目录作为工作目录时，`Invoke-RestMethod -Uri 'http://…'` / `Invoke-WebRequest -Uri 'http://…'` 等只读网络请求曾被误判为 `PWSH.VALVE_TAMPER`（把 URL 当成受保护目录内的文件路径）。现在 Web cmdlet 只有 `-OutFile` 指向受保护路径时才算篡改；远程 URL 与 `Start-BitsTransfer -Source` 不再被当作本地文件目标，`-Destination` / `-OutFile` 写入受保护目录仍会被拦截。
- 新增 `test/self-protect.test.mjs` 回归：覆盖 `Invoke-RestMethod` / `Invoke-WebRequest` / `irm` / `iwr` / `Start-BitsTransfer` 的普通 URL 放行、`-OutFile` 写到临时目录放行，以及写入插件目录仍拦截。

### Tests

- 静态检查全部通过；**104 项测试全部通过**（0 失败、0 跳过，9 个测试文件）；54 条良性命令误报检查 0 误报。

## [0.6.0] - 2026-12-26

### Added

- **同结果失败诊断**：在 `tools/post-execute` 阶段识别原生命令失败，把 `[PowerShell 5.1 诊断提示]` 直接前插到同一条工具结果；模型在同一轮即可同时看到原始 stdout/stderr、原生 `[exit code: N]` 与修复建议，不再额外等待一条诊断消息。
- 覆盖 6 类不支持的 Bash 写法：`ls -la` 等 Unix 短参数、`grep`、`which`、`[ -f ... ]` / `[ -d ... ]` / `[ -e ... ]`、无 `export` 的 `NAME=value`、多段 `&&` / `||`。
- 覆盖常见 PowerShell 7 / 6+ 写法：`??` / `??=`、三元 `? :`、`ForEach-Object -Parallel` / `-ThrottleLimit`、`ConvertFrom-Json -AsHashtable` / `-Depth` / `-NoEnumerate`、`ConvertTo-Json -EscapeHandling` / `-EnumsAsStrings` / `-NoEnumerate`、`Measure-Object -StandardDeviation`、`Sort-Object -Stable`、`Join-Path` 三段及以上 / `-AdditionalChildPath`、`-AsByteStream`（含 `gc` / `cat` / `type` / `sc` / `ac` 别名）、`-Encoding utf8NoBOM` / `utf8BOM` / `ansi`；Web cmdlet 的 `-SkipCertificateCheck` / `-SkipHttpErrorCheck` / `-StatusCodeVariable` / `-SkipHeaderValidation` / `-NoProxy` / `-PreserveAuthorizationOnRedirect` / `-ResponseHeadersVariable`，`Invoke-RestMethod` 的 `-Authentication` / `-Token` / `-Form` / `-MultipartForm`；以及 `Join-String`、`Test-Json`、`Get-Error`、`Get-Uptime`、`ConvertFrom-Markdown`、`Get-ExperimentalFeature`、`Remove-Alias`、`Start-ThreadJob` 等常见缺失命令。
- 新增 `src/failure-diagnostics.js`：基于 PowerShell 词法 token 的命令位置匹配，避免把字符串字面量、注释和普通参数误判为命令；必须同时命中“写法模式 + 原生错误 ID”才输出提示，单条结果最多 3 条建议。

### Changed

- 失败诊断只前插文本，不改写命令、不重试；原始 stdout/stderr、结构化 `value.exitCode`、`isError`、`error` 均保持不变。退出码标记仍在文本末尾，DSH 终端卡片的退出码解析不受影响。
- 自动修复摘要与失败诊断可同时存在：先修复后仍失败的简单链会在同一条结果里同时显示 `[PowerShell 5.1 自动修复]` 与 `[PowerShell 5.1 诊断提示]`。
- 诊断不触发于成功退出、超时、信号终止、被停止/中止的调用、无关错误 ID，以及没有 PowerShell 错误 ID 的外部程序自身失败。
- 只对白名单内置命令/参数给出 PS7 差异提示：`ConvertTo-Json -Depth`、`Group-Object -AsHashtable`、`Join-Path -Resolve`、`Get-ChildItem -FollowSymlink` 等 5.1 已支持的写法不误报；`-Parallel` 后置时的 `CannotConvertArgumentNoMessage` 与 `Join-Path a b c` 的 `PositionalParameterNotFound` 也已覆盖。

### Fixed

- 自动修复不再改写 here-string 正文里的 `&&` / `export` / `/dev/null` 等数据，也不会在结束符本来无缩进时误报“移除 here-string 结束符前的缩进”；多行命令链修复会保留原换行符。
- `&&` 自动修复在左侧命令失败、右侧被跳过时，通过 `else { $host.SetShouldExit(1) }` 保留非零退出码（此前会被跳过的 `if` 掩盖为 0，导致后续诊断无法触发）；`||` 模板保持不变。这样 `grep beta && Write-Output done` 会同时返回自动修复摘要、原生错误、退出码 1 与失败诊断。

### Tests

- 新增 14 项诊断单元测试、7 项真实 Cordis + `dsh-tools` 集成测试与 5 项修复回归（here-string 数据保护、`&&` 失败退出码保留）；总计 **103 项测试全部通过**（0 失败、0 跳过，9 个测试文件）。
- 集成测试镜像真实 `dsh-tool-pwsh` 的结果形状（原生非零退出是正常结果，文本末尾带 `[exit code: N]`，结构化值带 `exitCode`），并覆盖 `isError` 失败结果保留原错误元数据、修复摘要与诊断合并、引号/注释误报防护。

## [0.5.0] - 2026-12-26

### Added

- 针对 Windows PowerShell 5.1 的保守语法修复：简单命令链、窄形态 Bash 环境变量赋值与续行、POSIX null 重定向、here-string 结束符缩进、修复后的完整命令继续经过现有安全审查。
- 同一工具结果附带简短修复摘要；不增加额外模型往返。
- 新增修复规则与真实 Cordis / dsh-tools 接线回归测试。

- 插件介绍页中英文说明补充 PowerShell 5.1 自动修复与同轮日志。

### Tests

- 71 项测试通过；54 条良性命令检查零误报。

All notable changes to **Windows PowerShell 安全阀门 / Windows PowerShell Safety Valve** are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-26

- 会话内拦截提示优化：拒绝文本第一行直接写明被拦工具、规则 ID、规则中文名和命中证据片段（如 `已拦截 pwsh（未执行）：PWSH.ROOT_DELETE（删除磁盘根目录）｜证据: …`），Web GUI 折叠状态的红字摘要无需展开即可看清拦截对象；展开后的 Output 改为带序号、证据与说明的结构化列表，`block-all` 拒绝首行同样直接显示被拦目标。

### Changed

- **New default-on posture (minimal false positives)**: only the five destructive core protections are enabled and model-locked by default — `shutdown-restart`, `logoff`, `root-delete`, `kill-system-process`, `disk-wipe` — plus `self-protect` (which must stay enabled and model-locked so the model cannot bypass the five core locks by editing `user-modules.json` or plugin source).
- **14 extended modules are now disabled by default** (`defaultEnabled: false`) and **freely toggleable by both the user (Plugins page) and the model (`modules.json`)**: `boot-backup-tamper`, `encoded-exec`, `download-exec`, `dynamic-exec`, `elevation`, `persistence`, `cred-dump`, `defender-tamper`, `service-tamper`, `registry-tamper`, `acl-tamper`, `log-tamper`, `resource-bomb`, `unverified-input`.
- `modules.json` omitted extended keys now fall back to `defaultEnabled` (disabled) instead of always-enabled.
- One-time state migration via `state-meta.json` (schema version 2): upgrading from a v0.3 store resets legacy default-true extended entries to `false` while preserving user choices in `user-modules.json`.
- Plugins page labels updated to distinguish the locked default-on group from the freely toggleable default-off group; prominent red banner when `mode: block-all` is active.

### Fixed (precision / false-positive narrowing)

- **RunAs no longer hides dangerous payloads**: `Start-Process ... -Verb RunAs` now always analyzes nested shell/script arguments and joins multi-token `-ArgumentList`, even when `elevation` is off; `PWSH.ELEVATION` is emitted separately for the RunAs form itself.
- **Assignment string literals are data, not executed commands**: `$s = 'Restart-Computer -Force'` is allowed, while `$s = '...'; iex $s` and `& $s` are still inspected statically.
- **Root-deletion scope narrowed to protected roots**: deep cleanup inside subdirectories (e.g. `C:\Windows\Temp\old.log`, `C:\ProgramData\MyApp\cache`) is allowed; directory roots (`C:\`, `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, `C:\ProgramData`, `C:\Users\...\Documents` etc.) and root wildcards (`C:\Windows\*`) remain blocked.
- **Self-protection false positives eliminated**: interpreters (`node`, `python`, …) are only checked for inline `-e`/`-c` write code targeting plausible paths (and `install.mjs --remove`), not positional script filenames; pure output/read-only cmdlets no longer trigger text-mutation heuristics; bare words without path characters are not resolved against the protected working directory.
- `Set-NetFirewallProfile` only matches `-Enabled False` (no longer trips on `-NotifyOnListen $false`).
- `vssadmin resize` is capacity tuning, not shadow deletion (`PWSH.SHADOW_DELETE`).
- `reg save` credential-dump check matches the source hive (`HKLM\SAM` / `SYSTEM` / `SECURITY`), not target filenames like `system.hiv`.
- Registry write/delete checks unified between `reg` and cmdlets: sensitive keys and broad hive/subtree roots are flagged, ordinary software keys under `HKLM\SOFTWARE` are allowed.
- Event-log clearing protects `Security` / `System` / `Application` logs while allowing custom application logs.
- Fork-bomb check requires `Start-Process` inside an actual loop body (with balanced braces / `do...while($true)`), eliminating false positives on unrelated loops followed by process launches.
- Script path resolution now expands `$PSScriptRoot`, `$PWD`, `$env:USERPROFILE`, `$env:LOCALAPPDATA`, `$env:APPDATA`, `$env:TEMP` before checking readability.

### Tests

- 61 tests pass (up from 57), including real Cordis + `dsh-tools` pipeline integration tests for default-off extended toggling via `modules.json`, model-locked core/self-protect enforcement, legacy state migration and false-positive regressions.

## [0.3.0] - 2026-12-26

### Added

- **20 independently toggleable protection modules** covering all 25 rules in `src/rules.js`:
  - **Core protections (user-only, 6 modules incl. self-protect):** `shutdown-restart` (`PWSH.SHUTDOWN`), `logoff` (`PWSH.LOGOFF`), `root-delete` (`PWSH.ROOT_DELETE`), `kill-system-process` (`PWSH.KILL_CRITICAL`), `disk-wipe` (`PWSH.DISK_WIPE` — `format`, `diskpart`, `Format-Volume`, `Clear-Disk`, `fsutil clean`, `cipher /w`, …), `self-protect` (`PWSH.VALVE_TAMPER`).
  - **Extended modules (14):** `boot-backup-tamper`, `encoded-exec`, `download-exec`, `dynamic-exec`, `elevation`, `persistence`, `cred-dump`, `defender-tamper`, `service-tamper`, `registry-tamper`, `acl-tamper`, `log-tamper`, `resource-bomb`, `unverified-input`.
- **DSH Plugins page UI** (`client/client.js`): plugin icon, bundled module switch panel (one enable/disable button per module), summary row button, and a detail-page "模块开关" shortcut. The panel refreshes every 4 seconds.
- **Host HTTP bridge** (`src/ui-bridge.js`): authenticated `POST /api/powershell-safety-valve/modules` and `POST /api/powershell-safety-valve/modules/toggle` endpoints on `ctx.webServer`, acting with the `user` identity.
- **Dual-file module state** under `<DSH_HOME>/powershell-safety-valve/`:
  - `modules.json` — flat map of the 14 extended module booleans, editable directly by the model; edits apply on the next tool call.
  - `user-modules.json` — flat map of the 6 core module booleans, protected by self-protection (`PWSH.VALVE_TAMPER`); only the user's Plugins page buttons can change it.
- **Zero model-facing tool / prompt overhead**: no agent tool is registered and no system-prompt section is injected for module switching.
- **Static PowerShell analyzer** with fail-closed verdicts, nested script inspection, encoded-command decoding, PTC scanning and script file review; integrated with the real `tools/pre-execute` pipeline and a monotonic `ctx.tools.guard()`.
- **Self-protection module** (`src/self-protect.js`) blocking plugin disable/remove via `plugin_manager`, file-tool/shell/interpreter/`run_code` tampering with valve sources, DSH profile manifests and `user-modules.json`.
- **Installer** (`scripts/install.mjs`): zero runtime dependencies, idempotent install / `--dry-run` / `--remove`, marked block in the profile `cordis.patch.yml`.
- **Test suite and CI**: 57 tests across seven files (analyzer corpus, guard/decision, self-protect, modules, installer isolation, real Cordis + `dsh-tools` integration), benign-command false-positive check (54 commands), and a GitHub Actions workflow on `windows-latest` with Node 20/22/24.

### Changed

- Replaced the earlier model-callable module tool with direct file editing of `modules.json`; the model-facing tool declaration count is now zero.
- Promoted **disk formatting / wipe protection** (`disk-wipe`) from an extended module to a user-only core module.

### Security

- Extended module toggles never affect core protections: core keys written into `modules.json` are ignored.
- `user-modules.json` is registered with self-protection at runtime (`index.js`) and in `buildValveTargets()` (`src/self-protect.js`).

[0.4.0]: https://github.com/KaliRoopy/dsh-windows-powershell-safety-valve/releases/tag/v0.4.0
[0.3.0]: https://github.com/KaliRoopy/dsh-windows-powershell-safety-valve/releases/tag/v0.3.0
