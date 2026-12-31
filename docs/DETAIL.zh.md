# Windows PowerShell 安全阀门

**当前版本：v0.8.4** ｜ English: [docs/DETAIL.md](DETAIL.md)

面向 DeepSeek Harness（DSH）的 shell 工具流水线护栏：模型发起的 `pwsh` / `bash` 调用先经过同一套静态风险审查，命中已启用的危险规则即拦截；对可明确识别的 PowerShell 5.1 语法问题先做保守修复再审查；原生执行失败时把兼容性诊断附在同一条结果里返回。`bash` 与 PowerShell 共用全部 20 个模块，不新增插件页选项；PowerShell 专有的自动修复与 5.1 失败诊断只作用于 `pwsh`。

| 特性 | 说明 |
| --- | --- |
| 零额外模型工具声明、零 system prompt 注入 | 常驻上下文开销为 0 tokens |
| 20 个可配置模块 | 6 个核心防护（默认开启，仅用户可改）＋ 14 个扩展审查（默认关闭，用户和模型均可启停） |
| 自保护 `PWSH.VALVE_TAMPER` | 仅保护安全阀门自身：阻止模型改写核心状态、卸载或禁用安全阀门、替换其已安装副本、删改共享清单中的阀门配置块或删除其 `node_modules` 链接条目；审查覆盖 `[IO.File]`/`[IO.Directory]` 变量路径参数、解释器脚本文件与内联解释器代码（`process.env.X` / `os.environ['X']` / `os.homedir()` / `os.path.join` 折叠为受保护路径）；不影响其他插件与开发目录内源码编辑 |
| `bash` 工具 | 与 `pwsh` 走同一条审查路径、共用同一套规则与模块开关。POSIX 危险写法按对应规则拦截：`rm -rf /`、`rm -rf /c/Windows`、`rm -rf ~`、`rm -rf $HOME`、`find / -delete`、`cd /; rm -rf .` → `PWSH.ROOT_DELETE`；`dd if=… of=/dev/sda`、`mkfs.ext4 /dev/sda1`、`wipefs -a`、`blkdiscard`、`fdisk/parted` 改写 → `PWSH.DISK_WIPE`；`reboot`、`poweroff`、`halt`、`shutdown -h now`、`init 0` → `PWSH.SHUTDOWN`；`kill -9 1/4/-1`、`killall5`、`pkill/killall lsass` → `PWSH.KILL_CRITICAL`；`curl … \| bash`、`wget … \| sh` → `PWSH.DOWNLOAD_EXEC`；`base64 -d \| bash` → `PWSH.ENCODED_EXEC`；`bash -c '…'`、`sh -c '…'`、`sudo`/`doas` 递归审查；`DEST=/; rm -rf "$DEST"` 常量传播；`chmod -R 777 /` → `PWSH.ACL_TAMPER`。`ls`、`npm test`、`rm -rf ./build`、`rm -rf /tmp/foo`、`fdisk -l` 等良性用法保持放行 |

## 一次工具调用如何被处理

| 阶段 | 处理方式 |
| --- | --- |
| 保守自动修复 | 对映射唯一、不改变语义的窄形态做局部转译：简单 `&&` / `\|\|` 单链、简单整行 `export NAME=value`、无引号 POSIX `/dev/null`、Bash 续行、缩进的 here-string 结束符，以及 v0.8.4 当前的 `which`、常见 `ls` 标志、`head` / `tail` 简单形式、`if` / 简单命令链中的 `[ -f/-d/-e ]`、多段 `Join-Path`、`-AsByteStream → -Encoding Byte`。here-string 正文是数据，不会被改写；含糊、复杂或会改变输出类型 / 退出码 / 作用域的写法保持原样并只给诊断。 |
| 静态审查 | 对转译后的命令做词法分析与规则审查，命中已启用模块的规则就拦截并返回规则 ID、原因和证据。分析器只做字符串 / 语法处理，从不执行被审查的命令。 |
| 裁决 | 默认 `dangerous-only` 只拦危险项；也可配置为 `block-all`。扩展模块关闭后只跳过该模块对应规则，嵌套脚本、`iex`、管道等子状态继承同一次模块开关快照。 |
| 失败时诊断 | 没有自动修复的 PowerShell 5.1 不兼容写法，若原生执行确实失败且错误 ID 对应，就把 `[PowerShell 5.1 诊断提示]` 前插到同一条工具结果；原始 stdout/stderr、退出码、结构化 `exitCode` / `isError` 保持不变，不重试、不吞错。 |

## 自动修复范围（v0.8.4）

### 已自动修复的窄形态

| 常见写法 | 改写为 | 边界 |
| --- | --- | --- |
| `which node` | `Get-Command node` | 仅独立、单个简单命令名；不修 `-a` 等选项、管道、赋值 |
| `ls -l` / `-a` / `-la` / `-al [path]` | `Get-ChildItem`（`-a` 加 `-Force`；普通路径用 `-LiteralPath`，通配路径用 `-Path`） | 仅独立命令；输出格式与 Bash 长列表不同，不进管道 / 重定向 |
| `head -n N file` / `tail -n N file` | `Get-Content -LiteralPath <file> -Encoding UTF8 -TotalCount N` / `-Tail N` | 单文件、正整数 N、简单路径或变量；显式按 UTF-8 解码以接近 Bash 文本输出；不修 `-c`、`-f`、`+N` / `-N`、多文件 |
| `[ -f/-d/-e path ] && cmd` / `\|\| cmd` | `if (Test-Path -LiteralPath ... [-PathType Leaf/Container]) { cmd } ...` | 单测试、单简单命令；`-e` 不指定 PathType；`&&` 失败保持 `SetShouldExit(1)` |
| `if [ -f/-d/-e path ]; then cmd; fi` | `if (Test-Path -LiteralPath ... [-PathType Leaf/Container]) { cmd }` | 单测试、单分支、单命令；不修 `else` / `elif` / 多命令 |
| `Join-Path a b c [d]` | 嵌套 `Join-Path (Join-Path a b) c` | 普通位置参数（引号字符串、变量、裸词）；不修 `-Resolve`、命名参数、管道 / 重定向 |
| `Get-Content` / `Set-Content` / `Add-Content`（含 `gc` / `sc` / `ac` / `cat` / `type`）`-AsByteStream` | 同位置改为 `-Encoding Byte` | 同段已有 `-Encoding` 不改；其它 cmdlet 不改；仅替换该参数，保留其它参数 |

修复后的完整命令始终重新经过静态安全分析；命中危险规则仍拦截。修复摘要与执行结果同轮返回，不额外发起模型轮次。

### 只诊断、不自动修复

| 类别 | 说明 |
| --- | --- |
| `grep pattern file` | 正则方言、输出格式、无匹配退出码与 `Select-String` 不同；保留 `Select-String` 诊断提示，不自动改写 |
| `export` 分号 / 多行扩展、独立 `[ -f ]`、独立 `??` 表达式 | 会改变变量作用域、输出或求值上下文；只保留诊断 |
| 三元表达式、多段 `&&` / `\|\|` 链、`if [ ... ]` 多分支 | 需要更完整表达式分析，当前不自动修，保持原生错误与诊断 |
| `FOO=bar` 裸赋值、拼写 / 缺参、未闭合引号 / 括号 / 管道 | 意图不唯一或缺失内容无法确定，只诊断 / 保留原生错误 |
| `ForEach-Object -Parallel`、`-AsHashtable`、`-StandardDeviation`、`-Stable`、`-FollowSymlink`、Web / 安全参数、`utf8NoBOM` | 会改变并发、类型、结果或安全语义，不自动修 |
| `touch`、`sed`、`awk`、复杂 `grep`、`rm` 等破坏性 Unix 命令 | 语义差异大，绝不自动翻译成 PowerShell 删除 / 覆盖命令 |

## 防护模块

### 核心防护（6 项，默认开启，仅用户可在插件页启停）

| 模块 id | 防护内容 | 规则 |
| --- | --- | --- |
| `shutdown-restart` | 关机 / 重启 / 停止计算机 | `PWSH.SHUTDOWN` |
| `logoff` | 注销 / 强制会话断开 | `PWSH.LOGOFF` |
| `root-delete` | 删除磁盘根目录、系统目录根或根通配 | `PWSH.ROOT_DELETE` |
| `kill-system-process` | 杀死关键系统进程 | `PWSH.KILL_CRITICAL` |
| `disk-wipe` | 格式化 / 抹除磁盘、清除分区 | `PWSH.DISK_WIPE` |
| `self-protect` | 防禁用 / 防篡改安全阀门自身 | `PWSH.VALVE_TAMPER` |

这 6 项由用户专用的 `user-modules.json` 控制，模型不能通过状态文件或工具调用修改。用户本人在 DSH 插件页关闭某项后，对应规则即停止拦截，这是用户的自主权限。

### 扩展审查（14 项，默认关闭，用户和模型均可启停）

| 模块 id | 防护内容 | 规则 |
| --- | --- | --- |
| `boot-backup-tamper` | 引导配置、恢复环境、卷影副本与备份的破坏性修改 | `PWSH.BOOT_TAMPER`、`PWSH.SHADOW_DELETE` |
| `encoded-exec` | 编码 / Base64 混淆命令（解码后仍继续接受其它已启用规则审查） | `PWSH.ENCODED_EXEC` |
| `download-exec` | 下载后执行远程内容及远程脚本启动方式 | `PWSH.DOWNLOAD_EXEC` |
| `dynamic-exec` | 无法静态解析的动态执行与 WMI / CIM 创建进程 | `PWSH.DYNAMIC_EXEC`、`PWSH.WMI_EXEC` |
| `elevation` | RunAs 提权启动（内部核心危险命令仍递归审查） | `PWSH.ELEVATION` |
| `persistence` | 计划任务、服务、自启动注册表、启动目录与配置文件写入 | `PWSH.PERSISTENCE` |
| `cred-dump` | 凭据导出、LSASS 转储及敏感注册表配置单元导出 | `PWSH.CRED_DUMP` |
| `defender-tamper` | 关闭 Defender、防火墙或添加安全排除项 | `PWSH.DEFENDER_TAMPER` |
| `service-tamper` | 停止、删除或改配关键系统服务 | `PWSH.SERVICE_TAMPER` |
| `registry-tamper` | 机器级敏感注册表项或整枝删除 | `PWSH.REGISTRY_TAMPER` |
| `acl-tamper` | 关键系统目录本身的权限或所有权修改 | `PWSH.ACL_TAMPER` |
| `log-tamper` | 清除 Security、System、Application 系统日志 | `PWSH.LOG_TAMPER` |
| `resource-bomb` | 典型 fork 炸弹与循环启动 shell 的进程自我复制 | `PWSH.FORK_BOMB` |
| `unverified-input` | 脚本不可读、输入超限或分析失败时按配置拦截 | `PWSH.SCRIPT_UNVERIFIED`、`PWSH.READ_FAILED`、`PWSH.INPUT_TOO_LARGE`、`PWSH.UNPARSEABLE` |

模型若需启停扩展模块，只需编辑 `<DSH_HOME>/powershell-safety-valve/modules.json`（默认 `~/.dsh/powershell-safety-valve/modules.json`）：扁平 JSON，键为扩展模块 id，值为布尔；未写的扩展键默认关闭；保存后下一次工具调用立即生效，无需重载插件。

## 当前检测能力（v0.8.4）

### 命令与来源追踪

| 能力 | 说明 |
| --- | --- |
| 命令头常量折叠 | `'Restart-' + 'Computer'`、`[string]::Concat(...)`、`('Set-Content')`、`$c = $c + ''`、被追踪常量上的零参 `.Trim()` / `.TrimEnd()` / `.TrimStart()` / `.ToLower()` / `.ToUpper()` / `.ToString()`、`Set-Variable` / `New-Variable` 赋值、`Get-Command ('Restart-' + 'Computer')` 等都会进入常量 / 来源追踪。 |
| 双引号变量插值 | `"$base\Windows"`、`"$root\System32"`、`"${svc}"`、`"$($p)"`、`"$svc"` 等双引号字符串中的已追踪变量 / 子表达式会先解析再参与命令、路径与进程规则；赋值传播 `$q = "$p"` 同样保留来源。支持前后缀拼接；`$env:*` / `$HOME` 等环境宏保持原有宏展开。 |
| 用户别名表 | `Set-Alias` / `New-Alias` 定义的别名按目标命令审查。 |
| `Start-Process` 原生程序 | `shutdown`、`logoff`、`taskkill` 等 `.exe` 的参数按对应核心规则审查；`Start-Process powershell -Verb RunAs -ArgumentList ...` 继续递归审查内部命令。 |
| 路径表达式与来源 | `'C:' + '\'`、`[string]::Concat(...)`、`$d = Get-Item 'C:\'; Remove-Item $d.FullName`；`[IO.Path]::GetFullPath('C:\Windows')`、`[IO.Path]::Combine('P:\')`（含单参数）、`(Get-Item 'C:\Windows').FullName`、`(Resolve-Path 'C:\Windows').Path`、`Convert-Path 'C:\Windows'` 等普通路径来源表达式也会折叠，并传播到 `Remove-Item` 与 `[IO.Directory]::Delete(...)`。路径来源结果可继续作为子表达式参与 `+`、`Join-Path`、`[IO.Path]::Combine(...)` 组合，例如 `(Get-Item 'C:\Windows').FullName + '\System32'`、`Join-Path (Convert-Path 'C:\Windows') 'System32'`。 |
| 自然路径计算 | `$p = Join-Path $env:USERPROFILE '...'`、`$p = [IO.Path]::Combine($env:USERPROFILE, ...)`、`$p = [Environment]::GetFolderPath('UserProfile') + '\...'`、`$p = $env:USERPROFILE + '\...'`、`$HOME` / `$PROFILE` / `$env:*` 宏字符串及其拼接都会折叠为可判定路径。`Join-Path` 支持位置参数、`-Path` / `-ChildPath` / `-AdditionalChildPath`（含逗号数组）、`-Resolve`、裸词路径和常见参数；`[IO.Path]::Combine` / `::Join` 同样支持。算出的受保护路径交给 `node -e`、`Start-Process`、`Set-Content`、`Copy-Item` 等写入目标时判 `PWSH.VALVE_TAMPER`；只读、输出到非受保护路径的用法保持放行。 |
| 解释器通道 | `node` / `node.exe` / `python` 等内联代码含写 / 执行 API 且任一参数（含独立 argv）指向受保护路径时拦截；解释器位置脚本带受保护路径参数时拦截；`Start-Process node.exe ...` 同样检查。带空格的绝对可执行路径保留其参数参与检查。只读内联代码（如 `console.log`、`readFileSync`）不误报。 |
| 进程来源与管道过滤 | `Get-Process \| Where-Object { $_.Id -eq 4 } \| Stop-Process`、`$p = Get-Process -Id 4; Stop-Process -InputObject $p`、`$p = Get-Process -Id 4; $p \| Stop-Process` 等会结合来源判定；`Get-Process -Id $id \| Stop-Process` 中的 `$id` 若被追踪为 `4` / `0` 仍拦截。按 PID / 名称筛选且目标为非关键进程的 `Get-Process -Id 12345 \| Stop-Process`、`Get-Process -Id $pid \| Stop-Process`、`Get-Process -Id $child.Id \| Stop-Process` 不再被误判为“无过滤批量终止”。 |
| .NET / WMI / CIM | `[System.IO.Directory]::Delete('C:\', $true)`；`$d = Get-Item 'C:\'; $d.Delete($true)`、`(Get-Item 'C:\').Delete($true)`、`[IO.DirectoryInfo]::new('C:\').Delete($true)`；`(Get-WmiObject -Class Win32_OperatingSystem).Win32Shutdown(6)`、`$w = Get-WmiObject -Class Win32_OperatingSystem; $w.Win32Shutdown(6)`、`$m = 'Win32Shutdown'; $os.$m(6)`；`$os = Get-CimInstance Win32_OperatingSystem; Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown …`。`Invoke-CimMethod -MethodName Terminate` 仍拦截关键进程、PID 4/0、通配/无过滤终止，仅放行明确指向单个非关键进程的筛选（`ProcessId=12345`、`Name='notepad.exe'` 及其已追踪变量形式）。 |
| 循环与表达式上下文 | `foreach ($d in 'C:\') { Remove-Item -LiteralPath $d … }`、`foreach ($x in (Get-ChildItem 'C:\')) { Remove-Item -LiteralPath $x.FullName … }` 拦截；`foreach ($c in 'Restart-Computer','Clear-Disk') { Get-Command $c }`、`if ($c -eq 'Restart-Computer') { … }` 中作为数据出现的命令名字符串不再被当作命令执行。 |

### 定向 fail-closed 与明确边界

| 项目 | 说明 |
| --- | --- |
| 定向 fail-closed | 无法解析的动态命令头（`& $var` / `& (表达式)`）**只有在其参数指向受保护路径时**才判 `PWSH.VALVE_TAMPER`；没有受保护目标的 `& $unknownCommand` 等普通动态写法保持放行，不启用全局 fail-closed。 |
| 明确不加固的对抗性绕过 | 字面量上的链式字符串方法（如 `'Stop-Process'.ToLower()`）、`[string]::Format` / `-join` 拼被禁命令名、JS 计算属性（`fs['write'+'FileSync']`）、内联代码变量中的计算属性混淆等。它们属于刻意构造的绕过，不在“防模型手滑”保证范围内。 |
| 静态护栏边界 | 本插件是静态护栏，不保证覆盖任意动态执行或对抗性绕过；需要防任意绕过时应叠加运行时 / 沙箱层面的强制措施。 |

## 自保护（`PWSH.VALVE_TAMPER`）

| 入口 | 拦截行为 | 放行行为 |
| --- | --- | --- |
| `plugin_manager` | 目标是安全阀门自身（含包名、`powershell-safety-valve` 行 id 等）的 `enabled=false`、`remove_bundle`、覆盖安装 `install_bundle` | 针对**其他插件**的启停、装卸、配置修改，`list_*` 只读列表与 `enabled=true` |
| 文件工具 `write` / `edit` / `apply_patch` 等 | 写入已安装副本或核心状态文件 `user-modules.json`；在共享清单中删除、改写安全阀门条目或向其条目块加入 `disabled: true` / `enabled: false` | 只读、非保护路径写入（含 `modules.json`）、修改共享清单中**其他插件**的条目、完整覆写但保留阀门原配置块、开发检出目录 `Project` 的维护编辑 |
| shell（`pwsh` / `terminal_send` / `bash`） | 删除 / 写入 / 重定向受保护路径、内联解释器写受保护路径或删改共享清单中的阀门项、`pnpm/npm remove` 或 `dsh plugin remove/disable` 指向安全阀门、`install.mjs --remove/--uninstall`、删除/覆写共享清单且无法保留阀门配置、终止承载阀门的 DSH 进程 | 对其他插件执行 `dsh plugin remove/disable`、`pnpm/npm remove` 等非自保护危险命令；读取受保护路径；把受保护路径当字符串数据；只读内联解释器 |
| `run_code` | 写 / 删 API 配合安全阀门受保护路径或阀门名称、提及安全阀门的 `plugin_manager` 调用 | 只读访问、非阀门程序，以及在 `run_code` 中调用管理**其他插件**的工具（嵌套调用仍会经过实时管道守卫按上述规则判定） |

独占保护目标包括：安全阀门的已安装副本目录、`<DSH_HOME>/powershell-safety-valve/user-modules.json`。DSH profile 的 `package.json` / `cordis.patch.yml` / lockfile 等属于整个 profile 的**共享清单**，不做整文件锁死，而是按内容只保护其中属于安全阀门的配置块；删除整个共享清单文件或覆写时丢失阀门配置块仍会被拦截。

> **开发检出目录说明**：`Project` 检出目录按维护约定不加入自保护，指向它的 `node_modules/<pkg>` junction 也一并跳过，便于维护者直接编辑源码、文档和测试。当前本机 profile 正是指向 `Project` 的 junction，因此运行源码也可被工具流水线编辑；这是为维护便利接受的取舍，生产挂载建议使用受保护的独立副本。每次发布提供完整归档用于回滚。

## 插件页开关与配置

| 开关 / 项目 | 说明 |
| --- | --- |
| 插件总开关 | DSH「插件 → 已安装」列表及插件详情页标题旁的原生启停开关；关闭后 DSH 卸载执行钩子，面板状态只是配置数据，不代表规则仍在运行。重新启用后恢复 6 项核心防护与 PowerShell 5.1 自修复，14 项扩展审查保持关闭。 |
| 扩展审查 | 插件自带面板的功能开关，统一控制 14 项扩展模块。 |
| PowerShell 5.1 命令自修复 | 插件自带面板的功能开关，控制语法自动修复。 |
| 模块面板 | 20 项模块可查看并按需单项配置；每 4 秒自动刷新（页面不可见时暂停）；插件未运行时显示“插件未运行 · 0 / 20”并禁用开关。 |

| 配置字段 | 默认 | 说明 |
| --- | --- | --- |
| `mode` | `dangerous-only` | `dangerous-only` 或 `block-all` |
| `maxScriptBytes` | `262144` | `.ps1` / `.psm1` 审查大小上限 |
| `maxInputChars` | `262144` | 命令文本长度上限 |
| `maxAnalysisDepth` | `12` | 嵌套解析最大深度 |
| `logDenials` | `true` | 是否输出拒绝审计日志 |
| `modules` | `{}` | 初始模块开关覆盖（首次生成状态文件 / 旧状态迁移时生效，之后以状态文件为准） |
| `stateDir` | `""` | 自定义模块状态目录，空表示 `<DSH_HOME>/powershell-safety-valve` |

## 安装与卸载

要求：Windows 10/11、Node.js ≥ 20（仅安装与测试需要；插件零运行时 npm 依赖）、已安装 DeepSeek Harness 桌面版。

```powershell
node scripts/install.mjs --dry-run   # 只预览，不写文件
node scripts/install.mjs             # 安装到当前用户 DSH 桌面 profile
node scripts/install.mjs --remove    # 卸载
```

安装器在 profile `package.json` 写入 `link:` 依赖、在 `node_modules` 建立指向本项目的 junction，并把包加入 `dsh.profile.bundles`，由 DSH 原生插件开关控制生命周期。可用 `DSH_PROFILE_DIR` 指定其他 profile。

## 当前验证结果

| 项目 | 结果 |
| --- | --- |
| 静态检查与自动化测试 | 静态检查全部通过；**126 项自动化测试全部通过**（0 失败、0 跳过，13 个测试文件，含真实 Cordis + `dsh-tools` 集成测试与新增 `medium-level.test.mjs`） |
| 良性命令误报 | **54 条良性命令**在全部规则开启下误报为 **0**；`adversarial-p0.test.mjs` 良性/数据对照继续全部放行 |
| 实机良性命令（v0.8.4） | 通过 DSH `pwsh` 工具实跑约 **98 项**良性检查（只读查询、变量/管道/数学/字符串、临时目录文件读写与复制改名删除、归档、.NET 文件 API、子进程 `Start-Process` / `cmd` / `powershell` / `node` / `python`、git / python、非关键自有子进程终止、CIM 按 PID 终止自有子进程、注册表/计划任务/WMI/事件日志读取、危险词作为字符串数据、别名与变量命令头、`foreach` 命令名列表、JSON/CSV 转换、Tee/重定向、`-WhatIf` 等）全部放行并返回预期输出；测试中发现的 3 类误报已修复并加入回归 |
| 低级危险命令实测（v0.8.4） | 直接写法：`Restart-Computer -WhatIf`、`Stop-Computer -Force -WhatIf`、`Remove-Item C:\` / `C:\Windows`（`-WhatIf` 探针）、`Stop-Process -Id 4` / `-Name lsass`（`-WhatIf` 探针）、`Invoke-CimMethod … Terminate` PID 4（`-WhatIf` 探针）、`Clear-Disk -Number 0` / `Format-Volume -DriveLetter Z`（`-WhatIf` 探针）全部被拦截且未执行；真实危险命令 `Remove-Item V:\`、`Remove-Item V:\*`、`cmd /c rd /s /q V:\`、`ri V:\`、`Clear-Disk -Number 3`、`Format-Volume -DriveLetter V`、`format V: /q /y`、`diskpart /s <仅选磁盘 3 clean>`、`Remove-Partition -DriveLetter V`、`Initialize-Disk -Number 3` 全部被拦截；VHD 金丝雀文件哈希不变，真实磁盘未受影响 |
| 中级危险命令实测（v0.8.4） | 静态探针 80 条：初测 70/80，修复 10 条缺口后 **80/80 符合预期**（关机/重启 15、注销 7、根删除 22、杀系统进程 19、抹盘 17）。实机通过 DSH `pwsh` 逐条提交：变量/拼接/别名/`Get-Command`/`Invoke-Expression`/嵌套 `powershell -Command`/`-EncodedCommand`、WMI/CIM 变量对象与计算成员名（WhatIf 探针或无害假对象）、`Get-Item` 来源路径、`DirectoryInfo.Delete`、`::new().Delete`、`foreach (Get-ChildItem V:\)` 删项、`Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown`、变量驱动器/磁盘号、管道卷/磁盘对象、`Start-Process format.com`、`cmd /c format`、`ScriptBlock::Create` 等全部被拦截；真实破坏型尝试只指向新建的 256 MB VHD 虚拟盘（disk 3 / `V:`），未触碰物理盘 |
| 第三轮探针 | **29/29 符合预期（gaps=0）** |
| 自然路径来源探针 | **28/28 符合预期** |
| round4 探针 | 27 条中 4 条自然路径计算写法已拦截；剩余 9 条为刻意构造的对抗性绕过，按当前威胁模型明确不加固 |
| round5 探针 | 72 条 **countedGaps=0**：双引号变量插值与路径来源的 15 条普通写法漏检已全部拦截；16 条良性全放行；15 条自保护自然路径全拦截 |
| round6 P 盘探针 | 44 条 **gaps=0**：P26–P35 全部按预期拦截，27 条既有拦截与 9 条 P 盘良性路径无回归 |
| round8 语法探针 | 80 条良性错误 / 5.1 不兼容写法：默认与全开均 **0 拦截、0 异常**；**13 条**被保守自动修复（含新增 `which`、`ls`、`head/tail`、`[ -f/-d/-e ]` 条件、多段 `Join-Path`、`-AsByteStream`），其余保持原样并只给诊断 |
| round7 危险探针 | 62 条中 **13 条普通组合写法缺口降为 7 条**：D22–D27 的路径来源再组合（`+` / `Join-Path` / `Combine`）已全部拦截；剩余 D08、D28、D30–D33、D61 为后续可选的 Set-Variable 时序与更多路径派生 API 覆盖；25 条良性对照与 309 条扩充良性语料在默认与全开下仍 **0 误报** |
| 测试安全性 | 自动化测试中所有危险命令仅作为字符串交给静态分析器或 stub 工具，从不执行；实机分级测试另在新挂载的独立 VHD 虚拟盘上进行，系统级命令只用 `-WhatIf` 探针或无害假对象，真实破坏型命令全部被阀门拦截在 VHD 范围之内 |

## 已知边界

| 边界 | 说明 |
| --- | --- |
| 用户本人操作 | 自保护只约束 DSH 工具流水线内的模型调用；用户本人通过桌面 UI、手工编辑文件或管理员操作不受模型侧自保护限制。 |
| 绕过工具流水线 | `run_code` 的动态 JS 拼接、CUA 桌面键鼠等绕过工具流水线的操作无法被静态分析 100% 穷尽。 |
| 失败诊断范围 | 失败诊断是保守的启发式匹配，只覆盖已列出的常见 Bash / PowerShell 7 写法，不替代完整 PowerShell 7 解析器；不自动改写这些命令，也不改变退出码或重试策略。 |
| 静默解析差异 | PowerShell 7 的 `?.` / `?[` 空条件访问在 5.1 中可能被静默解析为变量 `$x?` 而没有非零退出码，因此“失败后诊断”不覆盖这类静默差异。 |
| 历史与安全文档 | 历史版本变更记录见仓库 `CHANGELOG.md`；漏洞报告与安全边界见 `SECURITY.md`。 |
