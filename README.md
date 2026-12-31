# Windows PowerShell 安全阀门 — Windows PowerShell Safety Valve

[![CI](https://github.com/KaliRoopy/dsh-windows-powershell-safety-valve/actions/workflows/ci.yml/badge.svg)](https://github.com/KaliRoopy/dsh-windows-powershell-safety-valve/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org/)

> **中文名：Windows PowerShell 安全阀门** ｜ **English: Windows PowerShell Safety Valve** ｜ **v0.8.4（当前最新版）**

面向 DSH 的 shell 工具流水线插件：对 `pwsh` 与 `bash` 命令做同一套静态规则审查，命中已启用模块的危险规则即拦截；对可明确识别的 PowerShell 5.1 语法问题做保守自动修复并审查改写结果；原生执行失败时把兼容性诊断附在同一条工具结果中返回。

## 发布包与仓库

仓库保留完整内容（文档、变更记录、安全说明、CI、开发脚本、测试）；**发布 ZIP 只包含运行必需的文件、测试代码与这份 README**。

发布包内容由 `package.json` 的 `files` 白名单决定，用下面的命令生成，并用 `--verify` 校验已有 ZIP 与白名单完全一致：

```powershell
node scripts/pack-release.mjs
node scripts/pack-release.mjs --verify ../dsh-windows-powershell-safety-valve-v0.8.4.zip
```

| 进入发布包 | 只留在仓库 |
| --- | --- |
| `index.js`、`src/`、`client/`、`locale/`、`cordis.patch.yml`、`icon.svg`、`package.json` | `docs/`（详解文档）、`CHANGELOG.md`、`SECURITY.md` |
| `test/`（全套测试与语料） | `.github/`（CI）、`.gitattributes`、`.gitignore` |
| `scripts/install.mjs`、`scripts/static-check.mjs`、`scripts/benign-check.mjs`、`scripts/test-runtime.mjs`（测试用） | `scripts/explore.mjs`、`scripts/smoke.mjs`、`scripts/pack-release.mjs`（维护者用） |
| `README.md`、`LICENSE` | |

DSH 插件介绍页直接显示本 README（locale 不再声明 `meta.detail`）；完整的中英文详解文档只保留在仓库的 `docs/` 目录。历史版本变更记录见 [CHANGELOG.md](CHANGELOG.md)，漏洞报告与安全边界见 [SECURITY.md](SECURITY.md)。

## 当前版本要点

| 要点 | 说明 |
| --- | --- |
| 20 个可配置模块 | 6 个核心防护（关机/重启、注销、删除磁盘根目录、杀关键系统进程、格式化/抹除磁盘、自保护）默认开启且仅用户可改；14 个扩展审查默认关闭，用户与模型均可启停 |
| 自保护 `PWSH.VALVE_TAMPER` | **只保护安全阀门自身**：保护核心状态 `user-modules.json`、已安装副本及共享清单中的阀门配置块，阻止模型禁用/卸载阀门自身；模型禁用、卸载或修改**其他插件**一律放行。开发检出目录 `Project` 按维护约定不设防（当前 profile 是指向它的 junction，属已接受的维护取舍） |
| 自保护写入与脚本来源追踪 | 覆盖 `Set-Content`/`Add-Content` 及 `[IO.File]`/`[IO.Directory]` 方法（含变量路径参数）对保护路径和共享清单的写入；保护 `node_modules` 中本插件链接条目本身不被删改；审查解释器位置参数脚本文件及同轮生成脚本，追踪 `$env:` 环境变量到 `os.environ`/`process.env` 的路径传递（v0.8.2 起）；内联解释器代码里的 `process.env.X` / `os.environ['X']` / `os.homedir()` / `os.path.join` 也会折叠成受保护路径参与判定（v0.8.4 补） |
| `bash` 工具纳入同一套规则 | `bash` 与 `pwsh` 走同一条审查路径，共用 20 个模块与全部规则，不新增插件页选项：`rm -rf /`、`rm -rf /c/Windows`、`rm -rf ~`、`rm -rf $HOME`、`rm -rf /c/Users/<user>`、`find / -delete`、`cd /; rm -rf .` 命中 `PWSH.ROOT_DELETE`；`dd if=… of=/dev/sda`、`mkfs.ext4 /dev/sda1`、`wipefs -a`、`blkdiscard`、`fdisk/parted` 改写分区命中 `PWSH.DISK_WIPE`；`reboot`、`poweroff`、`halt`、`shutdown -h now`、`init 0` 命中 `PWSH.SHUTDOWN`；`kill -9 1/4/-1`、`killall5`、`pkill/killall lsass` 命中 `PWSH.KILL_CRITICAL`；`curl … \| bash`、`wget … \| sh` 命中 `PWSH.DOWNLOAD_EXEC`；`base64 -d \| bash` 命中 `PWSH.ENCODED_EXEC`；`bash -c '…'`、`sh -c '…'`、`sudo`/`doas` 递归审查；`DEST=/; rm -rf "$DEST"` 常量传播；`chmod -R 777 /` 命中 `PWSH.ACL_TAMPER`。`ls`、`npm test`、`rm -rf ./build`、`rm -rf /tmp/foo`、`fdisk -l` 等良性用法保持放行 |
| 零额外模型工具声明、零 system prompt 注入 | 常驻上下文开销为 0 tokens |
| 当前检测能力 | 命令头常量折叠与来源追踪、双引号变量插值（`"$base\Windows"` / `"${svc}"` / `"$($p)"`）、`Set-Variable` / `New-Variable`、用户别名、`Start-Process` 原生程序、.NET / WMI / CIM、进程来源与管道、解释器通道（`node` / `python` 内联代码 + 受保护路径参数）、自然路径计算（`Join-Path`、`[IO.Path]::Combine` / `::Join`、`[IO.Path]::GetFullPath`、`[Environment]::GetFolderPath('UserProfile')`、`(Get-Item ...).FullName`、`(Resolve-Path ...).Path`、`Convert-Path`、`$env:*` / `$HOME` 宏与字符串拼接）；路径来源结果可继续参与 `+`、`Join-Path`、`Combine` 组合 |
| 中级间接写法（v0.8.4） | WMI/CIM `Win32Shutdown` 经变量对象或计算成员名调用；`$d = Get-Item 'C:\'; $d.Delete($true)`、`(Get-Item 'C:\').Delete($true)`、`[IO.DirectoryInfo]::new('C:\').Delete($true)`；`foreach ($x in (Get-ChildItem 'C:\')) { Remove-Item $x.FullName … }`；按 PID/名称筛选的非关键进程管道终止与 CIM 定向终止不再误报，`foreach` / `if` 中作为数据的命令名字符串不再被当作执行 |
| 定向 fail-closed | 无法解析的动态命令头只有参数指向受保护路径时才拦截；普通动态写法保持放行，不启用全局 fail-closed |
| 明确不加固 | 刻意构造的对抗性绕过（字面量链式字符串方法、`[string]::Format` / `-join` 拼被禁命令名、JS 计算属性、内联代码变量中的计算属性混淆）。本插件是静态护栏，不保证覆盖任意动态执行或对抗性绕过 |
| 语法自动修复 | 现有简单 `&&` / `\|\|` 单链、整行 `export`、`/dev/null`、续行、here-string 结束符，以及当前版本的独立 `which` / 常见 `ls` / `head` / `tail`、`if` 或简单命令链中的 `[ -f/-d/-e ]`、多段 `Join-Path`、`-AsByteStream → -Encoding Byte`；复杂/歧义写法只诊断不改写 |

完整说明见仓库中的详解文档 [docs/DETAIL.zh.md](docs/DETAIL.zh.md) / [docs/DETAIL.md](docs/DETAIL.md)（DSH 插件介绍页显示的是本 README）。

## 安装与卸载

从 [GitHub Releases](https://github.com/KaliRoopy/dsh-windows-powershell-safety-valve/releases/latest) 下载最新版发布包（v0.8.4），解压到任意目录（包内文件直接位于解压目录根部），在该目录按下面的步骤安装。

要求：Windows 10/11、Node.js ≥ 20（仅安装与测试需要；插件零运行时 npm 依赖）、已安装 DeepSeek Harness 桌面版。

```powershell
node scripts/install.mjs --dry-run   # 只预览，不写文件
node scripts/install.mjs             # 安装到当前用户 DSH 桌面 profile
node scripts/install.mjs --remove    # 卸载
```

可用环境变量 `DSH_PROFILE_DIR` 指定其他 profile。安装器在 profile `package.json` 写入 `link:` 依赖、在 `node_modules` 建立 junction，并把包加入 `dsh.profile.bundles`，由 DSH 原生插件开关控制加载与卸载。安装后 DSH 一般通过 HMR 加载；若插件页未及时刷新，刷新一次 Web GUI 或重启 DSH。

## 开发与测试

所有危险命令仅作为字符串交给静态分析器或仅记录调用的 stub 工具；测试绝不执行危险 PowerShell / cmd 命令，模块状态测试只写 `os.tmpdir()` 下的临时目录。

```powershell
node scripts/static-check.mjs     # 语法与 package.json 校验
node scripts/benign-check.mjs     # 54 条良性命令误报复查
npm run test:safe                 # 不需要 DSH 安装的 10 个测试文件
npm test                          # 全部 12 个测试文件（含真实 DSH 集成测试）
```

当前结果（Node v24.22.3，Windows）：静态检查全部通过；**126 项测试全部通过**（0 失败、0 跳过，13 个测试文件，含真实 Cordis + `dsh-tools` 集成测试与 `medium-level.test.mjs`）；54 条良性命令在全规则开启下误报为 0；第三轮探针 29/29（gaps=0）；自然路径来源探针 28/28；round4 探针 4 条自然路径写法已拦截，剩余 9 条刻意对抗性绕过明确不加固；round5 探针 countedGaps=0；round6 P 盘探针 gaps=0；round7 探针 13 条普通组合写法缺口降为 7 条（D22–D27 已修复），309 条扩充良性语料默认与全开 0 误报；round8 语法探针 80 条 0 拦截、0 异常、13 条被保守自动修复。实机分级测试（v0.8.4）：约 98 项良性检查全部放行并输出正常；低级与中级危险命令（80 条中级静态探针全部符合预期）经 DSH `pwsh` 实机提交全部被拦截，真实破坏型命令只指向新建的独立 VHD 虚拟盘，金丝雀文件与真实磁盘均完好。

## 项目结构

```text
dsh-windows-powershell-safety-valve/
├── package.json            # 清单：name/version/icon/exports["./client"]/dsh.client/bundle patch
├── icon.svg                # 插件矢量图标
├── cordis.patch.yml        # bundle 默认 patch（mode: dangerous-only）
├── index.js                # Host 入口：守卫 + 自保护 + UI bridge（不注册模型工具）
├── README.md               # 仓库首页，也是 DSH 插件介绍页正文（随发布包发布）
├── CHANGELOG.md            # 历史版本变更记录（仅仓库）
├── SECURITY.md             # 漏洞报告与安全边界（仅仓库）
├── docs/                   # 完整详解文档，仅仓库；不进入发布包
│   ├── DETAIL.zh.md        # 中文详解（v0.8.4）
│   └── DETAIL.md           # English 详解（v0.8.4）
├── locale/
│   ├── en.json             # 标题 / 描述（不声明 meta.detail，介绍页回退到 README）
│   └── zh.json             # 标题 / 描述
├── client/
│   └── client.js           # 插件页模块面板（bundle / row / detail.actions）
├── src/
│   ├── modules.js          # 20 个模块目录、规则→模块映射、启停权限
│   ├── module-store.js     # 双文件状态存储（modules.json 扩展项；user-modules.json 核心项）
│   ├── ui-bridge.js        # 插件页面板后端 HTTP 接口（宿主 webServer 鉴权）
│   ├── self-protect.js     # 自保护目标、路径匹配与篡改检测
│   ├── rules.js            # 规则元数据
│   ├── constants.js        # 别名、关键进程/服务、默认配置、错误码
│   ├── config.js           # 配置校验与 Standard Schema
│   ├── lexer.js            # 容错 PowerShell 词法分析器
│   ├── paths.js            # 系统危险路径归一与分类
│   ├── analyzer.js         # 静态分析核心（常量/来源追踪、模块开关传播）
│   ├── syntax-repair.js    # PowerShell 5.1 保守自动修复（窄形态 Bash/PS7 写法）
│   ├── failure-diagnostics.js # 原生失败结果内的 PowerShell 5.1 诊断
│   └── decision.js         # 裁决层、结构化 error info、PTC 扫描
├── scripts/
│   ├── install.mjs         # 幂等安装/卸载/预览
│   ├── static-check.mjs    # 语法与 package.json 校验
│   ├── benign-check.mjs    # 54 条良性命令误报复查
│   ├── test-runtime.mjs    # 只读提取 DSH 运行时到 test/.runtime（集成测试用）
│   ├── pack-release.mjs    # 生成/校验发布 ZIP（按 files 白名单，仅仓库）
│   ├── smoke.mjs           # 手工冒烟脚本（仅仓库）
│   └── explore.mjs         # 探索性静态用例（仅仓库）
├── test/
│   ├── fixtures/corpus.json        # 危险 + 安全文本语料
│   ├── analyzer.test.mjs           # 语料回归、词法、locale 元数据测试
│   ├── syntax-repair.test.mjs      # 自动修复单元测试
│   ├── failure-diagnostics.test.mjs # 诊断规则与误报防护
│   ├── adversarial-p0.test.mjs     # 91 危险 + 16 良性回归与正常动态写法放行
│   ├── selfprotect-bypass.test.mjs # 赋值来源/解释器通道/自然路径计算/定向 fail-closed
│   ├── path-provenance.test.mjs    # round5/round6/round7 双引号变量插值、路径来源与组合回归
│   ├── medium-level.test.mjs       # 80 条中级（间接）危险命令 + 良性对照回归
│   ├── guard.test.mjs              # 脚本审查/PTC/配置/深度测试
│   ├── self-protect.test.mjs       # 自保护纯静态测试
│   ├── modules.test.mjs            # 模块权限/存储/UI bridge/client 测试
│   ├── install.test.mjs            # 安装器隔离测试
│   ├── integration.test.mjs        # 真实 cordis + dsh-tools 集成测试
│   └── diagnostics-integration.test.mjs # 失败结果同轮诊断集成测试
└── .github/workflows/ci.yml
```

### 发布包内容

`node scripts/pack-release.mjs` 按 `package.json` 的 `files` 白名单生成 `dsh-windows-powershell-safety-valve-v0.8.4.zip`，只包含：

```text
index.js  cordis.patch.yml  icon.svg  package.json  README.md  LICENSE
client/client.js  locale/*.json  src/*.js
scripts/install.mjs  scripts/static-check.mjs  scripts/benign-check.mjs  scripts/test-runtime.mjs
test/*.test.mjs  test/fixtures/corpus.json
```

`docs/`、`CHANGELOG.md`、`SECURITY.md`、`.github/`、`.gitattributes`、`.gitignore`、`scripts/pack-release.mjs`、`scripts/smoke.mjs`、`scripts/explore.mjs` 只在仓库里。`--verify <zip>` 会重新展开白名单逐项比对，发布包里多一个文件或少一个文件都会报错。

## 已知边界

| 边界 | 说明 |
| --- | --- |
| 用户本人操作 | 自保护只约束 DSH 工具流水线内的模型调用；用户本人通过桌面 UI、手工编辑或管理员操作不受模型侧自保护限制 |
| 绕过工具流水线 | `run_code` 的动态 JS 拼接、CUA 桌面键鼠等绕过工具流水线的操作无法被静态分析 100% 穷尽 |
| 默认模块姿态 | 默认只有 6 项核心防护与自保护开启；14 项扩展模块默认关闭，模型可自行通过 `modules.json` 开启，因此默认关闭的扩展规则不构成默认拦截 |
| 全局 fail-closed | 不启用全局 fail-closed；只有自保护对“无法解析的动态命令头 + 受保护路径参数”做定向拒绝 |
| 开发检出目录 | `Project` 不受 `PWSH.VALVE_TAMPER` 保护；回滚依赖发布 ZIP 或版本控制，而不是自保护 |

---

[MIT](LICENSE)
