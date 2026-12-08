# rdpmulti

> [English](README.md) | 简体中文

在单台 Windows 10/11 客户端上允许多个账户同时远程桌面，并保留本机控制台会话。补丁只写入运行中的 `termsrv.dll` 内存：不改磁盘文件、不改注册表、不安装服务或驱动，失败不留下副作用。

![rdpmulti 主界面：六项状态全部为绿色，右上角显示「已启用」](docs/images/gui-main.png)

整个流程都在这一个窗口里完成：状态总览、一键启用、检查、详情、远程账户准备与清理、安装与卸载。

> 设计与实现说明见 [实施计划](docs/implementation-plan.md)。使用前请阅读 [免责声明](DISCLAIMER.md)。

## 图形界面（推荐）

从 [Releases](https://github.com/31i45/rdpmulti/releases) 下载 `rdpmulti-v0.3.0-win-x64.exe`，双击即可（zip 内是同一个 `rdpmulti.exe`）。**不再需要 PowerShell 脚本**，安装、准备账户、启用、检查、清理和卸载都在窗口内完成。

- 启动时请求管理员权限（UAC），因为配置远程桌面和读取系统进程需要管理员。
- 状态总览：系统、兼容性、远程服务、多会话补丁、程序安装、开机自动应用六项一目了然。
- 一键启用：自动完成定位、部署、以 SYSTEM 身份应用补丁和回读校验。
- 远程账户：创建带密码的专用账户、加入 Remote Desktop Users、开启 RDP 与防火墙；用完可一键清理并还原改动。
- 操作日志与详情：每一步都有记录，失败时给出可读原因。
- 原生 Win11 视觉：标准窗口、DWM 圆角与深浅色适配，Direct2D/DirectWrite 自绘，无 WebView、无外部运行库依赖。

> 程序暂未签名，首次运行可能出现 SmartScreen「未知发布者」提示。这是未签名程序的正常现象；请只从本项目 Releases 下载，并核对发布页给出的 exe 或 zip 的 SHA-256（发布页同时提供独立 exe 与 zip）。

### 透明度

- 项目本身开源，所有行为都可以在源码中核对。
- **没有自动更新，没有遥测，没有后台联网**。
- 只有「一键启用」或 CLI `resolve` 在缺少有效计划时才访问微软符号服务器 `msdl.microsoft.com`，用于下载与当前系统 `termsrv.dll` 匹配的 PDB；检查与应用零网络。
- GUI 不调用、不生成、不替换任何 PowerShell 脚本，不存在“脚本被悄悄换掉”的环节。

## 使用前须知

- 仅用于你**自有或已获授权**的设备。它会改变系统默认的远程会话限制，属于非官方支持的修改。
- 系统更新后 `termsrv.dll` 会变化，需要重新生成计划；旧计划会被安全拒绝，不会误写。GUI 的「一键启用」会自动重新定位。
- 建议先用一个**测试账户**验证，确认符合预期后再用于日常账户。
- 随时可回滚：`Restart-Service TermService` 会重建服务进程，补丁立即消失；彻底移除见「卸载与恢复」。

## 能力与边界

- 多账户并发：不同本地账户各自拥有独立的远程会话。
- 控制台保留：远程连接不会顶掉本机登录的会话。
- 磁盘零改动：`termsrv.dll` 的 SHA-256 在应用前后完全一致。
- 支持：Windows 10/11 客户端 x64（专业版、企业版、教育版、专业教育版、专业工作站版）。补丁点按本机精确 PDB 动态定位，不维护版本表。
- 不支持：同一账户多会话、家庭版、Windows Server（本身已支持多会话）、ARM64/x86。

## 支持范围

| 项 | 要求 |
| --- | --- |
| 系统 | Windows 10/11 客户端 x64（专业版、企业版、教育版、专业教育版、专业工作站版；家庭版除外） |
| 实测 | Windows 11 企业版 26300.9974 / `termsrv.dll` 10.0.26100.9949 |
| 未纳入 | Windows Server（本身已支持多会话）、Windows 10/11 家庭版（无远程桌面主机）、ARM64/x86 |
| 权限 | GUI 以管理员运行；`apply` 由 SYSTEM 开机任务执行 |
| 网络 | 仅「一键启用」或 `resolve` 在缺少有效计划时访问微软符号服务器；检查与应用零网络 |
| 版本适配 | 运行时识别本机 build / 架构 / 版本；只按与本机 `termsrv.dll` 的 RSDS GUID/age 精确匹配的 PDB 定位，符号或结构证明缺失即拒绝；某构建 PDB 中不存在的门禁符号按“该版本无此策略”跳过 |

## 工作原理

定位阶段在 `termsrv.dll` 的 `.text` 中寻找当前构建实际存在的策略点：用二进制 RSDS 选择精确 PDB，`SymFromNameW` 给出函数 RVA，`.pdata` 给出函数范围，补丁在该精确范围内由分析/合成/结构验证算法产生。没有字符串扫描回退；PDB 缺失或结构无法证明时，`resolve` 拒绝写计划。定位结果会校验补丁点未被重定位覆盖，并连同二进制与 PDB 指纹写入 `plan.json`。

应用阶段以 SYSTEM 身份读取计划，逐项核对原始字节，整批挂起目标进程全部线程后写入并回读；任何一步失败即逆序回滚。

| 门 | 符号 | 作用 |
| --- | --- | --- |
| `single_user` | `CUtils::IsSingleSessionPerUser` | 关闭每用户单会话限制 |
| `console_policy` | `CSessionArbitrationHelper::IgnoreConsoleSessionPolicyInForce` | 忽略控制台会话策略 |
| `max_sessions` | `CSLQuery::GetMaxSessions` | 启动期会话上限设为 255 |
| `def_policy` | `CDefPolicy::Query` 的拒绝分支 | 连接时不再按 `InUse >= MaxAllowed` 拒绝 |

## 快速开始

### 1. 获取程序

从 [Releases](https://github.com/31i45/rdpmulti/releases) 下载并解压，得到单个 `rdpmulti.exe`。也可以按「从源码构建」自行生成。

### 2. 启动

双击 `rdpmulti.exe`，在 UAC 提示中选择「是」。窗口打开后会读取本机状态：

- **系统**：系统版本、架构与支持结论。
- **兼容性**：当前 `termsrv.dll` 是否已适配。
- **远程服务**：TermService 是否运行。
- **多会话补丁**：当前构建实际门禁中已生效的数量。
- **程序安装**：是否已安装到 `C:\Program Files\rdpmulti`。
- **开机自动应用**：SYSTEM 开机任务是否已注册。

### 3. 准备远程账户

点击「准备远程账户」，输入账户名和密码（默认账户名 `rdp_test`）。确认后程序会：

- 创建本地账户并加入 Remote Desktop Users（按 SID，避免系统语言差异）。账户名最多 20 个字符，支持中文。
- 开启远程桌面（`fDenyTSConnections=0`），并按实际 RDP 端口创建 `rdpmulti-RDP-TCP/UDP-<端口>` 防火墙规则（所有网络配置文件，与系统自带 RDP 规则一致）；不改系统自带规则。
- 必要时启动或重启 TermService。
- 记录首次开关状态到 `%ProgramData%\rdpmulti\prepare-state.json`，供清理时精确还原。
- 显示可连接的 `IP:端口`。请从**另一台设备**连接，不要用 localhost。

如果 TermService 被重启，之前的内存补丁会失效；重新点「一键启用」即可。

### 4. 一键启用

点击「一键启用」，程序会依次：

1. 识别当前主机，确认系统在支持范围内。
2. 检查远程桌面环境：若 RDP 未开启、端口未监听或 `termsrv.dll` 尚未加载，会自动开启 RDP、按实际端口创建 `rdpmulti-RDP-*` 防火墙规则，必要时重启 TermService 并等待模块加载。首次开关会记录到状态文件，「清理环境」会删除自建规则并还原开关。
3. 若计划缺失或与当前 `termsrv.dll` 不匹配，自动定位补丁点（必要时访问微软符号服务器）。
4. 部署到 `C:\Program Files\rdpmulti`，收紧目录 ACL，注册 SYSTEM 开机任务。
5. 立即触发该任务，以 SYSTEM 身份应用内存补丁。
6. 回读校验，状态变为「已启用」。

> 这一步不会创建账户。需要测试账户时，再使用「准备远程账户」。

### 5. 双端验证

从另一台电脑或手机用远程桌面连接 `本机IP:端口`，登录**另一个**本地账户。连上后在本机管理员 PowerShell 执行：

```powershell
qwinsta
```

应同时出现 console 与你刚连入的 `rdp-tcp#N`，且均为「运行中」。这代表多账户并发与控制台保留都生效。

![qwinsta 输出：console 会话 31i45 与 rdp-tcp#0 会话 rdp_test 同时为 Active](docs/images/dual-session.png)

上图是 Windows 11 企业版 26300.9974 上的验收记录：重启后不先打开 rdpmulti，先在桌面登录 `31i45`，再用手机以 `rdp_test` 连接 33389 端口，`console` 与 `rdp-tcp#0` 两个会话同时为 `Active`。

![手机端通过远程桌面连入后的画面：开始菜单显示远程账户 rdp_test](docs/mobile-rdp.jpg)

### 6. 清理与卸载

- 测试完成后，点「清理环境」：注销测试账户会话、删除其配置文件与账户、移除本工具加入的 Remote Desktop Users 成员关系、删除自建防火墙规则并还原 RDP 开关，最后删除状态文件。只删除由本程序创建、且账户注释仍属于本工具的账户；既有账户会保留并保留其配置。
- 如果当前通过远程桌面运行，清理会还原开关但不主动停止 TermService，避免切断你自己的会话。
- 不再使用时，先「清理环境」再点「卸载」：如果检测到尚未还原的记录，卸载会被阻止并提示先清理。卸载会删除 SYSTEM 开机任务、程序与计划文件，以及 `%ProgramData%\rdpmulti` 下的缓存与暂存数据；安装目录内如还有你放入的其它文件，会保留目录。
- 审计日志（Windows 安全日志）不会被删除，这是系统行为，程序不会尝试篡改。

### 关于开机任务

- 任务以 SYSTEM 身份在开机后约 30 秒执行 `apply`，参数显式指定 `C:\Program Files\rdpmulti\plan.json`。
- TermService 每次启动都会重新加载 `termsrv.dll`，此前的内存补丁随之消失，由该任务补偿。
- 因此**重启后 30–60 秒内**远程连接可能仍被拒绝，等一下即可。
- 任务若失败（例如 Windows 更新后二进制变化），它不会写入任何字节；状态会显示「待定位」或「0/N」（N 为该构建的门禁数量），重新点「一键启用」即可。

## 命令行（可选）

GUI 已覆盖全部生命周期；命令行仅供高级用户、自动化或故障排查使用。带参数启动时会接回父控制台，也可重定向到文件。

> 单 exe 是 GUI 子系统：在 PowerShell/cmd 里直接执行不会等待进程结束，`$LASTEXITCODE` 可能为空。自动化请用 `Start-Process -Wait -PassThru` 获取退出码，例如：`$p = Start-Process .\rdpmulti.exe -ArgumentList 'check' -Wait -PassThru; $p.ExitCode`。

```text
用法：
  rdpmulti check   [--plan <path>]
  rdpmulti resolve [--out <path>] [--pdb <file>] [--sym-dir <dir>] [--offline]
  rdpmulti apply   [--plan <path>]

退出码：0 可用 / 1 用法错误 / 2 不可用 / 3 写入失败 / 4 校验失败
```

- `check` 需要管理员：它要打开 SYSTEM 进程读取内存。
- `resolve` 默认把 `plan.json` 写到当前目录。默认符号缓存需要管理员权限收紧 ACL；普通用户请用 `--sym-dir` 指向自己的目录。
- `check` / `apply` 默认读取 **exe 同目录**的 `plan.json`，可用 `--plan` 覆盖。
- `resolve --offline` 禁止联网下载 PDB；若本地已有匹配的 PDB，仍会按 RSDS GUID/age 加载并验签。`--sym-dir` / `--pdb` 可指定已有的符号目录或 PDB 文件。
- `apply` 必须由 SYSTEM 身份执行；GUI 通过已注册的开机任务完成，无需手工使用 PsExec。

`check` 输出示例：

```text
  RDP 多会话        Windows 11 企业版 · 26300.9974 · x64

  主机  ✓ 支持（客户端版 · 企业版）
  模块  ✓ 匹配
  服务  TermService Running (NetworkService)
  补丁  4 项已应用

  结果  ✓ 可用
```

## 安全模型

- `apply` 全程零网络、零文件写入；`plan.json` 以只读方式打开。
- 写入前核对 SHA-256、映像大小、时间戳与每一项的 `expect` 字节；任一冲突即整次拒绝，不写任何字节。
- 写入期间挂起目标进程全部线程，使用 `VirtualProtectEx` 临时放开写权限，写完 `FlushInstructionCache` 并逐项回读，最后恢复原保护属性。
- 写入中途失败会逆序恢复已写内容；最坏结果是「未生效」，而不是系统损坏。
- 不写文件、不改注册表、不装服务、不加驱动、不持久化任何状态。
- 安装目录 ACL：SYSTEM / Administrators 完全控制，Users 只读，防止普通用户替换 exe 或计划。
- 账户准备会写账户、配置文件和少量注册表/防火墙状态；「清理环境」按状态文件精确还原。
- 程序不包含自动更新、遥测或隐藏联网；唯一可能的网络访问是定位阶段从微软符号服务器下载 PDB。

## 日常运维

- **系统更新后**：先看状态总览。若「兼容性」显示需重新适配或补丁为 `0/N`，点「一键启用」，程序会自动重新定位并部署。
- **更换程序版本**：直接运行新 exe 并点「一键启用」，会覆盖安装并同步计划。
- **只想看状态**：打开窗口即可；「检查」会刷新并给出结论。
- **临时恢复默认行为**：`Restart-Service TermService`，无需卸载。

## 故障排查

| 现象 | 原因与处理 |
| --- | --- |
| 远程连接报 `0x704` | 连接时策略拒绝；确认状态为「已启用」且服务之后未重启 |
| 提示连接数量已达上限 | 同上；通常是 `def_policy` 未应用 |
| 主机 ✗ 不支持 | 家庭版、非 x64、TermService 被禁用、Server，或 build < 10240 |
| 旧版本定位被拒绝 | 缺少匹配 PDB，或门禁结构无法证明；不会用扫描兜底 |
| 兼容性显示需重新适配 / 二进制已变化 | 系统更新换了 `termsrv.dll`；点「一键启用」重新定位并部署 |
| 检查提示缺少 plan.json | 默认路径为 exe 同目录；用「一键启用」重新生成或 CLI `--plan` 指定 |
| 检查需要管理员 | 以管理员身份启动 GUI 或 PowerShell |
| 服务 ✗ TermService 未运行 | 「准备远程账户」或「一键启用」会自动启动；也可手动 `Start-Service TermService` |
| `qwinsta` 无 `rdp-tcp 侦听` | RDP 未开启或服务未重启；重新执行「准备远程账户」 |
| 定位失败且无网络 | 把匹配的 PDB 放到 `--sym-dir` / 用 `--pdb` 指定；没有 PDB 时不会用扫描兜底 |
| 无法写符号缓存 | 默认缓存位于 `%ProgramData%\rdpmulti\sym`（仅管理员可写）；自定义 `--sym-dir` 时也要确保普通用户不可写 |
| 开机后短时间连不上 | 任务延迟 30 秒执行；等 30–60 秒或手动启动任务 |
| 手机端无法调出中文输入法 | RDP 不传输输入法候选窗；在远端启用触摸键盘，或外接物理键盘 |

## 卸载与恢复

1. 点「清理环境」（如果创建过测试账户），还原账户、配置文件、RDP 开关与防火墙规则。
2. 点「卸载」，删除 SYSTEM 开机任务、安装目录中的 `rdpmulti.exe` 与 `plan.json`，以及 `%ProgramData%\rdpmulti` 下的符号缓存、暂存计划与上次应用错误。
3. 如需立即消除内存补丁，执行 `Restart-Service TermService`。

卸载只删除本程序的 exe、plan、任务、缓存与暂存数据；安装目录内的其它文件会保留，目录非空时不会强制删除。你在程序之外做的手工改动不会被覆盖。

「一键启用」或 `resolve` 下载的 `%ProgramData%\rdpmulti\sym\termsrv.pdb`（约 1.8 MB）属于缓存，卸载时会一并清理；也可以随时手动删除。

## 从源码构建

需要 Rust 1.82 及以上。也可以直接使用 [Releases](https://github.com/31i45/rdpmulti/releases) 中的预编译包，无需自行构建。

```powershell
cargo build --release     # 产物 target\release\rdpmulti.exe，单文件，静态 CRT，无外部运行库依赖
cargo test                # 48 项单元测试
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

仓库结构：

```text
src/                库与主程序（host / pe / plan / resolve / apply / check ...）
src/gui/            GUI 布局、Direct2D/DirectWrite 渲染与交互
src/win/            注册表、服务、账户、防火墙、计划任务、安装与环境准备
src/bin/symprobe.rs 开发工具：枚举 PDB 符号
src/bin/disas.rs    开发工具：反汇编核对补丁点
```

## 已知限制

- 不支持同一账户的多会话（Windows 会话模型限制）。
- 每次 TermService 启动后补丁需要重新应用；开机任务负责补偿，最多有 30 秒窗口期。
- 补丁点由**本机二进制与精确符号**动态确定，不依赖硬编码版本表：RSDS → 精确 PDB → `SymFromNameW` RVA → `.pdata` 范围 → 函数内合成；PDB 或结构证明缺失则拒绝执行，不会用扫描兜底或盲目写入。
- 手机端 Windows App 无法呈现远端输入法候选窗，需在远端启用触摸键盘或外接物理键盘。

## 待办与路线图

以下为计划方向，不构成承诺；当前版本无需这些也能完整使用。

- **代码签名（计划中）**：exe 目前未签名，SmartScreen 会提示「未知发布者」。OV/EV Authenticode 证书需要身份核验和持续费用；取得证书后，发布工作流会为 `rdpmulti.exe` 签名并加时间戳，并在此处写明签名主体。在此之前，请只从 Releases 下载并核对发布的 SHA-256。
- **英文界面（计划中）**：GUI 与 CLI 目前为中文，英文翻译会作为一项独立改动加入。
- **自动化端到端验证（计划中）**：在 Windows 10/11 虚拟机中重启、连接第二个账户，并用 `qwinsta` 断言两个会话均为 Active；Windows 10 尚未在真实设备上验收。
- **跟进 Windows 更新（持续）**：补丁点每次按本机二进制动态定位；无法确认的版本会被安全拒绝。欢迎反馈具体的 `termsrv.dll` 版本。

## 许可证

MIT，见 [LICENSE](LICENSE)。
