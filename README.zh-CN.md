# rdpmulti

> [English](README.md) | 简体中文

在单台 Windows 11 上允许多个账户同时远程桌面，并保留本机控制台会话。补丁只写入运行中的 `termsrv.dll` 内存：不改磁盘文件、不改注册表、不安装服务或驱动，失败不留下副作用。

![手机端通过远程桌面连入后的画面：开始菜单显示远程账户 rdp_test](docs/mobile-rdp.jpg)

> 设计与定位细节见 [实施计划](docs/implementation-plan.md)。使用前请阅读 [免责声明](DISCLAIMER.md)。

## 使用前须知

- 仅用于你**自有或已获授权**的设备。它会改变系统默认的远程会话限制，属于非官方支持的修改。
- 系统更新后 `termsrv.dll` 会变化，需要重新生成计划；旧计划会被安全拒绝，不会误写。
- 建议先用一个**测试账户**验证（可用 `scripts\prepare-env.ps1` 一键准备），确认符合预期后再用于日常账户。
- 随时可回滚：`Restart-Service TermService` 会重建服务进程，补丁立即消失；彻底移除见「卸载与恢复」。

## 能力与边界

- 多账户并发：不同本地账户各自拥有独立的远程会话。
- 控制台保留：远程连接不会顶掉本机登录的会话。
- 磁盘零改动：`termsrv.dll` 的 SHA-256 在应用前后完全一致。
- 支持：Windows 11 客户端 x64（专业版、企业版、教育版、专业教育版、专业工作站版）。补丁点按本机 build 动态定位，不维护版本表，Windows 11 各版本均可适配。
- 不支持：同一账户多会话、家庭版、Windows 10（锚点未验证，`resolve` 会明确拒绝）、Windows Server（会话策略不同）、ARM64/x86。

## 支持范围

| 项 | 要求 |
| --- | --- |
| 系统 | Windows 11 客户端 x64（专业版、企业版、教育版、专业教育版、专业工作站版；家庭版除外） |
| 实测 | Windows 11 企业版 26300.9974 / `termsrv.dll` 10.0.26100.9949 |
| 未纳入 | Windows 10（`resolve` 拒绝并提示 `build_not_verified`）、Windows Server、ARM64/x86 |
| 权限 | `resolve` 普通用户；`check` 管理员；`apply` SYSTEM |
| 网络 | `resolve` 可选联网取 PDB；`check` / `apply` 零网络 |
| 版本适配 | 运行时识别本机 build / 架构 / 版本；按本机 PDB 符号定位，无符号时改用特征扫描，两路都无法确认即拒绝 |

## 工作原理

`resolve` 在 `termsrv.dll` 的 `.text` 中定位 4 个策略点：PDB 符号为主，特征扫描为回退，两路结果不一致时拒绝。定位结果会校验补丁点未被重定位覆盖，并连同二进制指纹写入 `plan.json`。

`apply` 以 SYSTEM 身份读取计划，逐项核对原始字节，挂起目标进程线程后写入并回读；任何一步失败即逆序回滚。

| 门 | 符号 | 作用 |
| --- | --- | --- |
| `single_user` | `CUtils::IsSingleSessionPerUser` | 关闭每用户单会话限制 |
| `console_policy` | `CSessionArbitrationHelper::IgnoreConsoleSessionPolicyInForce` | 忽略控制台会话策略 |
| `max_sessions` | `CSLQuery::GetMaxSessions` | 启动期会话上限设为 255 |
| `def_policy` | `CDefPolicy::Query` 的拒绝分支 | 连接时不再按 `InUse >= MaxAllowed` 拒绝 |

## 前置条件

在目标机上按顺序确认三件事。缺任何一项，补丁打上了也连不进来。

### 1. 系统可用

先在目标机得到 `rdpmulti.exe`：按「[从源码构建](#从源码构建)」生成 `target\release\rdpmulti.exe`（已有他人构建的同架构二进制也可直接使用）。

管理员 PowerShell 中跑一次体检（此时还没有计划也没关系，主机行会给出结论）：

```powershell
.\target\release\rdpmulti.exe check
```

`主机` 行出现 `✓ 支持（客户端版 · …）` 才继续；显示 `✗` 时按提示处理（Server / 家庭版 / 非 x64 / 系统版本过低均不支持）。此时还没有计划，退出码为 `2`、`模块` 行提示缺少 plan.json，属于正常现象。

### 2. 开启远程桌面

推荐用图形界面：`设置 → 系统 → 远程桌面 → 打开`。

等价的 PowerShell（管理员）：

```powershell
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections -Value 0 -Type DWord
Enable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP
Enable-NetFirewallRule -Name RemoteDesktop-UserMode-In-UDP
Restart-Service TermService -Force
```

确认监听（默认端口 3389；若改过端口，从注册表读取后替换）：

```powershell
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' PortNumber).PortNumber
Get-NetTCPConnection -LocalPort 3389 -State Listen
qwinsta      # 应出现 rdp-tcp … 侦听
```

### 3. 准备远程账户

- 必须**有密码**的本地账户；远程登录不能是空密码。
- 加入 `Remote Desktop Users` 组（按 SID 操作，避免系统语言差异）：

```powershell
$g = Get-LocalGroup -SID 'S-1-5-32-555'
Add-LocalGroupMember -Group $g -Member '你的账户名'
```

- 并发要求**不同账户**：同一账户的第二个远程连接仍会顶掉第一个（Windows 会话模型限制）。
- 可选的自动化：`scripts\prepare-env.ps1` 会一次完成上面第 2、3 步并创建远程桌面账户。账户名交互输入，直接回车使用默认的 `rdp_test`，也可用 `-TestUser 名字` 指定；若输入的是已存在的账户，脚本只把它加入组，清理时不会删除它。`-Remove` 可完整还原（含账户、配置文件、注册表项、防火墙与 RDP 开关）。

## 生命周期脚本一览

| 阶段 | 命令（管理员 PowerShell） |
| --- | --- |
| 准备环境 / 创建远程账户 | `scripts\prepare-env.ps1`（可加 `-TestUser 名字`） |
| 部署并立即生效 | `scripts\install.ps1 -RunNow` |
| 查看当前状态 | `rdpmulti check` |
| 卸载程序与开机任务 | `scripts\install.ps1 -Uninstall` |
| 清理测试环境 | `scripts\prepare-env.ps1 -Remove` |

所有脚本都会先打印免责声明并要求回车确认；自动化场景可加 `-Yes` 跳过确认。

## 快速开始（三条命令）

在仓库目录或解压后的发布包目录执行。`prepare-env` 与 `install` 需管理员，`resolve` 普通用户即可。

```powershell
# 1) 准备环境：创建远程账户、开启远程桌面与防火墙（账户名可交互指定）
powershell -ExecutionPolicy Bypass -File scripts\prepare-env.ps1

# 2) 生成计划并部署（源码构建时把 $exe 换成 .\target\release\rdpmulti.exe）
$exe = '.\rdpmulti.exe'
& $exe resolve --out plan.json
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -RunNow

# 3) 完成下面的「双端验证」后，清理测试环境
powershell -ExecutionPolicy Bypass -File scripts\prepare-env.ps1 -Remove
```

`resolve` 必须在本机执行：它按本机 `termsrv.dll` 的版本下载对应 PDB、生成 `plan.json`。**同一份 x64 exe 适用于所有受支持的 Windows 11 版本，不需要按系统版本重新编译**；换机器或 Windows 更新后重跑 `resolve` 即可。

`-RunNow` 结束时打印 `check exit=...`：`0` 表示补丁已生效（`4 项已应用`）。若提示二进制已变化或缺少计划，重新执行第 2 步的 `resolve` 再重跑安装。

不想立刻应用、只注册任务时，去掉 `-RunNow`，随后手动执行：

```powershell
Start-ScheduledTask -TaskName rdpmulti
& 'C:\Program Files\rdpmulti\rdpmulti.exe' check
```

接着做**双端验证**（不要用 localhost）：

```powershell
qwinsta    # 记录当前只有 console 一个「运行中」
```

从另一台电脑或手机用远程桌面连接 `本机IP:端口`，登录**另一个**本地账户；连上后在本机再执行：

```powershell
qwinsta    # 应同时出现 console 与你刚连入的 rdp-tcp#N，均为「运行中」
```

两者同时为「运行中」即代表多账户并发与控制台保留都生效。

### 关于开机任务

- 任务以 SYSTEM 身份在开机后约 30 秒执行 `apply`，参数显式指定 `C:\Program Files\rdpmulti\plan.json`。
- TermService 每次启动都会重新加载 `termsrv.dll`，此前的内存补丁随之消失，由该任务补偿。
- 因此**重启后 30–60 秒内**远程连接可能仍被拒绝，等一下或手动 `Start-ScheduledTask -TaskName rdpmulti`。
- 任务若失败（例如 Windows 更新后二进制变化），它不会写入任何字节；此时运行 `check` 会显示 `0/4` 或 `二进制已变化`，按「故障排查」处理。

## 临时试用（不安装）

只想试一次、不注册开机任务时，可用 SYSTEM 方式直接运行：

```powershell
# 需要 Sysinternals PsExec
psexec -s -h .\target\release\rdpmulti.exe apply --plan .\plan.json
```

`apply` 也可以由任一 SYSTEM 上下文（例如你自己创建的计划任务）调用；它不依赖安装目录。注意这种方式在 TermService 下次启动后失效。

## 命令参考

```text
用法：
  rdpmulti check   [--plan <path>]
  rdpmulti resolve [--out <path>] [--pdb <file>] [--sym-dir <dir>] [--offline]
  rdpmulti apply   [--plan <path>]

退出码：0 可用 / 1 用法错误 / 2 不可用 / 3 写入失败 / 4 校验失败
```

- `check` 需要管理员：它要打开 SYSTEM 进程读取内存。
- `resolve` 普通用户即可；默认把 `plan.json` 写到当前目录。
- `check` / `apply` 默认读取 **exe 同目录**的 `plan.json`，可用 `--plan` 覆盖。
- `resolve --offline` 强制只走特征扫描；`--sym-dir` / `--pdb` 可指定已有的符号目录或 PDB 文件。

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

## 日常运维

- **系统更新后**：先 `check`。若提示二进制变化或 `0/4`，在本机重新 `resolve --out plan.json`，再跑一次 `install.ps1` 覆盖安装（会重注册任务）。
- **更换二进制版本**：重新构建后重跑 `install.ps1` 即可覆盖并同步计划。
- **只想看状态**：管理员执行 `check`，退出码可直接用于脚本判断。
- **临时恢复默认行为**：`Restart-Service TermService`，无需卸载。

## 故障排查

| 现象 | 原因与处理 |
| --- | --- |
| 远程连接报 `0x704` | 连接时策略拒绝；确认 `check` 为「4 项已应用」且服务之后未重启 |
| 提示连接数量已达上限 | 同上；通常是 `def_policy` 未应用 |
| `主机 ✗ 不支持` | 家庭版、非 x64、TermService 被禁用；Server 与 Windows 10 不在支持范围 |
| `resolve` 报 `build_not_verified` | Windows 10 的补丁锚点尚未验证，当前只支持 Windows 11；可提供 Windows 10 设备协助扩展 |
| `模块 ✗ 不匹配` / `二进制已变化` | 系统更新换了 `termsrv.dll`；重新 `resolve` 并 `install` |
| `check` 提示缺少 plan.json | 默认路径为 exe 同目录；用 `--plan` 指定或重新安装 |
| `check` 需要管理员 | 用「以管理员身份运行」的 PowerShell |
| `服务 ✗ TermService 未运行` | `apply` 会自动启动它；也可手动 `Start-Service TermService` |
| `qwinsta` 无 `rdp-tcp 侦听` | RDP 未开启或服务未重启；见「前置条件 2」 |
| `resolve` 失败且无网络 | 加 `--offline` 走扫描；或把 PDB 放到 `--sym-dir` / 用 `--pdb` 指定 |
| `resolve` 无法写符号缓存 | 用 `--sym-dir` 指向可写目录（如 `%LOCALAPPDATA%\rdpmulti\sym`） |
| `apply` 退出码 2 | 非 SYSTEM 身份；用 `psexec -s -h` 或 `Start-ScheduledTask -TaskName rdpmulti` |
| 开机后短时间连不上 | 任务延迟 30 秒执行；等 30–60 秒或手动启动任务 |
| PowerShell 5.1 中文乱码 | 脚本已按 UTF-8 显式解码 exe 输出，不依赖控制台代码页；手工捕获时先执行 `[Console]::OutputEncoding=[Text.Encoding]::UTF8` |
| 手机端无法调出中文输入法 | RDP 不传输输入法候选窗；在远端启用触摸键盘，或外接物理键盘 |

## 卸载与恢复

```powershell
# 1) 移除程序与开机任务
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Uninstall

# 2) 消除内存补丁（服务进程重建）
Restart-Service TermService

# 3) 若曾用准备脚本创建账户：删除账户并还原防火墙与 RDP 开关
powershell -ExecutionPolicy Bypass -File scripts\prepare-env.ps1 -Remove
```

两步脚本都会先打印免责声明并要求回车确认；自动化场景加 `-Yes`。`-Remove` 会按状态文件记录的账户名清理，只删除由脚本创建的账户，既有账户会保留并在输出中说明。

`C:\ProgramData\rdpmulti\sym\termsrv.pdb` 是符号缓存（约 1.8 MB），不需要时可手动删除。

## 从源码构建

需要 Rust 1.80 及以上。也可以直接使用 [Releases](https://github.com/31i45/rdpmulti/releases) 中的预编译包，无需自行构建。

```powershell
cargo build --release     # 产物 target\release\rdpmulti.exe，约 410 KB，无运行时依赖
cargo test                # 34 项单元测试
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

仓库结构：

```text
src/                库与主程序（host / pe / plan / resolve / apply / check ...）
src/bin/symprobe.rs 开发工具：枚举 PDB 符号
src/bin/disas.rs    开发工具：反汇编核对补丁点
scripts/            prepare-env.ps1（环境准备/清理）、install.ps1（安装/卸载）
```

## 已知限制

- 不支持同一账户的多会话（Windows 会话模型限制）。
- 每次 TermService 启动后补丁需要重新应用；开机任务负责补偿，最多有 30 秒窗口期。
- 补丁点由**本机二进制与对应符号**动态确定，不依赖硬编码版本表：符号可用时按符号定位，不可用时按特征扫描；两路都无法确认则拒绝执行，不会盲目写入。
- 手机端 Windows App 无法呈现远端输入法候选窗，需在远端启用触摸键盘或外接物理键盘。

## 许可证

MIT，见 [LICENSE](LICENSE)。
