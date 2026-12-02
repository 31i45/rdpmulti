# rdpmulti 实施计划（v3）

## 1. 摘要

目标：在单台 Windows 上实现**多账户并发 RDP + 控制台会话保留**，开机自动生效，Windows 更新后能重新定位；并且**先识别主机版本与场景，再决定能做什么、怎么做**。

交付物：

| 交付 | 形态 |
|---|---|
| `rdpmulti.exe` | 单二进制，`check` / `resolve` / `apply` 三个子命令 |
| `plan.json` | 唯一数据契约，`resolve` 生成、`apply` 消费（`apply` 零网络、零符号） |
| `scripts/prepare-env.ps1` | S0 环境准备（启用 RDP、防火墙、测试账户），带 `-Remove` |
| `scripts/install.ps1` | S4 安装与 SYSTEM 开机任务注册，带 `-Uninstall` |
| `src/bin/symprobe.rs` | 开发期符号探测（不安装、不进安装包） |
| 源码 | 单 crate，约 1000 行 |

三条约束不变：只改运行中内存、不落盘不改注册表；`resolve` 与 `apply` 彻底分离；失败无声且无损。

首版范围：**多账户并发 + 控制台保留**，不做同账户多会话。

本版（v3）相对 v2 的两处实质修改：

1. **定位不再是"双路必须一致"**：符号与扫描是两条**可独立成立**的路径，按可用性选择；只有两者都产出结果且不一致时才 `Unsupported`。符号服务器不可达时，扫描路径是一等路径，不是降级异常。
2. **新增主机识别层**：所有命令先构建 `HostProfile`（系统版本、UBR、版本类型、架构、termsrv 身份、服务形态），再由它与场景矩阵决定行为，而不是假设"这是一台支持 RDP 的 x64 客户端"。

---

## 2. 本机实测事实

| 项 | 实测值 |
|---|---|
| 系统 | Windows 11 企业版，Build 26300，UBR 9974，DisplayVersion 26H2，EditionID `Enterprise`，ProductType 1（支持 RDP 主机） |
| 版本字段陷阱 | `HKLM\…\CurrentVersion\ProductName` 实测为 **"Windows 10 Enterprise"**（Windows 11 一直沿用该值）→ 不能拿 ProductName 判版本，只能 `CurrentBuild ≥ 22000` + `DisplayVersion` |
| 目标模块 | `C:\Windows\System32\termsrv.dll`，1,327,104 字节，版本 10.0.26100.9949 |
| SHA256 | `78A3819896BD4A43D696E41A7E7610213E2B4E686D27D5B092869DBCB36910C7` |
| 完整性 | 与 `WinSxS\…_10.0.26100.9818` 组件副本哈希一致 → **未被第三方改写** |
| PE | ImageBase `0x180000000`；`.text` `0x1000` / VSize `0xd663c`；`.rdata` `0xd9000`；`.data` `0x130000`；`.pdata` `0x136000`；`.reloc` `0x146000` size `0x25d4`（4726 条） |
| 调试目录 | RVA `0x1177E0`；`termsrv.pdb`，GUID `7768F6CC-2D68-8C3A-1381-D512BCF27830`，Age 1 |
| 导出表 | 仅 `ServiceMain`(0x38750)、`SvchostPushServiceGlobals`(0x39180) → 导出表不能当锚点 |
| 符号服务器 | 当前可达：`302 → 200`，`termsrv.pdb` 1,855,488 字节，`MSF 7.00`，`Last-Modified 2026-10-29`，connect 0.95s |
| 符号缓存 | 本机无 `C:\Symbols`、无 `…\dbg\sym` |
| TermService | `Start=3`(Manual)，`Type=0x20`，`NT AUTHORITY\NetworkService`，`svchost -k NetworkService`，`ServiceDllUnloadOnStop=1`，当前 Stopped |
| RDP 开关 | `fDenyTSConnections=1`；无组策略覆盖 |
| 防火墙 | `RemoteDesktop-UserMode-In-TCP` / `-UDP` 存在但 Disabled |
| 监听 | 3389 未监听；`qwinsta` 仅 console(ID 1, Active) |
| 身份 | 当前 shell 未提权；操作账户属于 Administrators 组 |
| 虚拟化安全 | VBS 运行中；HVCI 开启；CodeIntegrity enforced |
| 工具链 | rustc/cargo 1.99.1；MSVC 14.51 BuildTools；PsExec 可用 |
| 网络地址 | 以太网与 WLAN 各有一个局域网地址；另有 VMware 虚拟网卡（具体地址已隐去） |
| 历史残留 | `C:\Program Files\RDP Wrapper\` 仅 4 个 DLL，无 ini、无服务、未生效 |

静态预探测（只读，扫描路径的交叉校验锚点）：

| 策略字符串 | 位置 | 发现 |
|---|---|---|
| `fSingleSessionPerUser`(UTF-16) | `.rdata` `0x1128A8` | 4 处 RIP-relative `LEA`：`0xAC616`、`0xAC6EC`、`0xCD94B`、`0xCD9BD` |
| `LocalOnly`(UTF-16) | `.rdata` `0x114222` | 无直接 `LEA`、无绝对指针 → 需换锚点（策略名表 / 调用点邻域） |
| `fDenyTSConnections` / `MaxInstanceCount` | 本 DLL 不存在 | 由 SL 策略在其它路径处理 |
| `Terminal Services`(UTF-16) | `0xF177E`、`0xF3A6E` | 2 处 |
| 上述 4 个 `LEA` 站点 | `.text` | 均不被 `.reloc` 覆盖 → 磁盘字节 = 内存字节，`expect` 可信 |

---

## 3. 关键推论

1. **定位必须是"两条腿"而不是"一条腿加拐杖"**：符号可用时用它，不可用时扫描照样能独立得出结论；两条都有结论才做一致性校验。符号通路依赖外部网络手段，不能写进默认假设。
2. **符号只解决"在哪个函数"，不解决"改哪条指令"**：函数内的具体指令仍要靠反汇编定位（`iced-x86`）。所以 `disasm` 是两条路径的公共部件，不是备份。
3. **`.reloc` 决定 `expect` 是否可信**：4726 条重定位。op 站点若被覆盖，内存字节必然 ≠ 磁盘字节。生成 op 时必须以"站点不被 `.reloc` 覆盖"为硬条件。
4. **`ServiceDllUnloadOnStop=1` + Manual 启动**：服务停止即丢补丁，`apply` 必须先确保服务运行且 `termsrv.dll` 已加载。
5. **主机形态决定能否打补丁**：家庭版无 RDP 主机、Server 会话策略不同、x86/ARM64 不在范围、服务被禁用则无从加载。这些必须在动手前判定，而不是写完才失败。
6. **HVCI 开启不阻止用户态写入**，但 Defender/EDR 可能对"写 svchost 代码段"告警。策略：失败即回滚、不申请可执行内存、不注入线程。

---

## 4. 设计决策

| 编号 | 决策 | 理由 |
|---|---|---|
| D1 | 定位按能力选择：本地缓存 PDB → 联网 PDB → 纯扫描；每路独立成立 | 网络手段随时可能失效 |
| D2 | 两路都有结果且 RVA 不一致 → `Unsupported`；只有一路有结果 → 采用并标注 `locator` | 交叉校验只在有意义时生效，不制造假失败 |
| D3 | `plan.json` 记录 `locator`（`symbol` / `scan` / `symbol+scan`） | 便于复现问题时区分来源 |
| D4 | `--offline` 强制零网络；符号缓存固定在 `%ProgramData%\rdpmulti\sym` | 缓存跨用户可用；离线可重建 plan |
| D5 | 新增 `host.rs`：`HostProfile` 在每条命令开始时构建，并决定分支 | 版本识别是一切场景判断的前置 |
| D6 | `plan.json` 增加 `pdb{name,guid,age}`、`timestamp`/`checksum`/`size` | 追溯定位来源；防热修复挂起时磁盘/内存不一致 |
| D7 | op 站点必须 reloc-free（resolve 断言；apply 只比对非重定位字节） | 见推论 3 |
| D8 | `apply` 幂等：当前字节等于 `bytes` 也视为一致 | 开机任务可能重复执行 |
| D9 | `apply` 负责确保 TermService 运行（必要时 `StartService` + 轮询模块加载） | 见推论 4 |
| D10 | 手写参数解析，不引入 `clap`；不加第四个子命令 | 依赖预算只有 `windows-sys`/`iced-x86`/`serde_json` |
| D11 | 退出码 `0/2/3/4`，另加 `1` = 用法错误 | 脚本需区分"系统不支持"与"工具没跑起来" |
| D12 | 回滚 = `Restart-Service TermService`（重载原始 DLL） | 不新增 `revert` 子命令 |
| D13 | 不复用、不改动 `C:\Program Files\RDP Wrapper\` 残留 | 不把第三方二进制引入信任链 |

---

## 5. 阶段计划

### S0 环境准备（需管理员，一次性）

`scripts/prepare-env.ps1`：

```powershell
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0 -Type DWord
Enable-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP','RemoteDesktop-UserMode-In-UDP'
Start-Service TermService
Get-NetTCPConnection -LocalPort 3389 -State Listen
$pw = Read-Host -AsSecureString '测试账户密码（不可为空）'
New-LocalUser -Name rdp_test -Password $pw -PasswordNeverExpires
Add-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-555') -Member rdp_test
```

- `-Remove`：删 `rdp_test`、还原防火墙、`Stop-Service TermService`、`fDenyTSConnections=1`。
- 判据：3389 `Listen`；用本机局域网 IP（**不是 localhost**）连一次，记录基线失败形态与 `qwinsta` 输出。
- 密码必须非空；不进 Administrators；验收后立即 `-Remove`。

### S1 定位与可行性

**S1.0 符号探测（若网络可达）**

`src/bin/symprobe.rs`（开发期 bin，约 80 行，仅 `dbghelp`）：

- `SymInitializeW(GetCurrentProcess(), L"srv*C:\\ProgramData\\rdpmulti\\sym*https://msdl.microsoft.com/download/symbols", FALSE)`
- `SymLoadModuleExW(..., termsrv.dll 路径, NULL, 0, 0, ...)`
- 枚举 public symbol，按正则筛选打印 `name → RVA`：
  `DefPolicy|LocalOnly|SingleSession|MaxInstance|SessionCount|CSLQuery|CEnforcement|CTerminalServer|CSessionArbitration`
- 产出「符号清单」。若一个都不命中，记录"符号不可用作主锚"，S1.1 直接走扫描路径——**这不是失败**。

**S1.1 静态定位（只读）**

三组门，每门至少两条独立锚：

| 门 | 语义 | 符号锚（S1.0 结果） | 扫描锚 |
|---|---|---|---|
| G1 LocalOnly | 本机会话/控制台并发限制 | 相关函数名 | `LocalOnly`(0x114222) 引用链 / `RestrictRemoteClients` |
| G2 DefPolicy | SL 策略结果（拒绝 RDP 连接） | 策略判定函数名 | `Terminal Services`(0xF177E/0xF3A6E) 邻域调用 |
| G3 MaxSessions | 会话数上限（含 console 计数） | 会话计数函数名 | `fSingleSessionPerUser` 的 4 个 `LEA` 站点邻域 |

每候选记录：`rva`、原始字节、长度、reloc 覆盖、所属函数（符号名或 `.pdata` 边界）。

**S1.2 动态试写（需 SYSTEM）**

临时脚本 `%TEMP%\spike.ps1`（不提交、用完删除），`psexec -s -h` 调用，参数 `-Rva <hex> -Bytes <hex>`；固定行为：读原始字节落快照 → `VirtualProtectEx` → 写 → 回读 → 由调用方决定还原。

- 判据：控制台保持 Active，且 `rdp_test` 从局域网连入后 `qwinsta` 出现**第二个 Active**。
- 每次只改一个站点；失败立刻还原再试；绝不叠加。

**S1.2 实测结论（2026-12-02，Windows 11 企业版 26300.9974）**

前三门（`single_user` / `console_policy` / `max_sessions`）写入后连接仍被拒绝，客户端提示
「与此计算机的连接数量是有限的，现在已经使用所有连接」（0x704），`qwinsta` 中 `rdp_test`
会话未建立。定位过程与结论：

- `CSLQuery::GetMaxSessions` 全模块只有 **1 个调用点**（0xA8CDE，服务初始化期），其返回值被
  缓存；服务启动后才打补丁无法改变缓存值 → 该门对「启动后才 apply」的时序无效。
- 真正的连接期判决在 `CDefPolicy::Query`（0xA9730）：它比较 `[this+63C]`（InUse）与
  `[this+638]`（MaxAllowed），相等即返回 `0xD00A0013`；该 HRESULT 正是
  `CSessionArbitrationDesktop::QuerySessionLimit` 判定的「连接数上限」。
  日志字面量 `CDefPolicy::Query called - InUse=%d, MaxAllowed=%d` 与
  `FAILED - License not available` 固化语义，可作扫描锚。
- 新增第 4 门 `def_policy`：在 0xA9787 把 `jne`（75）改为 `jmp`（EB，位移字节沿用 0x14），
  无条件放行，1 字节、reloc-free。
- 实测：写入 4/4 后，手机端以 `rdp_test` 连入成功（ID 4），本机 `console` 会话保持
  `运行中` 未被顶掉；手机端退出后该会话转为 `断开`（RDP 正常保留行为）。
- 结论：`max_sessions` 保留为纵深防御（若未来能在初始化前 apply 则生效），真正生效的是
  `def_policy`。

**S1.3 冻结与双路对照**

产出「S1 结论表」：最终 op 列表（2–4 项）、`rva/expect/bytes`、对应门、来源（symbol/scan）、验证记录。

同时记录：同一批门在"符号可用"与"符号不可用"两种条件下是否得到**相同 RVA**。若不同，说明扫描锚不可靠，S3 必须以扫描结果为准并收紧锚点——这条结论直接决定 S3 的默认顺序。

失败处理：三组门无法组合出可验证结果时**停止**并回报，不进入 S2 之后阶段。

**S1.3 结论表（实测冻结）**

| 门 | RVA | 原字节 | 写入 | 来源 | 作用 |
|---|---|---|---|---|---|
| `single_user` | 0xAC534 | `48 8B C4 48 89 58 08` | `C7 01 00 00 00 00 31 C0 C3 90 90` | symbol+scan | 同账户多会话 |
| `console_policy` | 0xCD654 | `48 89 4C 24 08 55` | `B8 01 00 00 00 C3` | symbol+scan | 允许控制台与远程并存 |
| `max_sessions` | 0xB9D18 | `48 89 5C 24 18 55` | `C7 02 FF 00 00 00 31 C0 C3 90 90` | symbol+scan | 会话上限 255（启动期） |
| `def_policy` | 0xA9787 | `75 14` | `EB`（位移沿用 `14`） | symbol+scan | 连接期放行 InUse==MaxAllowed |

双路一致性：符号锚与扫描锚在四条门上都得到同一 RVA（`resolve --offline` 清空缓存后复现同一 op 集）。

### S2 骨架 + `host` + `apply`/`check`/`report`（约 420 行）

先做执行侧，输入用 S1.3 手写的 `plan.json`。

| 文件 | 职责 | 关键接口 |
|---|---|---|
| `src/main.rs` | 解析参数、构建 `HostProfile`、分派、退出码 | `fn main() -> ExitCode` |
| `src/cli.rs` | `Command::{Check,Resolve,Apply}`；`--plan` `--out` `--pdb` `--sym-dir` `--offline` | `fn parse(args)->Result<Invocation,Usage>` |
| `src/host.rs` | 主机画像与场景判定 | `HostProfile::detect()`、`fn verdict(&self)->Verdict` |
| `src/plan.rs` | schema 1 反序列化、校验 | `Plan::load`、`Plan::validate(&HostProfile,&Parsed)` |
| `src/pe.rs` | 自写 PE 解析：节表、`.reloc`、DebugDir、版本资源 | `offset_of`、`reloc_covers`、`in_text` |
| `src/proc.rs` | SCM 查 TermService PID；枚举模块；校验 SYSTEM | `term_service_pid()`、`loaded_termsrv(pid)`、`is_system()` |
| `src/mem.rs` | 打开/读/写/改保护/回滚 | `ProcMem::open`、`read`、`write_with` |
| `src/apply.rs` | 校验链 → 幂等 → 顺序写 → 回读 → 回滚 | `run(&HostProfile,&Plan)->Outcome` |
| `src/check.rs` | 只读三态 + 主机画像 | `run(&HostProfile,&Plan)->State` |
| `src/errors.rs` | 错误枚举 + 退出码 | `fn code(&self)->i32` |
| `src/report.rs` | 固定版式 | `print(&Report)` |

执行侧硬规则（写死，不做开关）：非 SYSTEM 不 `apply`、非管理员不 `check`；必须是承载 TermService 的 svchost 且模块路径规范化后为 `C:\Windows\System32\termsrv.dll`；任一 op 不在 `.text` 或落在 reloc 覆盖范围 → 整次拒绝；任一 op 当前字节 ∉ {`expect`,`bytes`} → 整次拒绝、一个不写；写完 `FlushInstructionCache` 并回读，不一致逆序回滚（退出码 3）；任一 op 失败不继续。

单测（只读本机 DLL）：PE 解析断言 `.text` RVA=0x1000、reloc=4726；`plan` 校验 4 类拒绝；`HostProfile` 场景判定表驱动用例；报告 golden。

### S3 `resolve`（约 620 行）

| 文件 | 职责 |
|---|---|
| `src/sym.rs` | `SymInitializeW`/`SymLoadModuleExW`/`SymFromNameW`/`SymEnumSymbolsW`；缓存与离线 |
| `src/disasm.rs` | `iced-x86` 扫描 `.text`，按门匹配指令形状（两路共用） |
| `src/resolve.rs` | 读文件 → `pe` → 定位 → 生成 ops → 写出 |

定位顺序（能力驱动，不是硬性依赖）：

```
1. 本地缓存/指定目录有 PDB？ ──是──► 符号取函数 RVA ──┐
2. 允许联网且符号服务器可达？ ─是──► 符号取函数 RVA ──┤
                                                      ├─► disasm 在函数内定位指令 ──► ops(symbol)
3. 否则 ──► 纯扫描按指令形状+字符串锚定位 ──► ops(scan) ┘
4. 两路都产出：RVA 全等 → locator="symbol+scan"；不等 → Unsupported
```

约束：

- 每组门必须唯一命中；0 命中或多解 → `Unsupported(reason)`，**不写文件**；
- `expect` 从磁盘文件读出写入 plan，`apply` 不做"首次运行学基线"；
- 定位过程只读目标文件；`--offline` 时不发起任何网络请求；
- 打印「门 → 来源 → 符号名 → rva → 期望字节」，供人工比对；
- 验收：输出与 S1.3 一致；`--offline`（有缓存）与联网输出逐字节一致；清空缓存后 `--offline` 走扫描仍能复现同一 op 集。

### S4 安装与开机任务（需管理员）

`scripts/install.ps1`：

1. 建 `C:\Program Files\rdpmulti\`，放入 `rdpmulti.exe` 与 `plan.json`；
2. ACL：关闭继承；`SYSTEM`/`Administrators` 完全控制；`Users` 只读；
3. 注册任务：`/RU SYSTEM /RL HIGHEST /SC ONSTART /DELAY 0000:30 /TN rdpmulti`，动作 `rdpmulti.exe apply --plan "C:\Program Files\rdpmulti\plan.json"`；
4. `-Uninstall`：删任务 + 删目录（单一路径）。

判据：重启后 `rdpmulti check` 得 `Applied`；第二账户连入后 `qwinsta` 两个 Active。

### S5 验收

| 场景 | 操作 | 期望 |
|---|---|---|
| 基线 | 补丁前 `rdp_test` 连本机局域网 IP | 控制台被顶或拒绝 |
| 应用 | `rdpmulti apply` | 退出码 0；`补丁 N 项已应用` |
| 并发 | 控制台保持 + 远程连入 | `qwinsta` 两 Active |
| 幂等 | 再次 `apply` | 退出码 0，不重复写 |
| 离线 resolve | `resolve --offline`（有缓存） | 与联网输出逐字节一致 |
| 无缓存离线 | 清缓存 + `--offline` | 走扫描，与 S1.3 一致才写文件 |
| 主机版本 | `rdpmulti check` | 打印版本/UBR/架构/服务形态 |
| 版本错配 | 篡改 plan.sha256 | 退出码 4，提示重跑 resolve |
| 身份拒绝 | 普通用户跑 `apply` | 退出码 2 |
| 回滚 | `Restart-Service TermService` 后再连 | 恢复基线失败形态 |
| 客户端复核 | 手机 RDP 连本机局域网 IP | 与控制台并存 |

**S5 验收结果（2026-12-02 实测，全部通过）**

| 场景 | 实测 |
|---|---|
| 基线 | 未打补丁时 `rdp_test` 连接被拒（客户端提示连接数已达上限）；`check` 退出码 2 |
| 应用 | `apply` 退出码 0，`4 项已应用`；服务 Running |
| 并发 | 手机连入后 `qwinsta` 同时出现 `console <本机账户> 运行中` 与 `rdp-tcp#0 rdp_test 运行中` |
| 幂等 | 再次 `apply` 退出码 0，输出 `4 项已是目标值` |
| 离线 resolve | 清空缓存后 `resolve --offline` 与联网结果 op 集逐字节一致 |
| 无缓存离线 | 走扫描路径，与符号路径 RVA 完全一致后才落盘 |
| 主机版本 | `check` 头部：`Windows 11 企业版 · 26300.9974 · x64` |
| 版本错配 | 篡改 `sha256` 后 `check` 退出码 4，提示重跑 resolve |
| 身份拒绝 | 普通用户 `check` / 非 SYSTEM `apply` 均退出码 2 |
| 回滚 | `Restart-Service TermService` 后 `check` 变 `0/4`（退出码 2），再 `apply` 恢复 `4/4` |
| 客户端复核 | 手机 Windows App 连 `本机局域网 IP:<RDP 端口>` 成功，控制台未被顶掉 |
| 安装 | `C:\Program Files\rdpmulti` + SYSTEM 开机任务；重启后 +30s 自动 `apply`，`check` 为 `4/4` |

验证脚本：`target\admin-verify.ps1`（5 项断言，输出 `通过 5/5`）。

---

## 6. 主机版本识别与场景矩阵

`HostProfile` 字段（全部来自注册表/PE/进程 API，不依赖 WMI）：

| 字段 | 来源 |
|---|---|
| `build` / `ubr` | `RtlGetVersion` 取 build + `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR`（实测 26300 / 9974） |
| `edition` | `…\CurrentVersion\EditionID`（实测 `Enterprise`） |
| `product_type` | `GetProductInfo` / `ProductType`（1 = 客户端，≠1 = 服务器） |
| `os_name` | **不用 `ProductName`**（本机实测写着 "Windows 10 Enterprise"）；按 `build ≥ 22000` 判 Windows 11，否则 Windows 10 |
| `arch` | 当前进程架构 + `termsrv.dll` 的 `IMAGE_FILE_MACHINE` |
| `termsrv_version` / `sha256` / `timestamp` / `checksum` / `size` | 文件版本资源 + 文件哈希 + PE 头 |
| `pdb{name,guid,age}` | 调试目录 |
| `service{start_type, account, unload_on_stop, state}` | SCM + `TermService\Parameters` |
| `rdp{deny_ts, listener, session_count}` | 注册表 + `Get-NetTCPConnection` 等价 API + `WTSEnumerateSessions` |

判定与行为：

| 主机场景 | 检测 | 行为 |
|---|---|---|
| 客户端版 + x64 + 可定位 | `product_type=1`、`arch=x64`、resolve 有结果 | 正常 `resolve`/`apply`（本机即此档：26300.9974 / Enterprise / x64） |
| Windows 10 客户端 | `build < 22000` | 允许，但 resolve 需单独确认锚点；未验证前返回 `Unsupported(build_not_verified)` |
| 家庭版 | `edition ∈ {Core, CoreSingleLanguage}` | `2` `Unsupported(home_no_rdp_host)`，不尝试打补丁 |
| 服务器版 | `product_type≠1` | `2` `Unsupported(server_not_in_scope)`（v1 不承诺） |
| x86 / ARM64 | PE machine 或进程架构 | `2` `Unsupported(arch)` |
| TermService 被禁用 | `start_type=4` | `2` `Unsupported(service_disabled)` |
| 服务未运行但可启动 | `state≠Running` 且 `start_type≠4` | `apply` 负责启动并等模块加载 |
| `ServiceDllUnloadOnStop=0` | `Parameters` | 正常执行，报告中注明补丁跨服务重启保留 |
| 系统已更新 | `sha256` 与 plan 不符 | `4`，提示重跑 `resolve` |
| 构建未知且定位失败 | resolve | `2` `Unsupported(build_not_located)` |

`check` 的固定版式随之扩展（仍一行为一事实）：

```
  RDP 多会话                 Windows 11 企业版 · 26300.9974 · x64

  主机     ✓ 支持（客户端版，ProductType 1）
  模块     ✓ 匹配
  服务     TermService Running (NetworkService)
  补丁     3 项已应用
  结果     ✓ 可用
```

---

## 7. 文件结构

```
d:\VSCode\rdpmulti\
├─ Cargo.toml
├─ .gitignore
├─ plan.json
├─ scripts\
│  ├─ prepare-env.ps1
│  └─ install.ps1
└─ src\
   ├─ main.rs  cli.rs  errors.rs  report.rs
   ├─ host.rs  plan.rs  pe.rs  proc.rs  mem.rs
   ├─ apply.rs check.rs
   ├─ resolve.rs sym.rs disasm.rs
   └─ bin\symprobe.rs        # 开发期，不安装
```

依赖（版本以 `cargo add` 实际解析为准）：

```toml
[dependencies]
windows-sys = { version = "0.6", features = [
  "Win32_Foundation", "Win32_Security", "Win32_System_Threading",
  "Win32_System_Memory", "Win32_System_Services", "Win32_System_Diagnostics_ToolHelp",
  "Win32_System_Diagnostics_Debug", "Win32_System_LibraryLoader", "Win32_System_Registry",
  "Win32_System_RemoteDesktop",
] }
iced-x86 = { version = "1", default-features = false, features = ["decoder", "std"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

不引入 `clap` / `goblin` / `pdb` / `anyhow` / `log` / `colored`。

---

## 8. `plan.json` 契约（schema 1）

```json
{
  "schema": 1,
  "build": "10.0.26100.9949",
  "arch": "x64",
  "locator": "symbol+scan",
  "sha256": "78a3819896bd4a43d696e41a7e7610213e2b4e686d27d5b092869dbcb36910c7",
  "timestamp": 2470234038,
  "checksum": 0,
  "size": 1327104,
  "pdb": { "name": "termsrv.pdb", "guid": "7768F6CC-2D68-8C3A-1381-D512BCF27830", "age": 1 },
  "ops": [
    { "kind": "write", "rva": "EF3C0", "size": 4, "value": 1 },
    { "kind": "patch", "rva": "1C185", "expect": "0F85", "bytes": "9090" }
  ]
}
```

- `rva`/`expect`/`bytes` 为大写十六进制字符串；`sha256` 小写无分隔；
- `ops` 只有 `write`（≤8 字节立即数）与 `patch`（等长替换），后续只加 `kind`，不改主循环；
- `locator` 只描述来源，`apply` 不读取其语义；`pdb` 同理，`apply` 不下载；
- 校验顺序：schema → arch → 主机场景 → sha256 → timestamp/checksum/size → 进程身份 → 模块路径 → 每 op 的 `.text` + reloc-free → 当前字节集合。

---

## 9. 失败模型与退出码

| 条件 | 动作 | 退出码 |
|---|---|---|
| 主机场景不支持（家庭版/服务器/架构/服务禁用） | 拒绝，输出具体原因 | 2 |
| plan 缺失/不可解析 | 拒绝，提示跑 `resolve` | 2 |
| `sha256`/`timestamp`/`checksum`/`size` 不符 | 整次拒绝 | 4 |
| 目标进程不是承载 TermService 的 svchost | 拒绝 | 2 |
| 模块路径不在 `System32` 或文件名不是 `termsrv.dll` | 拒绝 | 2 |
| `rva` 不在 `.text` 或落在 `.reloc` 覆盖范围 | 整次拒绝 | 4 |
| 某 op 当前字节 ∉ {`expect`,`bytes`} | 整次拒绝，一个都不写 | 4 |
| 写入后回读不一致 | 逆序回滚，报失败 | 3 |
| 非 SYSTEM 跑 `apply` / 非管理员跑 `check` | 拒绝 | 2 |
| 参数错误 | 打印用法 | 1 |
| resolve 零命中/多解/双路不一致 | 不写文件，`Unsupported(reason)` | 2 |

原则：要么全对，要么不动；不存在"部分成功"。

---

## 10. 风险与对策

| 风险 | 对策 |
|---|---|
| 符号服务器不可达 | 缓存 + `--offline`；纯扫描路径独立成立（D1/D2） |
| 扫描锚在不同 build 上失效 | 每门至少两条独立锚；多解即 `Unsupported`，不猜 |
| PDB 符号名与预期不符 | S1.0 先探测；名字不存在就只用扫描 |
| Windows 更新改变布局 | `sha256` 不符即拒绝；resolve 零命中/多解一律 `Unsupported` |
| TermService 停止丢补丁（`UnloadOnStop=1`） | 开机任务 + `check` 自检；E2 可加服务启动事件任务 |
| 热修复挂起致磁盘/内存不一致 | `timestamp`/`checksum`/`size` 四重身份校验 |
| op 站点被重定位覆盖 | resolve 断言 + apply 只比对非重定位字节 |
| Defender/EDR 拦截对 svchost 写入 | 失败即回滚；不注入线程、不申请可执行内存 |
| 测试账户遗留 | `prepare-env.ps1 -Remove` |

---

## 11. 不做清单

不做服务、不做托盘、不做界面、不做多机分发、不做 x86/ARM64、不做 Extended、不做配置系统、不做日志文件、不做自更新、不写注册表、不碰磁盘上的 DLL、不做同账户多会话、不引入第四个子命令、不复用第三方 wrapper 二进制。

---

## 12. 执行顺序

```
S0 环境准备
   ↓
S1.0 符号探测（可选成功）──► S1.1 静态定位 ──► S1.2 动态试写 ──► S1.3 冻结 + 双路对照
                                  ↑ 符号不可用则直接走扫描锚
                                                                 │
                                                                 ▼
                          S2 骨架 + host + apply/check/report（喂手写 plan.json）
                                                                 │
                                                                 ▼
                          S3 resolve（能力驱动定位，必须复现 S1.3）
                                                                 │
                                                                 ▼
                          S4 安装 + SYSTEM 开机任务 ──► S5 验收
```

S1 不收敛则 S2 之后全部不启动。

---

## 13. 待定项（由 S1 决定，不阻塞开工）

1. `termsrv.pdb` 中可用的函数符号名：S1.0 探测后确定；全不命中则默认走扫描。
2. 最终 op 数量与站点（预期 2–4 项）：由 S1.2 的 `qwinsta` 判据确定。
3. `LocalOnly` 无直接 `LEA` 引用：若 S1.0 给不出函数符号，改为策略名表索引 + 调用点邻域扫描。
4. 扫描锚与符号锚在 S1.3 是否给出相同 RVA：不同则以扫描为准并收紧锚点，同时降低 `symbol+scan` 的可用频率。
5. 符号缓存是否随安装包分发：默认不分发，缓存留在 `%ProgramData%\rdpmulti\sym`，与安装目录 ACL 解耦。
