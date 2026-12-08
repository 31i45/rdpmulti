# rdpmulti 设计与实现

本文描述当前版本（0.3.x）的实际实现。0.2.0 起 GUI 已完全取代早期的 PowerShell 脚本，0.3.0 起定位链路改为精确 PDB + 函数内结构合成，历史版本中基于 PsExec / 临时脚本 / 字符串扫描的流程已移除，不再适用。

## 1. 目标与边界

- 单台 Windows 10/11 客户端 x64（build ≥ 10240）上，多个本地账户可以同时建立远程桌面会话。
- 本机控制台会话保持不变，不被远程连接顶掉。
- 补丁只写入运行中的 `termsrv.dll` 内存：不修改磁盘文件、不修改注册表、不安装服务或驱动。
- 不支持同一账户多会话、家庭版、Windows Server、ARM64/x86。

## 2. 组成

| 组件 | 作用 |
| --- | --- |
| GUI | 状态总览、一键启用、检查、详情、远程账户准备/清理、安装/卸载、操作日志 |
| CLI | `check` / `resolve` / `apply`，用于自动化与故障排查；无参数启动仍是 GUI |
| `plan.json` | 唯一定位契约：二进制指纹、PDB 身份、补丁点 RVA 与期望字节 |
| `resolve` | 按 RSDS 选择精确 PDB，符号给出函数 RVA；无 PDB 或结构无法证明即拒绝，不做扫描兜底 |
| `apply` | 以 SYSTEM 身份校验计划并把补丁写入内存，失败逆序回滚 |
| `check` | 只读体检：主机、模块、服务、补丁与结论 |

GUI 与 CLI 共用同一套 `host` / `plan` / `resolve` / `apply` / `check` 代码，不存在两套行为。

## 3. 补丁门

定位阶段在 `termsrv.dll` 的 `.text` 中确定当前构建实际存在的策略点（某构建 PDB 中没有该符号时视为该版本无此策略）：

| 门 | 符号 | 作用 |
| --- | --- | --- |
| `single_user` | `CUtils::IsSingleSessionPerUser` | 关闭每用户单会话限制 |
| `console_policy` | `CSessionArbitrationHelper::IgnoreConsoleSessionPolicyInForce` | 忽略控制台会话策略 |
| `max_sessions` | `CSLQuery::GetMaxSessions` | 启动期会话上限设为 255 |
| `def_policy` | `CDefPolicy::Query` 的拒绝分支 | 连接时不再按 `InUse >= MaxAllowed` 拒绝 |

`max_sessions` 属于纵深防御：它在服务初始化期被读取，服务启动后再写入不会改变已缓存的值；真正决定连接期是否放行的是 `def_policy`。

## 4. 定位与计划

1. 读取磁盘上的 `termsrv.dll`：PE 头、节表、重定位、调试目录、版本资源。
2. 用 RSDS 的 GUID/age 精确选择 PDB；`SymFromNameW` 给出函数 RVA，`.pdata` 给出函数边界，`.xdata` 给出首条 unwind code。
3. 用 `iced-x86` 在精确函数范围内做 CFG/数据流/常量分析，按 `GateSpec` 的 Effect 合成补丁，再由结构验证确认范围、重定位、分支与入口 stub 安全。
4. 没有匹配 PDB、符号存在但结构无法证明、或补丁点落在重定位覆盖范围内时拒绝；没有字符串扫描兜底。
5. 结果写入 schema 2 `plan.json`：二进制身份、PDB 身份、每门函数范围/变换/证据哈希，以及每个补丁点的 `rva` / `expect` / `bytes`。

网络只在缺少有效计划时使用：管理员模式下从微软符号服务器下载匹配的 PDB，缓存到 `%ProgramData%\rdpmulti\sym`；`check` 与 `apply` 全程零网络。

## 5. 应用与回滚

`apply` 必须由 SYSTEM 执行（GUI 通过已注册的开机任务完成）：

1. 校验 schema 2 `plan.json`：架构、SHA-256、映像大小、时间戳、校验和、PDB 身份与每门证据哈希。
2. 确认目标进程是承载 `TermService` 的 svchost，模块路径为 `C:\Windows\System32\termsrv.dll`。
3. 逐个核对当前内存字节：等于 `expect` 或已经是 `bytes`（幂等）。
4. 挂起目标进程全部线程，用 `VirtualProtectEx` 临时放开写权限，写入后 `FlushInstructionCache` 并逐项回读。
5. 任一步失败即逆序恢复已写内容；安装目录 ACL 为 SYSTEM/Administrators 完全控制、Users 只读。

最坏结果是“未生效”，而不是系统损坏。

## 6. 生命周期

- **准备远程账户**：创建本地账户并加入 Remote Desktop Users（按 SID）；开启 `fDenyTSConnections=0`；按实际 RDP 端口创建 `rdpmulti-RDP-TCP/UDP-<端口>` 防火墙规则；必要时启动或重启 `TermService`；把首次开关写入 `%ProgramData%\rdpmulti\prepare-state.json`。
- **一键启用**：检查主机与 RDP 环境；计划缺失或与当前二进制不符时重新定位；部署到 `C:\Program Files\rdpmulti`；注册 SYSTEM 开机任务；立即触发并回读校验。
- **开机任务**：开机延迟 30 秒执行 `apply --plan "C:\Program Files\rdpmulti\plan.json"`。`TermService` 每次启动都会重新加载 `termsrv.dll`，任务负责补回补丁，因此重启后 30–60 秒内远程连接可能仍被拒绝。
- **清理环境**：只处理本程序记录过、且账户注释仍属于本工具的账户；注销会话、删除配置文件与账户、移除组关系、删除自建防火墙规则、还原 RDP 开关与状态文件。远程桌面中执行时不会停止 `TermService`。
- **卸载**：存在未还原记录时阻止卸载；删除开机任务、exe、plan 与 `%ProgramData%\rdpmulti` 下的缓存/暂存数据，非空安装目录保留。

GUI 使用命名互斥体保证单实例；`apply` 也有独立互斥体，避免两个 SYSTEM 任务并发写入同一进程。

## 7. 安全与透明度

- 不包含自动更新、遥测或隐藏联网；唯一可能的联网是定位阶段下载 PDB。
- 不写磁盘 DLL、不改注册表、不注入线程、不申请可执行内存。
- 状态文件、符号缓存与暂存计划校验属主并拒绝重解析点；写入采用同目录原子替换。
- 不删除 Windows 安全审计日志，也不尝试篡改。
- 程序未签名，发布页提供 exe 与 zip 的 SHA-256；请只从本项目 Releases 下载。

## 8. 验证记录

- 单元测试 48 项，覆盖 PE 解析、计划校验、指令解码、账户校验、布局与状态文件。
- 幂等：重复 `apply` 输出「4 项已是目标值」，退出码 0。
- 回滚：`Restart-Service TermService` 后 `check` 为 `0/4`，再次 `apply` 恢复 `4/4`。
- 版本错配：篡改计划 SHA-256 后 `check` 退出码 4。
- 身份拒绝：普通用户 `check`、非 SYSTEM `apply` 退出码 2。
- 离线符号：缓存中的匹配 PDB 可让 `resolve --offline` 成功；缓存为空时明确失败。
- GUI：Windows 11 企业版 26300.9974 上六项状态全部正常，显示「已启用」。

**双账户并发验收（2026-12-05）**

1. 重新打开 `target\release\rdpmulti.exe`，一键启用；
2. 重启；
3. 重启后不打开 rdpmulti，也不先登录桌面；
4. 先在桌面登录 `31i45`；
5. 用手机以 `rdp_test` 连接 33389 端口；
6. `qwinsta` 同时显示 `console 31i45 Active` 与 `rdp-tcp#0 rdp_test Active`。

截图见 [README](../README.zh-CN.md) 的「双端验证」一节。

## 9. 目录结构

```text
src/                库与主程序（host / pe / plan / resolve / apply / check ...）
src/gui/            GUI 布局、Direct2D/DirectWrite 渲染与交互
src/win/            注册表、服务、账户、防火墙、计划任务、安装与环境准备
src/bin/symprobe.rs 开发工具：枚举 PDB 符号
src/bin/disas.rs    开发工具：反汇编核对补丁点
assets/             应用图标与资源脚本
docs/               设计与验证文档、截图
```

## 10. 进展与待办

### 当前进展（0.3.0）

- 符号优先定位已完成：RSDS → 精确 PDB → 函数 RVA → `.pdata` 范围 → 函数内分析/合成/验证。
- 扫描已退出生产路径；无 PDB 或结构无法证明时 fail-closed。
- Windows 10/11 客户端 x64 共用同一套定位与补丁算法；Windows 10 尚未在真实设备上跑完端到端验收。
- `apply` 已按整批挂起线程、回读与逆序回滚；`plan.json` 为 schema 2。
- 本机 Windows 11 企业版 26300.9974 已完成 `resolve/check/apply/GUI` 验收。

### 待办

- **代码签名（最优先）**：申请 OV/EV Authenticode 证书，在发布工作流中签名并加时间戳，消除 SmartScreen「未知发布者」提示。证书需要身份核验与持续费用。
- **Windows 10 实机验收**：在 Windows 10 22H2 x64 上用匹配 PDB 跑 `resolve/check/apply`，确认实际门禁集合与双会话行为。
- **自动化端到端验证**：在 Windows 10/11 虚拟机中重启、连接第二账户并用 `qwinsta` 断言两个 Active 会话。
- **英文界面**：GUI 与 CLI 文案目前为中文，后续作为独立改动提供英文翻译。
- **持续跟进 Windows 更新**：每次系统更新后 `termsrv.dll` 可能变化；定位按本机精确 PDB 动态完成，无法确认的版本会安全拒绝。
