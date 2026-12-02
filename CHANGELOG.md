# 变更记录

本项目遵循语义化版本。

## 0.1.2 — 2026-12-02

### 文档

- 新增英文 `README.md` 作为默认展示，原中文内容迁移为 `README.zh-CN.md`，两版顶部互相链接。
- 修正「当前不提供预编译包」的过时表述，指向 Releases 预编译包。

## 0.1.1 — 2026-12-02

### 变更

- 发布包布局下 `install.ps1` 自动使用与 `scripts` 同级的 `rdpmulti.exe`，无需再手工指定 `-ExePath`。
- README 增加「快速开始（三条命令）」，并说明同一份 x64 exe 无需按 Windows 版本重新编译。

## 0.1.0 — 2026-12-02

首个可用版本，已在 Windows 11 企业版 26300.9974（`termsrv.dll` 10.0.26100.9949）实测通过。

### 新增

- `resolve`：PDB 符号为主、特征扫描为回退的补丁点定位，两路结果不一致时拒绝；支持 `--pdb` / `--sym-dir` / `--offline`，无符号服务器时仍可走纯扫描路径。
- `apply`：SYSTEM 身份下的内存补丁执行，逐项核对 `expect`、挂起线程写入、`FlushInstructionCache`、回读校验、失败逆序回滚。
- `check`：只读体检（主机 / 模块 / 服务 / 补丁 / 结果），退出码与计划契约一致。
- 四个补丁门：`single_user`、`console_policy`、`max_sessions`、`def_policy`。
- `plan.json` 契约：SHA-256、映像大小、时间戳、PDB 身份、补丁点 RVA 与字节、校验和。
- `scripts/prepare-env.ps1`：启用 RDP、放通防火墙、创建测试账户，`-Remove` 彻底清理账户与配置文件并还原系统开关。
- `scripts/install.ps1`：安装到 `C:\Program Files\rdpmulti`、按 SID 收紧 ACL、注册 SYSTEM 开机任务；`-Uninstall` 完整卸载。
- 生命周期脚本化：账户名交互输入（默认 `rdp_test`，可用 `-TestUser` 指定），清理时只删除脚本创建的账户；`install.ps1 -RunNow` 一键完成应用与校验；脚本统一免责确认（`-Yes` 跳过）。
- `DISCLAIMER.md`：覆盖程序与脚本的用途限制、修改范围、风险、回退边界与责任限制。
- 开发工具 `symprobe`（枚举 PDB 符号）与 `disas`（反汇编核对补丁点）。

### 修复

- `IsSingleSessionPerUser` 与 `GetMaxSessions` 为 `HRESULT f(out)` 签名，补丁改为同时写输出参数，避免调用方读取未初始化栈。
- 手工字节串截断（imm32 少一字节）由解码单元测试守护。
- `VerQueryValue` 字符串长度单位错误导致版本号被截断。
- PowerShell 5.1 捕获原生程序输出时的中文乱码：`install.ps1` 改为重定向到临时文件后按 UTF-8 显式解码，脚本不再修改控制台代码页。
- 带 BOM 的 `plan.json` 无法解析；损坏计划统一返回退出码 4。
- `check` / `apply` 默认读取 exe 同目录的 `plan.json`，与安装布局一致。
- 依赖真实 `termsrv.dll` 的单测仅在参考构建上运行，其他版本自动跳过，CI 与异机不会误报。
- 环境准备脚本在监听已存在时不再重启 TermService，避免丢失已应用的补丁。

### 已验证

- 并发与控制台保留：`qwinsta` 同时出现 `console` 与 `rdp-tcp#N` 两个 `运行中`。
- 幂等：重复 `apply` 输出「4 项已是目标值」，退出码 0。
- 回滚：`Restart-Service TermService` 后 `check` 为 `0/4`，再 `apply` 恢复 `4/4`。
- 版本错配：篡改计划 SHA-256 后 `check` 退出码 4。
- 身份拒绝：普通用户 `check`、非 SYSTEM `apply` 退出码 2。
- 离线纯扫描：与联网符号结果逐项一致。
- 安装链路：重启后开机任务自动应用，`check` 为 `4/4`；手机客户端连入成功且控制台未被顶掉。
