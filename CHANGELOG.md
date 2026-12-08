# 变更记录

本项目遵循语义化版本。

## 0.3.0 — 2026-12-08

### 定位与兼容性

- 定位链路改为符号优先：RSDS GUID/age 选择精确 PDB，`SymFromNameW` 取函数 RVA，`.pdata` 取函数边界，`.xdata` 取首条 unwind code；不再使用字符串扫描或双路投票。
- 补齐 PDB 下载后的 `SymGetModuleInfoW64` 验签（`PdbSig70/PdbAge/PdbUnmatched`），下载 URL 只由 RSDS 决定；在线模式刷新缓存，离线模式只读本地 PDB。
- 支持范围扩展到 Windows 10/11 客户端 x64（build ≥ 10240）；主机检测用 `RtlGetVersion` 的完整 `OSVERSIONINFOEXW` 与注册表 `ProductType` 交叉校验。
- 某构建 PDB 中不存在的门禁符号按“该版本无此策略”跳过；符号存在但结构无法证明时整次拒绝。仍不支持 Server、Home、ARM64/x86。
- 函数内补丁由 `GateSpec/Effect` 驱动，经分析、合成与结构验证产生；禁止固定偏移、版本白名单和按 `gate.id` 分支。

### 可靠性

- `apply` 在整批写入期间挂起目标进程全部线程，写完回读并保留逆序回滚。
- `plan.json` 升级为 schema 2：绑定二进制身份、PDB 身份、每门函数范围/变换/证据哈希；拒绝旧 schema。
- 新增合成/校验/参考构建测试，覆盖无参考偏移的 `ReturnConst`、`WriteOut`、入口 stub 与拒绝路径。

### 发布

- 发布资产统一为 `rdpmulti-v0.3.0-win-x64.exe`、`rdpmulti-v0.3.0-win-x64.zip` 和 `SHA256SUMS.txt`（exe 与 zip 的 SHA-256）。
- 发布工作流继续执行 MSRV 1.82 检查、`fmt`、`clippy -D warnings`、`test` 后构建并发布。

## 0.2.1 — 2026-12-05

### 文档

- 中英文 README 以 GUI 为中心整理：加入主界面截图与双账户并发验收截图，补充验收步骤与结果。
- `docs/implementation-plan.md` 精简为当前实现说明，移除已不存在的 PowerShell / PsExec 试写流程，并整理代码签名等未来计划。
- 清理仓库内不再需要的构建缓存与临时产物，保持与当前实现一致。

### 发布

- Release 增加独立的 `rdpmulti-vX.Y.Z-win-x64.exe` 资产，`SHA256SUMS.txt` 同时给出 exe 与 zip 的 SHA-256，便于直接校验下载的 exe。

## 0.2.0 — 2026-12-04

### 新增

- 全新的 Windows 11 原生 GUI（`src/gui/`）：单 exe，启动即请求管理员权限，Direct2D/DirectWrite 自绘，支持深浅色、DWM 圆角、高 DPI 与小屏紧凑布局。
- 状态总览：系统、兼容性、远程服务、多会话补丁、程序安装、开机自动应用六项实时状态。
- 一键启用：自动检查并开启远程桌面、放通防火墙、等待 `termsrv.dll` 加载，然后完成定位（必要时联网取 PDB）、安装、注册 SYSTEM 开机任务、立即应用与回读校验。
- 远程账户准备/清理：创建带密码账户、加入 Remote Desktop Users、开启 RDP 与防火墙、记录并还原首次状态；只删除程序创建的账户。
- 安装/卸载、详情、操作日志与免责声明确认全部集成到 GUI。
- 应用图标：统一的 rdpmulti 图标接入窗口标题栏、任务栏与 exe 文件图标（内嵌九档尺寸 .ico，16/20px 使用专门绘制的简化稿）。
- 单 exe 双形态：无参数进入 GUI，带子命令进入 CLI；CLI 会接回父控制台，输出重定向到文件/管道时保持原句柄。

### 变更

- **GUI 完全取代 PowerShell 脚本**：移除 `scripts/install.ps1` 与 `scripts/prepare-env.ps1`，发布包不再包含脚本。
- GUI 以管理员运行，`apply` 通过已注册的 SYSTEM 开机任务执行，避免管理员直接写入 SYSTEM 进程。
- 版本提升到 0.2.0；README、免责声明、实施计划与发布工作流同步更新。

### 安全与可靠性加固

- 单实例运行：GUI 使用命名互斥体阻止同会话多开，二次启动会把已有窗口置前；`apply` 增加命名互斥体，避免两个 SYSTEM 任务并发写入同一进程。
- 路径与所有权：安装/数据/系统目录改用 Known Folder，不再信任可被进程环境变量改写的路径；数据目录、状态文件与上次应用错误均校验属主，拒绝重解析点；新建目录直接使用仅 SYSTEM/Administrators 可写的受保护 DACL，已存在目录先锁定 DACL 再清理子项；递归 ACL 前先删除数据目录内非管理员/SYSTEM 拥有的条目，避免 `icacls /setowner /T` 把预置状态“洗白”；所有状态/计划/缓存写入改为同目录原子替换。
- 暂存计划永不复用：每次定位都清空 `staging` 并收紧 ACL，首次安装前预置的 `plan.json` 不会再被 SYSTEM 任务读取。
- 符号缓存：管理员默认目录强制重新下载，PDB 文件名白名单、512 MiB 上限，下载走临时文件原子提交。
- 防火墙记录：只记录真正新建的规则；原本被禁用的同名规则会记录并在清理时恢复禁用，原本已启用的规则不再被篡改或误删。
- 安装升级：覆盖前备份旧 exe/plan，任一步失败恢复为一组匹配的旧文件；卸载会清理 `%ProgramData%\rdpmulti` 与残留的 `.rdpmulti-new`/`.rdpmulti-bak`。
- 外部命令统一限时（`net`/`netsh`/`takeown`/`icacls`），移除 `cmd /C rd /s /q` 回退；账户名拒绝保留设备名与 Shell 元字符；本地组成员判断按 SID 而非同名账户。
- `check` 在读取补丁点前校验内存 PE 头与磁盘映像一致，避免对不匹配的模块误报。
- GUI：弹窗尺寸按客户区硬夹紧，极矮账户弹窗不再溢出；主内容低于 440 DIP 时整体滚动；账户结果不再覆盖用户正在查看的弹窗；Direct2D 画刷按颜色缓存。
- 发布：工作流使用最小权限、tag/版本强校验、`cargo fmt/clippy/test/build --locked`；所有 Actions 固定到 commit SHA 并增加发布并发组；Rust 1.82 + 静态 CRT，发布 exe 不再依赖 VC++ 运行库。

### 修复

- 生命周期：先部署程序/任务再改 RDP，避免“RDP 已开、任务不存在”；记录 TermService 原始运行态并按原值恢复；状态记录账户 SID，账户被外部删除后仍能清理 ProfileList；切换账户必须先清理旧记录。
- UI：危险确认默认不响应回车；footer 命中优先于被遮挡的内容；主界面支持键盘滚动；既有非本工具账户的密码框禁止编辑；首帧显示“检测中”，补丁/RDP/开机任务不一致时不再显示绿色“已启用”；错误详情标题使用危险色；禁用或异常的计划任务会显示出来。
- 修复 Remote Desktop Users 为空时被误判为“读取成员失败（NetAPI 0）”，导致账户未加入组、远程登录被拒的问题；加入/移出组改为按账户 SID。
- 修复清理时账户已删除后再查询 SID 返回 1332，被误报为“无法确认组成员关系”并保留状态、阻塞卸载的问题。
- 修复「一键启用」在远程桌面未开启、`termsrv.dll` 尚未加载时直接失败的问题：现在会先开启 RDP、放通防火墙，必要时重启 TermService 并等待模块加载，再部署与应用。
- 修复对 `C:\ProgramData` 根目录执行 ACL 收紧的问题；状态、暂存与符号缓存现在只位于 `%ProgramData%\rdpmulti`，暂存计划改为 `%ProgramData%\rdpmulti\staging`。
- 防火墙改为按实际 RDP 端口创建 `rdpmulti-RDP-TCP/UDP-<端口>` 规则，不再依赖本地化的系统规则名；清理时删除自建规则并容错系统规则已被删除的情况。
- 修正 `IMAGEHLP_SYMBOL_INFOW` 的 FFI 布局（`Reserved` 是 `ULONG64[2]`，`SizeOfStruct` 用结构体基大小），符号定位现在可靠参与双路校验；`dbghelp.dll`/`userenv.dll` 只从 System32 加载。
- `apply` 增加内存 PE 头与磁盘文件一致性校验；第二遍写入前重新校验 expect，部分写入会先恢复原字节，读失败也会回滚已写项。
- `plan.json` 校验拒绝超过 8 字节的 write 与区间重叠；`def_policy` 只接受已验证的 `JNE (0x75)`，避免把 `0xEB` 写到不同语义的条件跳转。
- `check` 读取失败不再伪装成“未应用”，而是明确报无法判定。
- 清理时只删除仍带本工具注释的账户；校验状态文件中的账户名与防火墙规则名，状态文件支持旧脚本的 `"True"/"False"` 格式。
- 清理可通过远程桌面执行：还原开关但不停止 TermService，避免切断当前会话；既有账户会移除本工具加入的 Remote Desktop Users 组。
- 计划任务等待把 Queued 视为已启动/未结束；启动稍慢时继续等待，最终以回读校验判定，避免任务其实已执行却误报失败。
- 卸载前强制要求先清理环境；卸载只删除 exe、plan 与任务，非空安装目录不再整体删除。
- 账户名长度按 Windows 的 UTF-16 单元计算（支持 20 个汉字，拒绝超长代理对）；GUI 跟随系统深浅色切换，修复 toast 定时器泄漏，忙碌时提示框可关闭，账户弹窗支持 Ctrl+V 粘贴并按剪贴板缓冲大小安全截断。
- 停止 TermService 时自动停止依赖服务（等价于旧脚本的 `Stop-Service -Force`），修复错误 1051 导致清理中断。
- 读取 `termsrv.dll` 前启用 SeDebugPrivilege；状态栏区分「模块未加载」「模块状态未知」，不再把探测失败伪装成未就绪。
- 清理可重复执行：账户已删除但 Profile/ProfileList 残留时，依据状态中的 `createdUser` 继续清理配置目录；账户/配置文件已不存在时不再报错。
- 组关系清理记录加入时的账户 SID，SID 不一致则保留组关系，避免状态文件被改写后误移除其他账户的权限。
- 自建防火墙规则使用所有网络配置文件（与系统自带 RDP 规则一致）；清理时直接幂等删除，避免 COM 不可用时留下放通规则。
- 数据目录创建时拒绝重解析点，并把所有者强制为 Administrators，防止普通用户预建目录后保留 WRITE_DAC。
- 修复 `icacls /T` 被误放在 `/grant:r` 与 SID 之间导致错误 87（参数无效），避免一键启用、准备账户、清理环境在 ACL 步骤全部失败。
- 修复 ACL 收紧对子文件也使用 `(OI)(CI)` 导致文件失去有效访问权的问题；改为“根目录去继承 + 子项可继承 + 子项有效权限”三段式，并在 `setowner` 失败时用 `takeown` 递归恢复所有权，可自愈旧版本留下的损坏 ACL。
- 底部完成提示改为与主界面一致的卡片样式（边框、浅/深色主题、状态色条），支持多行，普通提示显示 12 秒，含连接地址的提示显示 20 秒。
- 「远程账户」卡片常驻显示“账户 + 首选连接地址”（按网卡 metric 排序，虚拟网卡不再抢占首位）；准备账户/一键启用的完整地址列表放入可滚动结果弹窗，避免裁切。
- 一键启用失败时读取并展示 apply 的真实错误（不再只有“退出码 4”）；若检测到 TermService 映像/字节与计划不一致，自动重启服务并重试一次。手机端仍提示“其他用户已登录”时可直接对照该错误定位补丁是否真正生效。
- 状态栏把 TermService 与 RDP 开关/监听合并显示，避免出现「服务运行中」却「未加载 termsrv.dll」的矛盾观感。
- 清理环境先处理账户/配置文件/组，再还原防火墙与 RDP 开关；账户删除失败不会阻断还原，失败时保留状态文件以便重试。
- 安装中途失败会回滚本次新建的文件与任务；已有安装/任务时保留可用状态，避免删坏。
- 补丁计划先写入 `%ProgramData%\rdpmulti\staging` 并收紧 ACL，再复制到安装目录；安装成功后清理暂存文件。
- 计划任务启动改为等待 `LastRunTime` 更新，避免 `Run` 返回后读到上一次结果。
- 删除注册表树时因缺少 `DELETE` 权限导致清理失败；改为直接对父键调用 `RegDeleteTreeW`。
- 命令行输出被父控制台覆盖的问题；现在优先保留已有的 stdout/stderr 重定向。
- 「检查」在补丁未应用时不再弹出错误框，而是给出可操作的提示。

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
