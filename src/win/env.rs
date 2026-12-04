//! 环境准备与彻底回退：启用 RDP、放通防火墙、创建/登记远程桌面账户。
//! 所有改动都记录在 ProgramData\rdpmulti\prepare-state.json，清理时按首次记录还原。

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::host::{HostProfile, Verdict};

use super::{data_dir, sys};

pub const ACCOUNT_DESC: &str = "RDP 多开验证账户";
pub const DEFAULT_ACCOUNT: &str = "rdp_test";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PrepareState {
    #[serde(default)]
    pub deny_ts: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_firewall")]
    pub firewall: BTreeMap<String, Option<bool>>,
    /// 实际 RDP 端口对应的自建规则；清理时删除。
    #[serde(default)]
    pub created_firewall: Vec<String>,
    /// 原本被禁用的既有规则；清理时恢复为禁用，而不是删除。
    #[serde(default)]
    pub disabled_firewall: Vec<String>,
    #[serde(default)]
    pub test_user: Option<String>,
    #[serde(default)]
    pub created_user: Option<bool>,
    /// 账户 SID；账户被外部删除后仍可用于清理 ProfileList。
    #[serde(default)]
    pub user_sid: Option<String>,
    /// prepare 前 TermService 是否在运行；清理时按原值恢复。
    #[serde(default)]
    pub service_was_running: Option<bool>,
    /// 本工具是否把既有账户加入了 Remote Desktop Users。
    #[serde(default)]
    pub added_to_group: Option<bool>,
    /// 加入组时账户的 SID；清理前比对，避免状态文件被改写后误移除他人组关系。
    #[serde(default)]
    pub added_to_group_sid: Option<String>,
}

/// 兼容 0.1.x 脚本写出的 `"firewall": {"规则": "True"}`，以及新版的 bool/null。
fn deserialize_firewall<'de, D>(deserializer: D) -> Result<BTreeMap<String, Option<bool>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeMap::<String, serde_json::Value>::deserialize(deserializer)?;
    let mut out = BTreeMap::new();
    for (key, value) in raw {
        let enabled = match value {
            serde_json::Value::Null => None,
            serde_json::Value::Bool(b) => Some(b),
            serde_json::Value::String(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "enabled" | "yes" | "1" => Some(true),
                "false" | "disabled" | "no" | "0" => Some(false),
                _ => None,
            },
            serde_json::Value::Number(n) => n.as_u64().map(|n| n != 0),
            _ => None,
        };
        out.insert(key, enabled);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct PrepReport {
    pub account: String,
    pub created: bool,
    pub port: u16,
    pub targets: Vec<String>,
    pub service_restarted: bool,
}

pub fn state_path() -> std::path::PathBuf {
    data_dir().join("prepare-state.json")
}

fn apply_error_path() -> std::path::PathBuf {
    data_dir().join("last-apply-error.txt")
}

pub fn record_apply_error(message: &str) {
    // 该函数会以 SYSTEM 身份运行；目录来源不可信时宁可丢失错误详情，也不写进被劫持的位置。
    if ensure_data_dir().is_err() {
        return;
    }
    let _ = crate::atomic::write(&apply_error_path(), message.as_bytes());
}

pub fn clear_apply_error() {
    let _ = std::fs::remove_file(apply_error_path());
}

pub fn last_apply_error() -> Option<String> {
    let path = apply_error_path();
    if !sys::file_owner_is_trusted(&path) {
        return None;
    }
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn load_state() -> Result<Option<PrepareState>, String> {
    let path = state_path();
    if !path.exists() {
        return Ok(None);
    }
    // 预置的状态文件不能影响清理决策：只读取 Administrators/SYSTEM 创建的内容。
    if !sys::file_owner_is_trusted(&path) {
        return Err(format!(
            "状态文件 {} 的属主不是 Administrators/SYSTEM，已拒绝读取。\n请确认来源并删除该文件后重试。",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("读取状态文件 {} 失败：{e}", path.display()))?;
    let text = text.trim_start_matches('\u{feff}');
    serde_json::from_str(text).map(Some).map_err(|e| {
        format!(
            "状态文件 {} 存在但无法解析：{e}\n为避免覆盖原始记录，请先备份并删除它后重试。",
            path.display()
        )
    })
}

fn save_state(state: &PrepareState) -> Result<(), String> {
    let path = state_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建 {} 失败：{e}", dir.display()))?;
    }
    let text =
        serde_json::to_string_pretty(state).map_err(|e| format!("状态文件序列化失败：{e}"))?;
    crate::atomic::write(&path, text.as_bytes())
        .map_err(|e| format!("替换 {} 失败：{e}", path.display()))?;
    if !sys::file_owner_is_trusted(&path) {
        // 设置失败时保留已写入的状态，不能把旧记录一并丢掉；下次清理前会重新校验。
        sys::set_file_owner_admin(&path)?;
    }
    Ok(())
}

pub fn validate_account_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("账户名不能为空");
    }
    if name.encode_utf16().count() > 20 {
        return Err("账户名最长 20 个字符（Windows 按 UTF-16 单元计算）");
    }
    // 这些字符会进入 icacls/cmd/net 的语法或命令行展开，必须直接拒绝。
    if name
        .chars()
        .any(|c| c.is_control() || r#"\/[]:;|=,+*?<>@"&^%()!$'{}`"#.contains(c))
    {
        return Err("账户名包含会破坏系统命令行或路径语义的字符");
    }
    if name.ends_with('.') {
        return Err("账户名不能以句点结尾");
    }
    if name.trim() != name {
        return Err("账户名首尾不能有空格");
    }
    const RESERVED: &[&str] = &[
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "PUBLIC",
        "DEFAULT",
        "DEFAULT USER",
        "ALL USERS",
        "SYSTEM",
        "LOCAL SERVICE",
        "NETWORK SERVICE",
        "TRUSTEDINSTALLER",
        "DEFAULTACCOUNT",
    ];
    if RESERVED.contains(&name.to_ascii_uppercase().as_str()) {
        return Err("该名称是 Windows 保留账户或设备名，不能用于测试账户");
    }
    Ok(())
}

/// 账户名优先取状态文件记录，其次默认 rdp_test。
pub fn recorded_account() -> String {
    load_state()
        .ok()
        .flatten()
        .and_then(|s| s.test_user)
        .unwrap_or_else(|| DEFAULT_ACCOUNT.to_string())
}

pub fn state_summary() -> Option<String> {
    let state = load_state().ok().flatten()?;
    let account = state.test_user.as_deref().unwrap_or(DEFAULT_ACCOUNT);
    let created = if state.created_user.unwrap_or(false) {
        "由本工具创建"
    } else {
        "既有账户"
    };
    Some(format!("{account} · {created}"))
}

pub fn ensure_data_dir() -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let dir = data_dir();
    let mut existed = false;
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
            // 根目录本身是链接/交接点：只删除链接，绝不把清理和 ACL 操作引向目标。
            if meta.is_dir() {
                std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_file(&dir))
            } else {
                std::fs::remove_file(&dir)
            }
            .map_err(|e| format!("移除不可信数据目录链接 {} 失败：{e}", dir.display()))?;
        }
        Ok(meta) => {
            if !meta.is_dir() {
                std::fs::remove_file(&dir)
                    .map_err(|e| format!("移除数据目录位置的普通文件失败：{e}"))?;
            } else {
                existed = true;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("读取 {} 属性失败：{e}", dir.display())),
    }
    let trusted = existed && sys::file_owner_is_trusted(&dir);
    // 首次运行前标准用户可以预建 ProgramData\rdpmulti 并塞入 plan/state/cache。
    // 只要根目录不是管理员或 SYSTEM 创建的，就整棵清掉并重建，绝不继承其内容。
    let rebuilt = existed && !trusted;
    if rebuilt {
        std::fs::remove_dir_all(&dir).map_err(|e| {
            format!(
                "数据目录 {} 来源不可信且无法清理：{e}；请手动检查后重试",
                dir.display()
            )
        })?;
        existed = false;
    }
    if existed {
        // 旧版本可能留下可被标准用户写入的 DACL；先锁定，再清理子项。
        sys::harden_dir_dacl(&dir)?;
    } else {
        sys::create_private_dir(&dir)?;
    }
    // 根目录可信不代表子项可信：旧版本可能留下宽松 ACL，标准用户可预置状态/PDB。
    // 在递归 setowner 前删除所有非管理员/SYSTEM 拥有的条目，避免把攻击者文件“洗白”。
    purge_untrusted_entries(&dir)?;
    sys::acl_restrict(&dir)?;
    if rebuilt {
        // 清理“删除”和“重建”之间可能被重新放入的残留。
        let _ = std::fs::remove_file(state_path());
        let _ = std::fs::remove_file(apply_error_path());
        let _ = std::fs::remove_dir_all(dir.join("staging"));
        let _ = std::fs::remove_dir_all(dir.join("sym"));
    }
    Ok(())
}

/// 删除数据目录内不属于 Administrators/SYSTEM 的条目；不跟随任何重解析点。
fn purge_untrusted_entries(dir: &std::path::Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let mut stack = vec![dir.to_path_buf()];
    let mut visited = 0usize;
    while let Some(path) = stack.pop() {
        visited += 1;
        if visited > 20_000 {
            return Err(format!("拒绝处理条目过多的数据目录：{}", dir.display()));
        }
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("读取 {} 属性失败：{e}", path.display()))?;
        let reparse = meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        if path == dir {
            // 创建后若被替换为链接/交接点，立即中止，绝不遍历目标树。
            if reparse {
                return Err(format!(
                    "数据目录 {} 在创建后被替换为重解析点，已中止",
                    dir.display()
                ));
            }
        }
        let untrusted = path != dir && !sys::file_owner_is_trusted(&path);
        if path != dir && (reparse || untrusted) {
            // 只删除链接本身或不可信子树，绝不把操作引向目录外。
            let removed = if reparse && !meta.is_dir() {
                std::fs::remove_file(&path)
            } else if reparse {
                std::fs::remove_dir(&path).or_else(|_| std::fs::remove_file(&path))
            } else if meta.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            removed.map_err(|e| format!("清理不可信条目 {} 失败：{e}", path.display()))?;
            continue;
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path)
                .map_err(|e| format!("读取 {} 失败：{e}", path.display()))?
            {
                stack.push(
                    entry
                        .map_err(|e| format!("遍历 {} 失败：{e}", path.display()))?
                        .path(),
                );
            }
        }
    }
    Ok(())
}

fn service_pid() -> Option<u32> {
    sys::service_status("TermService").and_then(|(state, pid)| {
        if state == windows::Win32::System::Services::SERVICE_RUNNING.0 && pid != 0 {
            Some(pid)
        } else {
            None
        }
    })
}

fn module_loaded() -> bool {
    service_pid().is_some_and(|pid| crate::proc::loaded_module(pid, "termsrv.dll").is_ok())
}

fn rdp_ready(host: &HostProfile) -> bool {
    host.rdp_deny.unwrap_or(1) == 0
        && host.listener_rdp == Some(true)
        && host.service.running
        && host
            .service
            .pid
            .is_some_and(|pid| crate::proc::loaded_module(pid, "termsrv.dll").is_ok())
}

/// 补齐首次状态记录；返回是否有变化。已有记录不会被覆盖。
fn snapshot_state(state: &mut PrepareState) -> bool {
    let mut dirty = false;
    if state.deny_ts.is_none() {
        // 键不存在时系统默认拒绝远程桌面；按 1 记录，清理时才能精确还原。
        state.deny_ts = Some(sys::read_deny_ts().unwrap_or(1));
        dirty = true;
    }
    if state.service_was_running.is_none() {
        state.service_was_running = Some(sys::service_running("TermService"));
        dirty = true;
    }
    dirty
}

fn rdp_paths_ready(port: u16) -> bool {
    sys::is_port_listening(port) && module_loaded()
}

fn ensure_custom_firewall_rule(
    state: &mut PrepareState,
    port: u16,
    protocol: &str,
    required: bool,
    progress: &dyn Fn(&str),
) -> Result<(), String> {
    let name = format!("rdpmulti-RDP-{protocol}-{port}");
    let existing = sys::firewall_rule_enabled(&name);
    let mut created = false;
    let mut re_enabled = false;
    match existing {
        Some(true) => {
            // 既有且已启用：保持原样，不篡改配置，也不需要记录。
            return Ok(());
        }
        Some(false) => {
            if let Err(e) = sys::set_firewall_rule(&name, true) {
                if required {
                    return Err(format!("启用防火墙规则 {name} 失败：{e}"));
                }
                progress(&format!("提示：{e}（UDP 规则不影响 TCP 连接）"));
                return Ok(());
            }
            re_enabled = true;
        }
        None => {
            progress(&format!("创建防火墙规则 {name}"));
            if let Err(e) = sys::create_firewall_rule(&name, port, protocol) {
                if required {
                    return Err(format!(
                        "创建防火墙规则 {name} 失败：{e}\n请检查 Windows 防火墙策略后重试。"
                    ));
                }
                progress(&format!("提示：{e}（UDP 规则不影响 TCP 连接）"));
                return Ok(());
            }
            created = true;
        }
    }

    if created {
        state.created_firewall.push(name.clone());
    } else if re_enabled {
        state.disabled_firewall.push(name.clone());
    }
    if let Err(e) = save_state(state) {
        if created {
            let _ = sys::delete_firewall_rule(&name);
        } else if re_enabled {
            let _ = sys::set_firewall_rule(&name, false);
        }
        return Err(format!("记录防火墙状态失败，已撤销改动：{e}"));
    }
    Ok(())
}

/// 开启 RDP 开关、放通防火墙，并确保 TermService 已加载 termsrv.dll。
/// 已经就绪时不会重启服务，避免无谓地清掉现有内存补丁。
fn apply_rdp_state(state: &mut PrepareState, progress: &dyn Fn(&str)) -> Result<bool, String> {
    progress("开启远程桌面");
    sys::write_deny_ts(0)?;

    let port = sys::read_rdp_port();
    progress("按实际端口放通远程桌面防火墙");
    ensure_custom_firewall_rule(state, port, "TCP", true, progress)?;
    ensure_custom_firewall_rule(state, port, "UDP", false, progress)?;

    if rdp_paths_ready(port) {
        return Ok(false);
    }

    let mut restarted = false;
    if sys::service_running("TermService") {
        progress("重启 TermService 使远程桌面设置生效");
        sys::restart_service("TermService")?;
        restarted = true;
    } else {
        progress("启动 TermService");
        sys::start_service("TermService")?;
    }

    if !sys::wait_until(Duration::from_secs(60), || rdp_paths_ready(port)) {
        let service = if sys::service_running("TermService") {
            "运行中"
        } else {
            "未运行"
        };
        let listener = if sys::is_port_listening(port) {
            "已监听"
        } else {
            "未监听"
        };
        let loaded = if module_loaded() {
            "已加载"
        } else {
            "未加载"
        };
        return Err(format!(
            "远程桌面在 60 秒内仍未就绪（服务{service}，端口 {port} {listener}，termsrv.dll {loaded}）。\n请检查系统策略、RDP 端口或防火墙后重试。"
        ));
    }
    Ok(restarted)
}

/// 一键启用的前置：确保 RDP 开关、防火墙、监听与 termsrv.dll 都已就绪。
pub fn ensure_rdp_ready(host: &HostProfile, progress: &dyn Fn(&str)) -> Result<bool, String> {
    crate::proc::enable_debug_privilege();
    ensure_data_dir()?;
    let mut state = load_state()?.unwrap_or_default();
    let dirty = snapshot_state(&mut state);
    if dirty || !state_path().exists() {
        save_state(&state)?;
    }

    // 即使 RDP 已就绪，也要确认实际端口的防火墙规则存在；否则外部客户端仍可能连不上。
    // 已就绪时规则失败只提示，不把本来可用的 RDP 判成“启用失败”。
    let ready = rdp_ready(host);
    let port = sys::read_rdp_port();
    progress("确认远程桌面防火墙");
    ensure_custom_firewall_rule(&mut state, port, "TCP", !ready, progress)?;
    ensure_custom_firewall_rule(&mut state, port, "UDP", false, progress)?;

    if ready {
        return Ok(false);
    }
    apply_rdp_state(&mut state, progress)
}

pub fn prepare(name: &str, password: &str, progress: &dyn Fn(&str)) -> Result<PrepReport, String> {
    crate::proc::enable_debug_privilege();
    validate_account_name(name).map_err(str::to_string)?;
    let host = HostProfile::detect().map_err(|e| e.message().to_string())?;
    if let Verdict::Unsupported(m) = host.verdict() {
        return Err(m);
    }
    ensure_data_dir()?;
    let state = load_state()?;
    let prev_created = state.as_ref().and_then(|s| s.created_user);
    let prev_user = state.as_ref().and_then(|s| s.test_user.clone());

    if let Some(old) = prev_user.as_deref() {
        let has_account_changes = prev_created == Some(true)
            || state
                .as_ref()
                .is_some_and(|s| s.added_to_group == Some(true));
        if old != name && has_account_changes {
            return Err(format!(
                "状态文件记录了账户 {old} 的创建/组成员改动。请先点击“清理环境”，再准备新账户，避免账户残留。"
            ));
        }
    }

    let existed = sys::user_exists(name);
    let is_ours = existed && sys::user_comment(name).as_deref() == Some(ACCOUNT_DESC);
    let same_as_recorded = prev_created == Some(true) && prev_user.as_deref() == Some(name);
    let created = !existed || is_ours || same_as_recorded;
    if !existed && password.is_empty() {
        return Err("新账户需要设置密码".into());
    }
    // 账户已存在时允许通过“准备远程账户”重置密码，解决忘记密码/旧密码失效后无法登录的问题。
    if existed && !password.is_empty() {
        if !is_ours {
            return Err(format!(
                "账户 {name} 已存在且不是本工具创建的，拒绝修改它的密码。"
            ));
        }
        progress("更新远程账户密码");
        sys::set_user_password(name, password)?;
    }

    // 先落盘首次状态，再创建账户：即使创建或后续步骤失败，清理仍能还原开关并删除残留。
    let mut st = state.unwrap_or_default();
    snapshot_state(&mut st);
    st.test_user = Some(name.to_string());
    // 新建账户在创建成功前先按“非本工具创建”落盘，避免创建失败后误删用户后来手工建的同名账户。
    st.created_user = Some(if existed { created } else { false });
    save_state(&st)?;

    if !existed {
        progress("创建本地账户");
        sys::create_user(name, password, ACCOUNT_DESC)?;
        st.created_user = Some(true);
        st.user_sid = sys::account_sid_string(name).ok();
        if let Err(e) = save_state(&st) {
            let _ = sys::delete_user(name);
            return Err(format!("记录账户状态失败，已撤销刚创建的账户：{e}"));
        }
    } else {
        st.user_sid = sys::account_sid_string(name).ok();
        save_state(&st)?;
    }

    progress("加入 Remote Desktop Users");
    let group = sys::remote_desktop_group()?;
    let was_member = sys::is_group_member(&group, name)?;
    if !was_member {
        sys::add_to_group(&group, name)?;
        st.added_to_group = Some(true);
        st.added_to_group_sid = sys::account_sid_string(name).ok();
        if let Err(e) = save_state(&st) {
            let _ = sys::remove_from_group(&group, name);
            return Err(format!("记录组成员状态失败，已撤销加入组：{e}"));
        }
    } else if st.added_to_group.is_none() {
        st.added_to_group = Some(false);
        save_state(&st)?;
    }
    if !sys::is_group_member(&group, name)? {
        return Err(format!(
            "无法将 {name} 加入 {group}，请检查账户状态或系统策略。"
        ));
    }

    let service_restarted = apply_rdp_state(&mut st, progress)?;

    Ok(PrepReport {
        account: name.to_string(),
        created,
        port: sys::read_rdp_port(),
        targets: connection_targets(),
        service_restarted,
    })
}

/// 当前 RDP 端口下，其它设备应连接的本机地址。
pub fn connection_targets() -> Vec<String> {
    let port = sys::read_rdp_port();
    let mut targets: Vec<String> = sys::local_ipv4_addresses()
        .into_iter()
        .map(|ip| format!("{ip}:{port}"))
        .collect();
    if targets.is_empty() {
        targets.push(format!("{}:{port}", sys::hostname()));
    }
    targets
}

/// 账户存在且注释仍是本工具写入的，才认为是本工具创建的。
pub fn account_is_ours(name: &str) -> bool {
    sys::user_exists(name) && sys::user_comment(name).as_deref() == Some(ACCOUNT_DESC)
}

pub fn cleanup(progress: &dyn Fn(&str)) -> Result<String, String> {
    // 必须先收紧/清理不可信的数据目录，再读取状态；否则预置状态会参与清理决策。
    let fixed = ensure_data_dir();
    let mut loaded = load_state();
    if loaded.is_err() {
        if let Err(fix) = fixed {
            return Err(format!(
                "{}\n尝试修复数据目录权限失败：{fix}",
                loaded.err().unwrap_or_default()
            ));
        }
        loaded = load_state();
    }
    let Some(state) = loaded? else {
        return Err("没有可清理的记录：prepare-state.json 不存在。".into());
    };
    let name = state
        .test_user
        .clone()
        .unwrap_or_else(|| DEFAULT_ACCOUNT.to_string());
    // 状态文件可能被改写；删除配置文件前必须重新校验，避免 .. / 空名把 Users 目录带走。
    validate_account_name(&name)
        .map_err(|e| format!("状态文件记录的账户名无效（{name:?}）：{e}"))?;
    if std::env::var("USERNAME")
        .ok()
        .is_some_and(|me| me.eq_ignore_ascii_case(&name))
    {
        return Err(format!(
            "拒绝清理当前正在使用的账户 {name}；请换一个管理员账户运行后再试。"
        ));
    }
    let users_root = super::users_dir();
    let profile = sys::profile_dir(&name);
    if profile.parent() != Some(users_root.as_path()) {
        return Err(format!(
            "拒绝删除异常的配置文件路径：{}（应位于 {} 下）",
            profile.display(),
            users_root.display()
        ));
    }
    // 只认“账户存在且注释由本工具写入”的账户；不要单独相信状态文件的 createdUser。
    // 否则能改写状态文件的人可以诱导管理员删除任意本地账户。
    // 若账户已经不存在，但状态明确记录由本工具创建，则继续清理残留的 Profile/ProfileList。
    let created = if sys::user_exists(&name) {
        account_is_ours(&name)
    } else {
        state.created_user == Some(true)
    };

    let mut errors = Vec::new();
    let mut leftovers: Vec<String> = Vec::new();
    let mut profile_stuck = false;
    if created {
        progress("注销该账户的所有会话");
        let _ = sys::logoff_user_sessions(&name);
        let _ = sys::wait_until(Duration::from_secs(20), || !sys::user_has_sessions(&name));

        // 账户仍存在时以当前 SID 为准；已被外部删除时用 prepare 记录的 SID。
        let sid = if sys::user_exists(&name) {
            sys::account_sid_string(&name).ok()
        } else {
            state
                .user_sid
                .clone()
                .or_else(|| state.added_to_group_sid.clone())
        };
        let mut profile_err = String::new();
        if let Some(sid) = &sid {
            progress("删除用户配置文件");
            if let Err(e) = sys::delete_profile(sid, &profile) {
                profile_err = e;
                std::thread::sleep(Duration::from_secs(2));
                if let Err(e2) = sys::delete_profile(sid, &profile) {
                    profile_err = e2;
                }
            }
        }
        // 会话可能短暂残留，强制删目录前再踢一次，避免文件仍被占用。
        let _ = sys::logoff_user_sessions(&name);
        let _ = sys::wait_until(Duration::from_secs(5), || !sys::user_has_sessions(&name));
        if profile.exists() {
            progress("接管并删除残留配置目录");
            if let Err(e) = sys::remove_dir_force(&profile, Some(&name)) {
                let prefix = if profile_err.is_empty() {
                    String::new()
                } else {
                    format!("（DeleteProfileW：{profile_err}）")
                };
                errors.push(format!(
                    "删除配置目录 {} 失败：{e}{prefix}",
                    profile.display()
                ));
            }
        }

        // 目录仍存在时保留账户和 ProfileList；否则下次同名账户登录会碰到
        // “有目录、没 ACL、没注册表项”的坏状态，表现成密码错误/无法登录。
        profile_stuck = profile.exists();
        if profile_stuck {
            errors.push(format!(
                "配置目录 {} 仍有残留，已保留账户 {name}；关闭占用后再次清理。",
                profile.display()
            ));
        } else {
            // 先删 ProfileList 再删账户：失败时账户仍在，下次清理还能取到 SID 重试。
            let profile_list_ok = match &sid {
                Some(sid) => match sys::reg_delete_tree(
                    windows::Win32::System::Registry::HKEY_LOCAL_MACHINE,
                    &sys::profile_list_key(sid),
                ) {
                    Ok(()) => true,
                    Err(e) => {
                        errors.push(format!("删除 ProfileList\\{sid} 失败：{e}"));
                        false
                    }
                },
                None => {
                    errors.push(format!(
                        "状态文件缺少账户 {name} 的 SID，无法清理 ProfileList；请确认账户来源后手动删除残留项"
                    ));
                    false
                }
            };
            if profile_list_ok {
                progress("删除本地账户");
                if sys::user_exists(&name) {
                    if let Err(e) = sys::delete_user(&name) {
                        errors.push(format!("删除账户 {name} 失败：{e}"));
                    }
                }
            }
        }
    } else {
        progress("该账户不是本工具创建的，保留账户本身");
    }

    if state.added_to_group == Some(true) && sys::user_exists(&name) && !profile_stuck {
        let sid_matches = match &state.added_to_group_sid {
            Some(sid) => sys::account_sid_string(&name).ok().as_deref() == Some(sid.as_str()),
            // 旧状态没有 SID；只有确认账户由本工具创建时才敢移除组关系。
            None => created,
        };
        if sid_matches {
            progress("移除 Remote Desktop Users 组成员关系");
            match sys::remote_desktop_group() {
                Ok(group) => match sys::is_group_member(&group, &name) {
                    Ok(true) => {
                        if let Err(e) = sys::remove_from_group(&group, &name) {
                            errors.push(format!("移除 {name} 的远程桌面组成员关系失败：{e}"));
                        }
                    }
                    Ok(false) => {}
                    Err(e) => errors.push(format!("查询 {name} 的远程桌面组成员关系失败：{e}")),
                },
                Err(e) => errors.push(format!("读取 Remote Desktop Users 组失败：{e}")),
            }
        } else {
            progress("账户 SID 与记录不一致，保留组成员关系");
        }
    }

    // 无论账户删除是否成功，都必须还原开关，避免 RDP 被永久放开。
    for rule in &state.created_firewall {
        if !rule.starts_with("rdpmulti-RDP-") {
            errors.push(format!("状态文件包含异常的防火墙规则名，已忽略：{rule}"));
            continue;
        }
        // 不先探测：COM 不可用时探测会误报“不存在”，从而留下放通规则。
        if let Err(e) = sys::delete_firewall_rule(rule) {
            errors.push(format!("删除自建防火墙规则 {rule} 失败：{e}"));
        }
    }
    for rule in &state.disabled_firewall {
        if !rule.starts_with("rdpmulti-RDP-") {
            errors.push(format!("状态文件包含异常的防火墙规则名，已忽略：{rule}"));
            continue;
        }
        match sys::set_firewall_rule_when_present(rule, false) {
            Ok(true) => {}
            Ok(false) => progress(&format!("防火墙规则 {rule} 已不存在，跳过还原")),
            Err(e) => errors.push(format!("恢复防火墙规则 {rule} 为禁用失败：{e}")),
        }
    }
    const SYSTEM_RDP_RULES: &[&str] = &[
        "RemoteDesktop-UserMode-In-TCP",
        "RemoteDesktop-UserMode-In-UDP",
    ];
    for (rule, original) in &state.firewall {
        if !SYSTEM_RDP_RULES.contains(&rule.as_str()) {
            errors.push(format!("状态文件包含异常的防火墙规则名，已忽略：{rule}"));
            continue;
        }
        if let Some(original) = original {
            match sys::set_firewall_rule_when_present(rule, *original) {
                Ok(true) => {}
                Ok(false) => {
                    progress(&format!("系统防火墙规则 {rule} 已不存在，跳过还原"));
                }
                Err(e) => errors.push(format!("还原防火墙 {rule} 失败：{e}")),
            }
        }
    }
    if let Some(deny) = state.deny_ts {
        if let Err(e) = sys::write_deny_ts(deny) {
            errors.push(format!("还原 fDenyTSConnections 失败：{e}"));
        } else {
            progress(&format!("fDenyTSConnections 还原为 {deny}"));
        }
    }

    // 按 prepare 前实际服务状态还原，而不是按 fDenyTSConnections 猜。
    let running = sys::service_running("TermService");
    match state.service_was_running {
        Some(true) if !running => {
            if let Err(e) = sys::start_service("TermService") {
                errors.push(format!("启动 TermService 失败：{e}"));
            }
        }
        Some(false) if running => {
            if sys::current_session_is_remote() {
                progress(
                    "当前通过远程桌面运行：已还原 RDP 开关，但为避免断开自身会话未停止 TermService；补丁会在服务重启后消失",
                );
            } else if let Err(e) = sys::stop_service("TermService") {
                errors.push(format!("停止 TermService 失败：{e}"));
            }
        }
        // 旧状态没有记录服务原态，退回按 RDP 开关推断。
        None => match state.deny_ts {
            Some(n) if n != 0 && running => {
                if sys::current_session_is_remote() {
                    progress(
                        "当前通过远程桌面运行：已还原 RDP 开关，但为避免断开自身会话未停止 TermService",
                    );
                } else if let Err(e) = sys::stop_service("TermService") {
                    errors.push(format!("停止 TermService 失败：{e}"));
                }
            }
            Some(0) if !running => {
                if let Err(e) = sys::start_service("TermService") {
                    errors.push(format!("启动 TermService 失败：{e}"));
                }
            }
            _ => {}
        },
        _ => {}
    }

    if created {
        if sys::user_exists(&name) {
            leftovers.push("账户仍存在".into());
        }
        if profile.exists() {
            leftovers.push("配置文件目录仍存在".into());
        }
        if sys::user_has_sessions(&name) {
            leftovers.push("仍有会话残留".into());
        }
        // 账户已被删除时不存在“仍属于组”的可能，删除账户本身已移除成员关系。
        if sys::user_exists(&name) {
            match sys::remote_desktop_group() {
                Ok(group) => match sys::is_group_member(&group, &name) {
                    Ok(true) => leftovers.push("仍属于 Remote Desktop Users".into()),
                    Ok(false) => {}
                    Err(e) => {
                        leftovers.push(format!("无法确认 Remote Desktop Users 成员关系：{e}"))
                    }
                },
                Err(e) => leftovers.push(format!("无法读取 Remote Desktop Users 组：{e}")),
            }
        }
    }

    if !errors.is_empty() {
        return Err(format!(
            "清理未完全完成：{}\n状态文件已保留，修复后可再次点击“清理环境”。",
            errors.join("；")
        ));
    }

    let keep_state = !leftovers.is_empty();
    if !keep_state {
        if let Err(e) = std::fs::remove_file(state_path()) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("删除状态文件失败：{e}"));
            }
        }
    }

    let mut out = String::new();
    if created {
        if leftovers.is_empty() {
            out.push_str(&format!(
                "清理完成：账户 {name}、配置文件、ProfileList 项、组成员关系与会话均已清除。"
            ));
        } else {
            out.push_str(&format!(
                "清理完成，但仍有残留：{}。状态文件已保留，可再次清理。",
                leftovers.join("、")
            ));
        }
    } else if state.test_user.is_some() {
        out.push_str("清理完成：系统开关已还原；该账户按约定保留。");
    } else {
        out.push_str("清理完成：一键启用时开启的远程桌面开关与防火墙规则已还原。");
    }
    out.push_str("\n系统事件日志（登录/注销审计记录）无法也不应删除。");
    clear_apply_error();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_validation_matches_windows_rules() {
        assert!(validate_account_name("rdp_test").is_ok());
        assert!(validate_account_name("").is_err());
        assert!(validate_account_name("a".repeat(21).as_str()).is_err());
        assert!(validate_account_name("bad/name").is_err());
        assert!(validate_account_name("bad@name").is_err());
        assert!(validate_account_name("trail.").is_err());
        assert!(validate_account_name(" space").is_err());
        assert!(validate_account_name(&"汉".repeat(20)).is_ok());
        assert!(validate_account_name(&"汉".repeat(21)).is_err());
        // Windows 按 UTF-16 单元计数：一个 emoji 占 2 个单元。
        assert!(validate_account_name(&"😀".repeat(10)).is_ok());
        assert!(validate_account_name(&"😀".repeat(11)).is_err());
        assert!(validate_account_name("..").is_err());
        assert!(validate_account_name("x&calc").is_err());
        assert!(validate_account_name("Public").is_err());
        assert!(validate_account_name("CON").is_err());
        assert!(validate_account_name("默认账户").is_ok());
    }

    #[test]
    fn state_round_trip() {
        let text = r#"{"denyTs":1,"firewall":{"RemoteDesktop-UserMode-In-TCP":false},"testUser":"rdp_test","createdUser":true}"#;
        let s: PrepareState = serde_json::from_str(text).unwrap();
        assert_eq!(s.deny_ts, Some(1));
        assert_eq!(s.test_user.as_deref(), Some("rdp_test"));
        assert_eq!(
            s.firewall.get("RemoteDesktop-UserMode-In-TCP"),
            Some(&Some(false))
        );
    }

    #[test]
    fn state_reads_legacy_script_format() {
        let text = r#"{"denyTs":0,"firewall":{"RemoteDesktop-UserMode-In-TCP":"True","RemoteDesktop-UserMode-In-UDP":"False","Other":null},"testUser":"rdp_test","createdUser":false}"#;
        let s: PrepareState = serde_json::from_str(text).unwrap();
        assert_eq!(
            s.firewall.get("RemoteDesktop-UserMode-In-TCP"),
            Some(&Some(true))
        );
        assert_eq!(
            s.firewall.get("RemoteDesktop-UserMode-In-UDP"),
            Some(&Some(false))
        );
        assert_eq!(s.firewall.get("Other"), Some(&None));
        assert!(s.created_firewall.is_empty());
    }
}
