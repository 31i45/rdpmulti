//! 环境准备与彻底回退：启用 RDP、放通防火墙、创建/登记远程桌面账户。
//! 所有改动都记录在 ProgramData\rdpmulti\prepare-state.json，清理时按首次记录还原。

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{program_data, sys};

pub const ACCOUNT_DESC: &str = "RDP 多开验证账户";
pub const DEFAULT_ACCOUNT: &str = "rdp_test";
const RDP_RULES: [&str; 2] = [
    "RemoteDesktop-UserMode-In-TCP",
    "RemoteDesktop-UserMode-In-UDP",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PrepareState {
    #[serde(default)]
    pub deny_ts: Option<u32>,
    #[serde(default)]
    pub firewall: BTreeMap<String, Option<bool>>,
    #[serde(default)]
    pub test_user: Option<String>,
    #[serde(default)]
    pub created_user: Option<bool>,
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
    program_data().join("rdpmulti").join("prepare-state.json")
}

pub fn load_state() -> Result<Option<PrepareState>, String> {
    let path = state_path();
    if !path.exists() {
        return Ok(None);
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
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败：{e}", path.display()))
}

pub fn validate_account_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("账户名不能为空");
    }
    if name.len() > 20 {
        return Err("账户名最长 20 个字符");
    }
    if name.chars().any(|c| r"\/[]:;|=,+*?<>@".contains(c)) {
        return Err("账户名不能包含 \\ / [ ] : ; | = , + * ? < > @ 等字符");
    }
    if name.ends_with('.') {
        return Err("账户名不能以句点结尾");
    }
    if name.trim() != name {
        return Err("账户名首尾不能有空格");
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

pub fn prepare(name: &str, password: &str, progress: &dyn Fn(&str)) -> Result<PrepReport, String> {
    validate_account_name(name).map_err(str::to_string)?;
    let mut state = load_state()?;
    let prev_created = state.as_ref().and_then(|s| s.created_user);
    let prev_user = state.as_ref().and_then(|s| s.test_user.clone());

    let existed = sys::user_exists(name);
    let mut created_now = false;
    if !existed {
        if password.is_empty() {
            return Err("新账户需要设置密码".into());
        }
        progress("创建本地账户");
        sys::create_user(name, password, ACCOUNT_DESC)?;
        created_now = true;
    }

    progress("加入 Remote Desktop Users");
    let group = sys::remote_desktop_group()?;
    sys::add_to_group(&group, name)?;
    if !sys::is_group_member(&group, name)? {
        return Err(format!(
            "无法将 {name} 加入 {group}，请检查账户状态或系统策略。"
        ));
    }

    let is_ours = sys::user_comment(name).as_deref() == Some(ACCOUNT_DESC);
    let same_as_recorded = prev_created == Some(true) && prev_user.as_deref() == Some(name);
    let created = created_now || is_ours || same_as_recorded;

    if state.is_none() {
        let mut firewall = BTreeMap::new();
        for rule in RDP_RULES {
            firewall.insert(rule.to_string(), sys::firewall_rule_enabled(rule));
        }
        state = Some(PrepareState {
            deny_ts: sys::read_deny_ts(),
            firewall,
            ..Default::default()
        });
    }
    let mut state = state.unwrap();
    state.test_user = Some(name.to_string());
    state.created_user = Some(created);
    save_state(&state)?;

    progress("启用远程桌面");
    sys::write_deny_ts(0)?;

    progress("放通防火墙规则");
    for rule in RDP_RULES {
        if let Err(e) = sys::set_firewall_rule(rule, true) {
            // 某些系统缺少 UDP 规则不影响 TCP 连接；记录在结果里，不中断。
            progress(&format!("提示：{e}"));
        }
    }

    let port = sys::read_rdp_port();
    let mut service_restarted = false;
    if !sys::is_port_listening(port) {
        if sys::service_running("TermService") {
            progress("重启 TermService 使远程桌面设置生效");
            sys::restart_service("TermService")?;
            service_restarted = true;
        } else {
            progress("启动 TermService");
            sys::start_service("TermService")?;
        }
        if !sys::wait_until(Duration::from_secs(60), || sys::is_port_listening(port)) {
            return Err(format!(
                "RDP 端口 {port} 未进入监听状态，请检查 TermService 与防火墙。"
            ));
        }
    }

    let mut targets: Vec<String> = sys::local_ipv4_addresses()
        .into_iter()
        .map(|ip| format!("{ip}:{port}"))
        .collect();
    if targets.is_empty() {
        targets.push(format!("{}:{port}", sys::hostname()));
    }

    Ok(PrepReport {
        account: name.to_string(),
        created,
        port,
        targets,
        service_restarted,
    })
}

pub fn cleanup(progress: &dyn Fn(&str)) -> Result<String, String> {
    let Some(state) = load_state()? else {
        return Err("没有可清理的记录：prepare-state.json 不存在。".into());
    };
    let name = state
        .test_user
        .clone()
        .unwrap_or_else(|| DEFAULT_ACCOUNT.to_string());
    let created = state.created_user.unwrap_or(false)
        || sys::user_comment(&name).as_deref() == Some(ACCOUNT_DESC);

    let mut leftovers = Vec::new();
    if created {
        progress("注销该账户的所有会话");
        let _ = sys::logoff_user_sessions(&name);
        let _ = sys::wait_until(Duration::from_secs(20), || !sys::user_has_sessions(&name));

        let sid = if sys::user_exists(&name) {
            sys::account_sid_string(&name).ok()
        } else {
            None
        };
        if let Some(sid) = &sid {
            progress("删除用户配置文件");
            if sys::delete_profile(sid, &sys::profile_dir(&name)).is_err() {
                std::thread::sleep(Duration::from_secs(2));
                let _ = sys::delete_profile(sid, &sys::profile_dir(&name));
            }
        }

        progress("删除本地账户");
        sys::delete_user(&name)?;

        let profile = sys::profile_dir(&name);
        if profile.exists() {
            let _ = std::fs::remove_dir_all(&profile);
        }
        if let Some(sid) = &sid {
            let _ = sys::reg_delete_tree(
                windows::Win32::System::Registry::HKEY_LOCAL_MACHINE,
                &sys::profile_list_key(sid),
            );
        }
    } else {
        progress("该账户不是本工具创建的，保留账户本身");
    }

    if let Some(deny) = state.deny_ts {
        for (rule, original) in &state.firewall {
            if let Some(original) = original {
                let _ = sys::set_firewall_rule(rule, *original);
            }
        }
        sys::write_deny_ts(deny)?;
        progress(&format!("fDenyTSConnections 还原为 {deny}"));
    }
    let _ = std::fs::remove_file(state_path());

    if state.deny_ts.unwrap_or(0) != 0 {
        if sys::service_running("TermService") {
            let _ = sys::stop_service("TermService");
        }
    } else if !sys::service_running("TermService") {
        let _ = sys::start_service("TermService");
    }

    if created {
        if sys::user_exists(&name) {
            leftovers.push("账户仍存在");
        }
        if sys::profile_dir(&name).exists() {
            leftovers.push("配置文件目录仍存在");
        }
        if sys::user_has_sessions(&name) {
            leftovers.push("仍有会话残留");
        }
        if let Ok(group) = sys::remote_desktop_group() {
            if sys::is_group_member(&group, &name).unwrap_or(false) {
                leftovers.push("仍属于 Remote Desktop Users");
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
            out.push_str(&format!("清理完成，但仍有残留：{}", leftovers.join("、")));
        }
    } else {
        out.push_str("清理完成：系统开关已还原；该账户按约定保留。");
    }
    out.push_str("\n系统事件日志（登录/注销审计记录）无法也不应删除。");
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
}
