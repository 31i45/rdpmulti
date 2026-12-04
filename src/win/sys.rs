//! Windows 系统能力：注册表、服务、本地账户、用户配置文件、会话、防火墙、网络地址。
//!
//! 新代码统一使用 `windows` crate 的 COM/NetAPI；读取类的小接口沿用项目已有的
//! `windows-sys` 调用，避免两套抽象重复。

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows::core::{BSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, FALSE, HLOCAL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::NetManagement::{
    NERR_Success, NERR_UserNotFound, NetApiBufferFree, NetLocalGroupAddMembers,
    NetLocalGroupDelMembers, NetLocalGroupGetMembers, NetUserAdd, NetUserDel, NetUserGetInfo,
    LOCALGROUP_MEMBERS_INFO_0, LOCALGROUP_MEMBERS_INFO_2, UF_DONT_EXPIRE_PASSWD, UF_SCRIPT,
    USER_ACCOUNT_FLAGS, USER_INFO_1, USER_PRIV_USER,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, INetFwRule, NetFwPolicy2};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    LookupAccountNameW, LookupAccountSidW, SetFileSecurityW, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SID_NAME_USE,
};
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_VALUE_TYPE,
};
use windows::Win32::System::RemoteDesktop::{
    WTSClientProtocolType, WTSEnumerateSessionsW, WTSFreeMemory, WTSLogoffSession,
    WTSQuerySessionInformationW, WTSUserName, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
    WTS_SESSION_INFOW,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    StartServiceW, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
    SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn pwstr_text(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { p.to_string().unwrap_or_default() }
}

fn win_err(ctx: &str, code: u32) -> String {
    format!("{ctx} 失败（Win32 错误 {code}）")
}

pub fn last_error(ctx: &str) -> String {
    unsafe {
        let code = windows::Win32::Foundation::GetLastError().0;
        win_err(ctx, code)
    }
}

// ---------------------------------------------------------------------------
// 注册表
// ---------------------------------------------------------------------------

fn open_key(root: HKEY, sub: &str, access: REG_SAM_FLAGS) -> Option<HKEY> {
    let sub_w = wide(sub);
    let mut key = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), Some(0), access, &mut key) };
    (rc.0 == 0).then_some(key)
}

pub fn reg_read_u32(root: HKEY, sub: &str, name: &str) -> Option<u32> {
    let key = open_key(root, sub, KEY_READ)?;
    let name_w = wide(name);
    let mut kind = REG_VALUE_TYPE(0);
    let mut size = 4u32;
    let mut value = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut kind),
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut size),
        )
    };
    unsafe {
        let _ = RegCloseKey(key);
    }
    (rc.0 == 0 && kind == REG_DWORD && size == 4).then_some(value)
}

pub fn reg_write_u32(root: HKEY, sub: &str, name: &str, value: u32) -> Result<(), String> {
    let sub_w = wide(sub);
    let mut key = HKEY::default();
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WRITE,
            None,
            &mut key,
            None,
        )
    };
    if rc.0 != 0 {
        return Err(win_err("打开注册表项", rc.0));
    }
    let name_w = wide(name);
    let data = value.to_le_bytes();
    let rc = unsafe {
        RegSetValueExW(
            key,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_DWORD,
            Some(&data),
        )
    };
    unsafe {
        let _ = RegCloseKey(key);
    }
    if rc.0 != 0 {
        return Err(win_err("写入注册表值", rc.0));
    }
    Ok(())
}

pub fn reg_delete_tree(root: HKEY, sub: &str) -> Result<(), String> {
    let sub_w = wide(sub);
    let rc = unsafe { RegDeleteTreeW(root, PCWSTR(sub_w.as_ptr())) };
    // 目标项本来就不存在时视为已删除。
    if rc.0 != 0 && rc.0 != windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.0 {
        return Err(win_err("删除注册表项", rc.0));
    }
    Ok(())
}

pub fn ts_key() -> &'static str {
    r"SYSTEM\CurrentControlSet\Control\Terminal Server"
}

pub fn read_deny_ts() -> Option<u32> {
    reg_read_u32(HKEY_LOCAL_MACHINE, ts_key(), "fDenyTSConnections")
}

pub fn write_deny_ts(value: u32) -> Result<(), String> {
    reg_write_u32(HKEY_LOCAL_MACHINE, ts_key(), "fDenyTSConnections", value)
}

pub fn read_rdp_port() -> u16 {
    reg_read_u32(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "PortNumber",
    )
    .and_then(|v| u16::try_from(v).ok())
    .filter(|v| *v != 0)
    .unwrap_or(3389)
}

pub fn apps_use_light_theme() -> bool {
    reg_read_u32(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "AppsUseLightTheme",
    )
    .unwrap_or(1)
        != 0
}

// ---------------------------------------------------------------------------
// 服务
// ---------------------------------------------------------------------------

pub fn service_status(name: &str) -> Option<(u32, u32)> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).ok()?;
        let name_w = wide(name);
        let svc = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS).ok();
        let mut out = None;
        if let Some(svc) = svc {
            let mut buf = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
            let mut needed = 0u32;
            let ok = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(&mut buf), &mut needed);
            if ok.is_ok() {
                let status =
                    std::ptr::read_unaligned(buf.as_ptr() as *const SERVICE_STATUS_PROCESS);
                out = Some((status.dwCurrentState.0, status.dwProcessId));
            }
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
        out
    }
}

pub fn service_running(name: &str) -> bool {
    service_status(name)
        .is_some_and(|(s, _)| s == windows::Win32::System::Services::SERVICE_RUNNING.0)
}

pub fn start_service(name: &str) -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|_| last_error("打开服务管理器"))?;
        let name_w = wide(name);
        let svc = OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_START | SERVICE_QUERY_STATUS,
        )
        .map_err(|_| last_error("打开服务"))?;
        let rc = StartServiceW(svc, None);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        // 1056 = 服务已在运行
        if let Err(e) = rc {
            let win32 = e.code().0 as u32 & 0xFFFF;
            if win32 != 1056 {
                return Err(format!("启动 {name} 失败（Win32 错误 {win32}）"));
            }
        }
        Ok(())
    }
}

pub fn stop_service(name: &str) -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|_| last_error("打开服务管理器"))?;
        let name_w = wide(name);
        let svc = OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        )
        .map_err(|_| last_error("打开服务"))?;
        let mut status = SERVICE_STATUS::default();
        let rc = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        if let Err(e) = rc {
            // 1051 = 有依赖服务正在运行；1062 = 服务未启动。
            let hr = e.code().0 as u32;
            let win32 = hr & 0xFFFF;
            if win32 == 1062 {
                return Ok(());
            }
            if win32 != 1051 {
                return Err(format!("停止 {name} 失败（Win32 错误 {win32}）"));
            }
            if let Err(e) = stop_dependents_with_net(name) {
                return Err(format!("停止 {name} 失败：{e}"));
            }
        }
    }
    Ok(())
}

/// ControlService 不会自动停止依赖服务；旧脚本的 Stop-Service -Force 会。
/// 用 net stop /y 作为等价的强制停止路径。
fn stop_dependents_with_net(name: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let net = system32_path("net.exe");
    let mut cmd = std::process::Command::new(net);
    cmd.args(["stop", name, "/y"])
        .creation_flags(CREATE_NO_WINDOW);
    let out = run_output_limited(cmd, Duration::from_secs(60))
        .map_err(|e| format!("调用 net stop 失败：{e}"))?;
    if !out.status.success() {
        let text = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "{}（net stop 退出码 {:?}）",
            text.trim(),
            out.status.code()
        ));
    }
    Ok(())
}

pub fn restart_service(name: &str) -> Result<(), String> {
    stop_service(name)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if service_status(name)
            .is_some_and(|(s, _)| s == windows::Win32::System::Services::SERVICE_STOPPED.0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    start_service(name)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if service_running(name) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("{name} 未能在 20 秒内进入运行状态"))
}

pub fn is_port_listening(port: u16) -> bool {
    // 与 host.rs 相同的 GetExtendedTcpTable 逻辑；端口按网络字节序存放。
    use windows_sys::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable;
    let mut size = 0u32;
    unsafe {
        GetExtendedTcpTable(null_mut(), &mut size, 0, 2, 0, 0);
    }
    if size == 0 {
        return false;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0, 2, 0, 0) };
    if rc != 0 || buf.len() < 4 {
        return false;
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    for i in 0..count {
        let off = 4 + i * 20;
        if off + 20 > buf.len() {
            break;
        }
        let raw = u32::from_le_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]);
        let p = (((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF)) as u16;
        if p == port {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 本地账户与用户配置文件
// ---------------------------------------------------------------------------

pub fn user_exists(name: &str) -> bool {
    unsafe {
        let name_w = wide(name);
        let mut buf: *mut u8 = null_mut();
        let rc = NetUserGetInfo(PCWSTR::null(), PCWSTR(name_w.as_ptr()), 1, &mut buf);
        if !buf.is_null() {
            let _ = NetApiBufferFree(Some(buf as *const c_void));
        }
        rc == NERR_Success
    }
}

pub fn user_comment(name: &str) -> Option<String> {
    unsafe {
        let name_w = wide(name);
        let mut buf: *mut u8 = null_mut();
        let rc = NetUserGetInfo(PCWSTR::null(), PCWSTR(name_w.as_ptr()), 1, &mut buf);
        if rc != NERR_Success || buf.is_null() {
            return None;
        }
        let info = &*(buf as *const USER_INFO_1);
        let text = pwstr_text(info.usri1_comment);
        let _ = NetApiBufferFree(Some(buf as *const c_void));
        (!text.is_empty()).then_some(text)
    }
}

pub fn create_user(name: &str, password: &str, comment: &str) -> Result<(), String> {
    let mut name_w = wide(name);
    let mut pass_w = wide(password);
    let mut comment_w = wide(comment);
    let mut info = USER_INFO_1 {
        usri1_name: PWSTR(name_w.as_mut_ptr()),
        usri1_password: PWSTR(pass_w.as_mut_ptr()),
        usri1_password_age: 0,
        usri1_priv: USER_PRIV_USER,
        usri1_home_dir: PWSTR::null(),
        usri1_comment: PWSTR(comment_w.as_mut_ptr()),
        usri1_flags: USER_ACCOUNT_FLAGS(UF_SCRIPT.0 | UF_DONT_EXPIRE_PASSWD.0),
        usri1_script_path: PWSTR::null(),
    };
    let mut parm_err = 0u32;
    let rc = unsafe {
        NetUserAdd(
            PCWSTR::null(),
            1,
            &mut info as *mut _ as *const u8,
            Some(&mut parm_err),
        )
    };
    // 立即擦除密码副本
    for b in pass_w.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    if rc != NERR_Success {
        return Err(format!(
            "创建本地账户 {name} 失败（NetAPI 错误 {rc}；常见原因是密码不满足本地密码策略）"
        ));
    }
    Ok(())
}

pub fn set_user_password(name: &str, password: &str) -> Result<(), String> {
    use windows::Win32::NetworkManagement::NetManagement::{NetUserSetInfo, USER_INFO_1003};
    let name_w = wide(name);
    let mut pass_w = wide(password);
    let mut info = USER_INFO_1003 {
        usri1003_password: PWSTR(pass_w.as_mut_ptr()),
    };
    let rc = unsafe {
        NetUserSetInfo(
            PCWSTR::null(),
            PCWSTR(name_w.as_ptr()),
            1003,
            &mut info as *mut _ as *const u8,
            None,
        )
    };
    for b in pass_w.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    if rc != NERR_Success {
        return Err(format!(
            "更新账户 {name} 的密码失败（NetAPI 错误 {rc}；请检查密码策略）"
        ));
    }
    Ok(())
}

pub fn delete_user(name: &str) -> Result<(), String> {
    let name_w = wide(name);
    let rc = unsafe { NetUserDel(PCWSTR::null(), PCWSTR(name_w.as_ptr())) };
    if rc != NERR_Success && rc != NERR_UserNotFound {
        return Err(format!("删除本地账户 {name} 失败（NetAPI 错误 {rc}）"));
    }
    Ok(())
}

pub fn remote_desktop_group() -> Result<String, String> {
    unsafe {
        let mut sid = PSID::default();
        ConvertStringSidToSidW(PCWSTR(wide("S-1-5-32-555").as_ptr()), &mut sid)
            .map_err(|_| last_error("解析 Remote Desktop Users SID"))?;

        let mut name_len = 0u32;
        let mut domain_len = 0u32;
        let mut use_type = SID_NAME_USE::default();
        let _ = LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR::null()),
            &mut name_len,
            Some(PWSTR::null()),
            &mut domain_len,
            &mut use_type,
        );
        if name_len == 0 {
            let _ = LocalFree(Some(HLOCAL(sid.0)));
            return Err(last_error("查询 Remote Desktop Users 本地化组名"));
        }
        let mut name_buf = vec![0u16; name_len as usize];
        let mut domain_buf = vec![0u16; domain_len as usize];
        let rc = LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_len,
            &mut use_type,
        );
        let _ = LocalFree(Some(HLOCAL(sid.0)));
        if rc.is_err() {
            return Err(last_error("查询 Remote Desktop Users 本地化组名"));
        }
        name_buf.truncate(name_len as usize);
        Ok(String::from_utf16_lossy(&name_buf))
    }
}

/// 按 SID 加入组，避免同名域账户或本机名解析差异导致加错/加不上。
pub fn add_to_group(group: &str, user: &str) -> Result<(), String> {
    let group_w = wide(group);
    let sid_buf = account_sid(user)?;
    let info = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: PSID(sid_buf.as_ptr() as *mut c_void),
    };
    let rc = unsafe {
        NetLocalGroupAddMembers(
            PCWSTR::null(),
            PCWSTR(group_w.as_ptr()),
            0,
            &info as *const _ as *const u8,
            1,
        )
    };
    // 1378 = 已是组成员
    if rc != NERR_Success && rc != 1378 {
        return Err(format!("将 {user} 加入 {group} 失败（NetAPI 错误 {rc}）"));
    }
    Ok(())
}

pub fn remove_from_group(group: &str, user: &str) -> Result<(), String> {
    let group_w = wide(group);
    let sid_buf = account_sid(user)?;
    let info = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: PSID(sid_buf.as_ptr() as *mut c_void),
    };
    let rc = unsafe {
        NetLocalGroupDelMembers(
            PCWSTR::null(),
            PCWSTR(group_w.as_ptr()),
            0,
            &info as *const _ as *const u8,
            1,
        )
    };
    // 1377 = 不是组成员（已还原）。1378 表示成员仍在组内，必须回查，不能假报成功。
    if rc == NERR_Success || rc == 1377 {
        return Ok(());
    }
    if rc == 1378 && matches!(is_group_member(group, user), Ok(false)) {
        return Ok(());
    }
    Err(format!("将 {user} 移出 {group} 失败（NetAPI 错误 {rc}）"))
}

pub fn is_group_member(group: &str, user: &str) -> Result<bool, String> {
    // 账户已被删除时不可能还是组成员；查询 SID 会返回 1332，不能当成“无法确认”。
    if !user_exists(user) {
        return Ok(false);
    }
    let group_w = wide(group);
    let want = match account_sid_string(user) {
        Ok(sid) => sid,
        // 1332 = 查询与 SID 之间账户被删除；此时不可能是组成员。
        Err(e) if e.contains("1332") => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut buf: *mut u8 = null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    let rc = unsafe {
        NetLocalGroupGetMembers(
            PCWSTR::null(),
            PCWSTR(group_w.as_ptr()),
            2,
            &mut buf,
            u32::MAX,
            &mut read,
            &mut total,
            None,
        )
    };
    if rc != NERR_Success {
        return Err(format!("读取 {group} 成员失败（NetAPI 错误 {rc}）"));
    }
    if buf.is_null() || read == 0 {
        // 空组会返回成功 + NULL 缓冲区，这是正常状态而不是错误。
        if !buf.is_null() {
            unsafe {
                let _ = NetApiBufferFree(Some(buf as *const c_void));
            }
        }
        return Ok(false);
    }
    let members = unsafe {
        std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_2, read as usize)
    };
    // 按 SID 比较，避免把同名域账户误判成本地测试账户。
    let found = members
        .iter()
        .any(|m| sid_to_string(m.lgrmi2_sid).is_some_and(|sid| sid.eq_ignore_ascii_case(&want)));
    unsafe {
        let _ = NetApiBufferFree(Some(buf as *const c_void));
    }
    Ok(found)
}

fn account_sid(name: &str) -> Result<Vec<u8>, String> {
    unsafe {
        let name_w = wide(name);
        let mut sid_len = 0u32;
        let mut domain_len = 0u32;
        let mut use_type = SID_NAME_USE::default();
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_w.as_ptr()),
            None,
            &mut sid_len,
            None,
            &mut domain_len,
            &mut use_type,
        );
        if sid_len == 0 {
            return Err(last_error("查询账户 SID"));
        }
        let mut sid_buf = vec![0u8; sid_len as usize];
        let mut domain_buf = vec![0u16; domain_len as usize];
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_w.as_ptr()),
            Some(PSID(sid_buf.as_mut_ptr() as *mut c_void)),
            &mut sid_len,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_len,
            &mut use_type,
        )
        .map_err(|_| last_error("查询账户 SID"))?;
        sid_buf.truncate(sid_len as usize);
        Ok(sid_buf)
    }
}

/// 账户名 → SID 字符串（S-1-5-21-...）。
pub fn account_sid_string(name: &str) -> Result<String, String> {
    let sid_buf = account_sid(name)?;
    sid_to_string(PSID(sid_buf.as_ptr() as *mut c_void))
        .ok_or_else(|| last_error("转换 SID 字符串"))
}

fn sid_to_string(sid: PSID) -> Option<String> {
    let mut string_sid = PWSTR::null();
    unsafe {
        windows::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &mut string_sid)
            .ok()?;
        let text = pwstr_text(string_sid);
        let _ = LocalFree(Some(HLOCAL(string_sid.0 as *mut c_void)));
        Some(text)
    }
}

pub fn system32_dir() -> PathBuf {
    super::system_dir()
}

pub fn system32_path(name: &str) -> PathBuf {
    system32_dir().join(name)
}

pub fn profile_dir(name: &str) -> PathBuf {
    super::users_dir().join(name)
}

/// 状态文件、缓存文件只信任 Administrators 或 SYSTEM 创建的内容。
fn sddl_descriptor(sddl: &str) -> Result<PSECURITY_DESCRIPTOR, String> {
    let sddl_w = wide(sddl);
    let mut sd = PSECURITY_DESCRIPTOR(null_mut());
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("解析安全描述符失败：{e}"))?;
    }
    Ok(sd)
}

fn free_descriptor(sd: PSECURITY_DESCRIPTOR) {
    if !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }
}

/// 新建目录时直接使用仅 SYSTEM/Administrators 可写的受保护 DACL。
/// 这样 ProgramData 的继承 ACL 不会在 create→acl_restrict 之间留下标准用户可写窗口。
pub fn create_private_dir(path: &Path) -> Result<(), String> {
    if path.exists() {
        // 已被其它实例/攻击者抢先创建：先收紧 DACL，再由调用方清理不可信子项。
        return harden_dir_dacl(path);
    }
    let sd = sddl_descriptor("O:BAD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: FALSE,
    };
    let path_w = wide(&path.to_string_lossy());
    let result = unsafe { CreateDirectoryW(PCWSTR(path_w.as_ptr()), Some(&sa)) };
    free_descriptor(sd);
    match result {
        Ok(()) => Ok(()),
        // 另一个线程/实例已创建：交给后续 DACL 检查和清理。
        Err(_) if path.is_dir() => Ok(()),
        Err(e) => Err(format!("创建目录 {} 失败：{e}", path.display())),
    }
}

/// 对已存在目录先设置受保护 DACL，再删除不可信子项，避免递归 setowner 洗白。
pub fn harden_dir_dacl(path: &Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("读取目录 {} 属性失败：{e}", path.display()))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!("拒绝收紧重解析点 {} 的 DACL", path.display()));
    }
    let sd = sddl_descriptor("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")?;
    let path_w = wide(&path.to_string_lossy());
    let ok = unsafe { SetFileSecurityW(PCWSTR(path_w.as_ptr()), DACL_SECURITY_INFORMATION, sd) };
    let err = (!ok.as_bool()).then(windows::core::Error::from_thread);
    free_descriptor(sd);
    match err {
        None => Ok(()),
        Some(e) => Err(format!("收紧目录 {} 的 DACL 失败：{e}", path.display())),
    }
}

/// 把单个文件所有者改为 Administrators；提权进程新建文件默认属主仍可能是用户 SID。
pub fn set_file_owner_admin(path: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new(system32_path("icacls.exe"));
    cmd.arg(path)
        .args(["/setowner", "*S-1-5-32-544", "/L"])
        .creation_flags(CREATE_NO_WINDOW);
    let out = run_output_limited(cmd, Duration::from_secs(10))?;
    if out.status.success() {
        return Ok(());
    }
    // 某些安全基线会拒绝 icacls 改属主；takeown /a 是等价的备用路径。
    let mut takeown = std::process::Command::new(system32_path("takeown.exe"));
    takeown
        .arg("/f")
        .arg(path)
        .arg("/a")
        .creation_flags(CREATE_NO_WINDOW);
    let out2 = run_output_limited(takeown, Duration::from_secs(10))?;
    if out2.status.success() {
        Ok(())
    } else {
        let text = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!(
            "设置 {} 所有者为 Administrators 失败：{text}",
            path.display()
        ))
    }
}

pub fn file_owner_is_trusted(path: &Path) -> bool {
    let w = wide(&path.to_string_lossy());
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR(null_mut());
    let rc = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(w.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        )
    };
    if rc.0 != 0 || sd.0.is_null() {
        return false;
    }
    let mut text = PWSTR::null();
    let trusted = unsafe { ConvertSidToStringSidW(owner, &mut text) }.is_ok() && {
        let sid = pwstr_text(text);
        sid == "S-1-5-32-544" || sid == "S-1-5-18"
    };
    if !text.is_null() {
        unsafe {
            LocalFree(Some(HLOCAL(text.0 as *mut c_void)));
        }
    }
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
    trusted
}

pub fn profile_list_key(sid: &str) -> String {
    format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}")
}

/// 带超时地捕获 stdout/stderr；读取线程与等待并行，避免管道写满导致假死。
fn run_output_limited(
    mut cmd: std::process::Command,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut data = Vec::new();
        if let Some(mut pipe) = stdout {
            let _ = pipe.read_to_end(&mut data);
        }
        data
    });
    let err_thread = std::thread::spawn(move || {
        let mut data = Vec::new();
        if let Some(mut pipe) = stderr {
            let _ = pipe.read_to_end(&mut data);
        }
        data
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                timed_out = true;
                break child.wait().ok();
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    if timed_out {
        return Err("命令执行超时".into());
    }
    Ok(std::process::Output {
        status: status.ok_or_else(|| "命令未返回退出码".to_string())?,
        stdout,
        stderr,
    })
}

fn run_limited(mut cmd: std::process::Command, timeout: Duration) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(mut child) = cmd.creation_flags(CREATE_NO_WINDOW).spawn() else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                // 超时或等待失败：杀掉子进程，绝不把 GUI 永久卡住。
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// 配置目录可能被旧 ACL（只有原用户有权限）或残留进程占住。
/// 先普通删除；失败才接管根目录所有权、重置根 ACL 并重试。
/// 关键：所有外部命令都不带 /T，也不递归遍历 Profile，避免 junction 循环导致 CPU 卡死。
pub fn remove_dir_force(path: &Path, restore_user: Option<&str>) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if !path.exists() {
        return Ok(());
    }
    // 只接受普通目录，绝不跟随重解析点。
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {}
        Ok(_) => return Err(format!("拒绝删除重解析点：{}", path.display())),
        Err(e) => return Err(format!("读取目录属性失败：{e}")),
    }
    if std::fs::remove_dir_all(path).is_ok() {
        return Ok(());
    }

    let takeown = system32_path("takeown.exe");
    let _ = run_limited(
        {
            let mut c = std::process::Command::new(&takeown);
            c.arg("/f").arg(path).arg("/a");
            c
        },
        Duration::from_secs(15),
    );
    let icacls = system32_path("icacls.exe");
    let _ = run_limited(
        {
            let mut c = std::process::Command::new(&icacls);
            c.arg(path).args(["/reset", "/C"]);
            c
        },
        Duration::from_secs(10),
    );
    let _ = run_limited(
        {
            let mut c = std::process::Command::new(&icacls);
            c.arg(path).args([
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-32-545:(OI)(CI)RX",
                "/C",
            ]);
            c
        },
        Duration::from_secs(10),
    );

    let mut last = String::new();
    for attempt in 0..3 {
        match std::fs::remove_dir_all(path) {
            Ok(()) => break,
            Err(e) => {
                last = e.to_string();
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(800));
                }
            }
        }
    }
    if path.exists() {
        // 删除失败时把账户的访问权还回去，避免目录留下却无法再次登录。
        if let Some(user) = restore_user {
            let _ = run_limited(
                {
                    let mut c = std::process::Command::new(&icacls);
                    c.arg(path).args(["/grant:r"]);
                    c.arg(format!("{user}:(OI)(CI)F")).arg("/C");
                    c
                },
                Duration::from_secs(10),
            );
        }
        return Err(format!(
            "目录仍被占用或权限不足（{last}）；请关闭占用该目录的程序后重试"
        ));
    }
    Ok(())
}

type FnDeleteProfileW = unsafe extern "system" fn(*const u16, *const u16, *const u16) -> i32;

pub fn delete_profile(sid: &str, path: &Path) -> Result<(), String> {
    unsafe {
        let dll = system32_path("userenv.dll");
        let lib = LoadLibraryW(PCWSTR(wide(&dll.to_string_lossy()).as_ptr()))
            .map_err(|_| last_error("加载 userenv.dll"))?;
        let result = (|| -> Result<(), String> {
            let proc = GetProcAddress(lib, windows::core::s!("DeleteProfileW"))
                .ok_or_else(|| "userenv.dll 缺少 DeleteProfileW".to_string())?;
            let f: FnDeleteProfileW = std::mem::transmute(proc);
            let sid_w = wide(sid);
            let path_w = wide(&path.to_string_lossy());
            let rc = f(sid_w.as_ptr(), path_w.as_ptr(), null());
            if rc == 0 {
                return Err(last_error("删除用户配置文件"));
            }
            Ok(())
        })();
        let _ = windows::Win32::Foundation::FreeLibrary(lib);
        result
    }
}

// ---------------------------------------------------------------------------
// 会话
// ---------------------------------------------------------------------------

/// 当前进程是否运行在 RDP 会话中。清理时若为真，不应停止 TermService，否则会切断自己。
pub fn current_session_is_remote() -> bool {
    let mut buf = PWSTR::null();
    let mut len = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSClientProtocolType,
            &mut buf,
            &mut len,
        )
    };
    if ok.is_err() || buf.is_null() || len < 2 {
        return false;
    }
    let protocol = unsafe { *(buf.0 as *const u16) };
    unsafe { WTSFreeMemory(buf.0 as *mut c_void) };
    // WTS_PROTOCOL_TYPE_CONSOLE = 0；其余（RDP/ICA）都按远程处理。
    protocol != 0
}

pub fn logoff_user_sessions(name: &str) -> Result<usize, String> {
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    let ok = unsafe {
        WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut info, &mut count)
    };
    if ok.is_err() || info.is_null() {
        return Ok(0);
    }
    let sessions = unsafe { std::slice::from_raw_parts(info, count as usize) };
    let mut ids = Vec::new();
    for s in sessions {
        let mut buf = PWSTR::null();
        let mut bytes = 0u32;
        let rc = unsafe {
            WTSQuerySessionInformationW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                s.SessionId,
                WTSUserName,
                &mut buf,
                &mut bytes,
            )
        };
        if rc.is_ok() && !buf.is_null() {
            let user = pwstr_text(buf);
            unsafe { WTSFreeMemory(buf.0 as *mut c_void) };
            if user.eq_ignore_ascii_case(name) {
                ids.push(s.SessionId);
            }
        }
    }
    unsafe { WTSFreeMemory(info as *mut c_void) };
    for id in &ids {
        let _ = unsafe { WTSLogoffSession(Some(WTS_CURRENT_SERVER_HANDLE), *id, false) };
    }
    Ok(ids.len())
}

pub fn user_has_sessions(name: &str) -> bool {
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    let ok = unsafe {
        WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut info, &mut count)
    };
    if ok.is_err() || info.is_null() {
        return false;
    }
    let sessions = unsafe { std::slice::from_raw_parts(info, count as usize) };
    let mut found = false;
    for s in sessions {
        let mut buf = PWSTR::null();
        let mut bytes = 0u32;
        let rc = unsafe {
            WTSQuerySessionInformationW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                s.SessionId,
                WTSUserName,
                &mut buf,
                &mut bytes,
            )
        };
        if rc.is_ok() && !buf.is_null() {
            let user = pwstr_text(buf);
            unsafe { WTSFreeMemory(buf.0 as *mut c_void) };
            if user.eq_ignore_ascii_case(name) {
                found = true;
                break;
            }
        }
    }
    unsafe { WTSFreeMemory(info as *mut c_void) };
    found
}

// ---------------------------------------------------------------------------
// 防火墙
// ---------------------------------------------------------------------------

fn firewall_policy() -> Result<INetFwPolicy2, String> {
    unsafe {
        CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)
            .map_err(|e| format!("连接 Windows 防火墙失败（HRESULT 0x{:08X}）", e.code().0))
    }
}

fn firewall_rule(policy: &INetFwPolicy2, name: &str) -> Result<INetFwRule, String> {
    unsafe {
        let rules = policy
            .Rules()
            .map_err(|e| format!("读取防火墙规则失败（0x{:08X}）", e.code().0))?;
        rules
            .Item(&BSTR::from(name))
            .map_err(|_| format!("防火墙规则不存在：{name}"))
    }
}

pub fn firewall_rule_enabled(name: &str) -> Option<bool> {
    let policy = firewall_policy().ok()?;
    let rule = firewall_rule(&policy, name).ok()?;
    let enabled = unsafe { rule.Enabled().ok()? };
    Some(enabled == VARIANT_TRUE)
}

pub fn set_firewall_rule(name: &str, enabled: bool) -> Result<(), String> {
    let policy = firewall_policy()?;
    let rule = firewall_rule(&policy, name)?;
    unsafe {
        rule.SetEnabled(if enabled { VARIANT_TRUE } else { VARIANT_FALSE })
            .map_err(|e| format!("设置防火墙规则 {name} 失败（0x{:08X}）", e.code().0))
    }
}

/// 仅在该规则仍存在时设置状态；返回是否找到规则。组策略/安全软件可能已删除系统规则。
pub fn set_firewall_rule_when_present(name: &str, enabled: bool) -> Result<bool, String> {
    let policy = firewall_policy()?;
    let rules = unsafe { policy.Rules() }
        .map_err(|e| format!("读取防火墙规则失败（0x{:08X}）", e.code().0))?;
    let rule = match unsafe { rules.Item(&BSTR::from(name)) } {
        Ok(rule) => rule,
        Err(e) if matches!(e.code().0 as u32, 0x8007_0002 | 0x8007_0490) => return Ok(false),
        Err(e) => {
            return Err(format!(
                "读取防火墙规则 {name} 失败（0x{:08X}）",
                e.code().0
            ))
        }
    };
    unsafe {
        rule.SetEnabled(if enabled { VARIANT_TRUE } else { VARIANT_FALSE })
            .map_err(|e| format!("设置防火墙规则 {name} 失败（0x{:08X}）", e.code().0))?;
    }
    Ok(true)
}

fn netsh(args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = system32_path("netsh.exe");
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args).creation_flags(CREATE_NO_WINDOW);
    let out = run_output_limited(cmd, Duration::from_secs(30))
        .map_err(|e| format!("调用 netsh 失败：{e}"))?;
    if !out.status.success() {
        let mut text = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if text.is_empty() {
            text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
        return Err(format!("netsh 退出码 {:?}：{text}", out.status.code()));
    }
    Ok(())
}

/// 系统自带的远程桌面规则可能被策略删除；此时为实际 RDP 端口创建等价规则。
pub fn create_firewall_rule(name: &str, port: u16, protocol: &str) -> Result<(), String> {
    let name_arg = format!("name={name}");
    let proto_arg = format!("protocol={protocol}");
    let port_arg = format!("localport={port}");
    netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &name_arg,
        "dir=in",
        "action=allow",
        // 与系统自带 RDP 规则一致（Profile=Any）；旧脚本也是启用 Any 配置文件的规则。
        "profile=any",
        &proto_arg,
        &port_arg,
    ])
    .map_err(|e| format!("创建防火墙规则 {name} 失败：{e}"))
}

pub fn set_firewall_rule_profile(name: &str, profile: &str) -> Result<(), String> {
    let name_arg = format!("name={name}");
    let profile_arg = format!("profile={profile}");
    netsh(&[
        "advfirewall",
        "firewall",
        "set",
        "rule",
        &name_arg,
        "new",
        &profile_arg,
    ])
    .map_err(|e| format!("收紧防火墙规则 {name} 的网络配置文件失败：{e}"))
}

pub fn delete_firewall_rule(name: &str) -> Result<(), String> {
    let policy = firewall_policy()?;
    let rules = unsafe { policy.Rules() }
        .map_err(|e| format!("读取防火墙规则失败（0x{:08X}）", e.code().0))?;
    match unsafe { rules.Remove(&BSTR::from(name)) } {
        Ok(()) => Ok(()),
        // 删除是幂等操作：规则已经不存在时视为成功。
        Err(e) if matches!(e.code().0 as u32, 0x8007_0002 | 0x8007_0490) => Ok(()),
        Err(e) => Err(format!(
            "删除防火墙规则 {name} 失败（0x{:08X}）",
            e.code().0
        )),
    }
}

// ---------------------------------------------------------------------------
// 网络地址 / 系统信息
// ---------------------------------------------------------------------------

pub fn local_ipv4_addresses() -> Vec<String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 0u32;
    unsafe {
        GetAdaptersAddresses(AF_INET.0 as u32, flags, None, None, &mut size);
    }
    if size == 0 {
        return Vec::new();
    }
    let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let rc = unsafe {
        GetAdaptersAddresses(
            AF_INET.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        )
    };
    if rc != 0 {
        return Vec::new();
    }
    let mut out: Vec<(bool, u32, String)> = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    unsafe {
        while !cur.is_null() {
            // 有默认网关的网卡通常是真正在上网的 Wi-Fi/以太网；
            // 同时再按 metric 排序，避免 VMware/Hyper-V/WSL 的 host-only 地址排在前面。
            let mut gateway = (*cur).FirstGatewayAddress;
            let mut has_gateway = false;
            while !gateway.is_null() {
                let sa = (*gateway).Address.lpSockaddr;
                if !sa.is_null() && (*sa).sa_family.0 == AF_INET.0 {
                    has_gateway = true;
                    break;
                }
                gateway = (*gateway).Next;
            }
            let metric = (*cur).Ipv4Metric;
            let mut ua = (*cur).FirstUnicastAddress;
            while !ua.is_null() {
                let sa = (*ua).Address.lpSockaddr;
                if !sa.is_null() && (*sa).sa_family.0 == AF_INET.0 {
                    let sin = &*(sa as *const SOCKADDR_IN);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                    if !ip.is_loopback() && !ip.is_link_local() {
                        out.push((has_gateway, metric, ip.to_string()));
                    }
                }
                ua = (*ua).Next;
            }
            cur = (*cur).Next;
        }
    }
    out.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut seen = std::collections::HashSet::new();
    out.into_iter()
        .filter(|(_, _, ip)| seen.insert(ip.clone()))
        .map(|(_, _, ip)| ip)
        .collect()
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".into())
}

/// 在递归 ACL 操作前拒绝树内任何重解析点，避免把权限改动引向树外。
fn reject_reparse_tree(dir: &Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let mut stack = vec![dir.to_path_buf()];
    let mut visited = 0usize;
    while let Some(path) = stack.pop() {
        visited += 1;
        if visited > 20_000 {
            return Err(format!("拒绝处理条目过多的目录：{}", dir.display()));
        }
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("读取 {} 属性失败：{e}", path.display()))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "拒绝在包含重解析点的目录上递归修改 ACL：{}",
                path.display()
            ));
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path)
                .map_err(|e| format!("读取 {} 失败：{e}", path.display()))?
            {
                stack.push(
                    entry
                        .map_err(|e| format!("遍历 {} 失败：{e}", dir.display()))?
                        .path(),
                );
            }
        }
    }
    Ok(())
}

pub fn acl_restrict(dir: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // 先拒绝树内任何重解析点：标准用户可以预建 junction 把递归 ACL 操作引向别处。
    reject_reparse_tree(dir)?;
    let icacls = system32_path("icacls.exe");

    // 普通用户若能预建该目录，就可能成为所有者并保留 WRITE_DAC；强制改为 Administrators。
    // /L 只作用于链接本身，避免任何链接被 icacls 跟随。
    let mut set_owner = std::process::Command::new(&icacls);
    set_owner
        .arg(dir)
        .arg("/setowner")
        .arg("*S-1-5-32-544")
        .arg("/T")
        .arg("/L")
        .creation_flags(CREATE_NO_WINDOW);
    let owner_ok = run_limited(set_owner, Duration::from_secs(30));
    if !owner_ok {
        let takeown = system32_path("takeown.exe");
        // 旧版本可能已经用 /T /inheritance:r 把访问权剥掉；takeown 递归恢复所有权。
        // 所有者改为 Administrators 后，即使 setowner 无法再次执行，也能继续写 DACL。
        let mut cmd = std::process::Command::new(takeown);
        cmd.arg("/f")
            .arg(dir)
            .arg("/a")
            .arg("/r")
            .arg("/d")
            .arg("y")
            .creation_flags(CREATE_NO_WINDOW);
        let out = run_output_limited(cmd, Duration::from_secs(60))
            .map_err(|e| format!("调用 takeown 失败：{e}"))?;
        if !out.status.success() {
            let mut text = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if text.is_empty() {
                text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            }
            return Err(format!(
                "设置目录所有者失败（icacls / takeown {:?}）：{}；{text}",
                out.status.code(),
                dir.display()
            ));
        }
    }

    let run = |args: &[&std::ffi::OsStr]| -> Result<(), String> {
        let mut cmd = std::process::Command::new(&icacls);
        cmd.args(args).creation_flags(CREATE_NO_WINDOW);
        let out = run_output_limited(cmd, Duration::from_secs(30))
            .map_err(|e| format!("调用 icacls 失败：{e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let mut text = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if text.is_empty() {
            text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
        Err(format!(
            "收紧目录 ACL 失败（icacls 退出码 {:?}）：{}；{text}",
            out.status.code(),
            dir.display()
        ))
    };

    // 先清掉历史版本/其它程序留下的显式 ACE，再按白名单重建；
    // /reset 会把继承关系恢复，不会像 /inheritance:r /T 那样锁死子文件。
    let reset_args: Vec<&std::ffi::OsStr> = vec![
        dir.as_os_str(),
        std::ffi::OsStr::new("/reset"),
        std::ffi::OsStr::new("/T"),
        std::ffi::OsStr::new("/L"),
    ];
    run(&reset_args)?;

    // 只对根目录移除继承，避免把每个子文件的继承权限也剥掉。
    let root_args: Vec<&std::ffi::OsStr> = vec![
        dir.as_os_str(),
        std::ffi::OsStr::new("/inheritance:r"),
        std::ffi::OsStr::new("/grant:r"),
        std::ffi::OsStr::new("*S-1-5-18:(OI)(CI)F"),
        std::ffi::OsStr::new("*S-1-5-32-544:(OI)(CI)F"),
        std::ffi::OsStr::new("*S-1-5-32-545:(OI)(CI)RX"),
    ];
    run(&root_args)?;

    // 修复旧版本已损坏的子项：文件需要不带 (OI)(CI) 的有效权限；
    // 子目录还需要可继承权限，供未来新建的文件继承。
    let inherit_args: Vec<&std::ffi::OsStr> = vec![
        dir.as_os_str(),
        std::ffi::OsStr::new("/grant:r"),
        std::ffi::OsStr::new("*S-1-5-18:(OI)(CI)F"),
        std::ffi::OsStr::new("*S-1-5-32-544:(OI)(CI)F"),
        std::ffi::OsStr::new("*S-1-5-32-545:(OI)(CI)RX"),
        std::ffi::OsStr::new("/T"),
        std::ffi::OsStr::new("/L"),
    ];
    run(&inherit_args)?;

    let file_args: Vec<&std::ffi::OsStr> = vec![
        dir.as_os_str(),
        std::ffi::OsStr::new("/grant:r"),
        std::ffi::OsStr::new("*S-1-5-18:F"),
        std::ffi::OsStr::new("*S-1-5-32-544:F"),
        std::ffi::OsStr::new("*S-1-5-32-545:RX"),
        std::ffi::OsStr::new("/T"),
        std::ffi::OsStr::new("/L"),
    ];
    run(&file_args)
}

pub fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut f: F) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_round_trip_in_hkcu() {
        let sub = r"Software\rdpmulti\selftest";
        let _ = reg_delete_tree(HKEY_CURRENT_USER, sub);
        reg_write_u32(HKEY_CURRENT_USER, sub, "v", 7).unwrap();
        assert_eq!(reg_read_u32(HKEY_CURRENT_USER, sub, "v"), Some(7));
        reg_delete_tree(HKEY_CURRENT_USER, sub).unwrap();
    }

    #[test]
    fn profile_path_is_under_users() {
        assert!(profile_dir("rdp_test").ends_with(r"Users\rdp_test"));
    }

    #[test]
    fn group_queries_do_not_error_for_empty_group_or_missing_user() {
        let user = std::env::var("USERNAME").unwrap();
        let group = remote_desktop_group().unwrap();
        assert!(is_group_member(&group, &user).is_ok());
        assert!(!is_group_member(&group, "rdpmulti_no_such_user_zz").unwrap());
    }
}
