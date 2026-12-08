//! 进程与服务：找到承载 TermService 的那个 svchost，并确认我们是谁。

use std::ffi::c_void;
use std::ptr::null;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation, TokenUser,
    LUID_AND_ATTRIBUTES, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    Thread32First, Thread32Next, MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, OpenProcessToken, OpenThread, ResumeThread,
    SuspendThread, THREAD_SUSPEND_RESUME,
};

use crate::errors::{last_error, AppError, AppResult};

const TH32CS_SNAPMODULE32: u32 = 0x10;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 目标进程全部线程的挂起守卫；Drop 时按相反顺序恢复。
pub struct SuspendedThreads(Vec<HANDLE>);

impl Drop for SuspendedThreads {
    fn drop(&mut self) {
        for &h in self.0.iter().rev() {
            unsafe {
                let _ = ResumeThread(h);
                let _ = CloseHandle(h);
            }
        }
    }
}

/// 一次性挂起目标进程的所有线程（排除调用者自身），用于多 op 的原子写入窗口。
/// 打不开任意线程就失败，避免“只冻结一部分”造成的半原子状态。
pub fn suspend_threads(pid: u32) -> AppResult<SuspendedThreads> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(AppError::Unsupported(format!(
                "无法枚举 PID {pid} 的线程：{}",
                last_error("CreateToolhelp32Snapshot")
            )));
        }
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut guard = SuspendedThreads(Vec::new());
        let mut ok = Thread32First(snap, &mut entry) != 0;
        while ok {
            if entry.th32OwnerProcessID == pid && entry.th32ThreadID != GetCurrentThreadId() {
                let h = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if h.is_null() {
                    CloseHandle(snap);
                    return Err(AppError::Unsupported(format!(
                        "无法打开 PID {pid} 的线程 {}：{}",
                        entry.th32ThreadID,
                        last_error("OpenThread")
                    )));
                }
                if SuspendThread(h) == u32::MAX {
                    CloseHandle(h);
                    CloseHandle(snap);
                    return Err(AppError::Unsupported(format!(
                        "挂起 PID {pid} 的线程 {} 失败：{}",
                        entry.th32ThreadID,
                        last_error("SuspendThread")
                    )));
                }
                guard.0.push(h);
            }
            ok = Thread32Next(snap, &mut entry) != 0;
        }
        CloseHandle(snap);
        Ok(guard)
    }
}

/// 尽力启用 SeDebugPrivilege（管理员读取 SYSTEM 进程内存时通常需要）。失败不报错。
pub fn enable_debug_privilege() {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return;
        }
        let mut luid: LUID = std::mem::zeroed();
        if LookupPrivilegeValueW(std::ptr::null(), SE_DEBUG_NAME, &mut luid) != 0 {
            let state = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(
                token,
                0,
                &state,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
        CloseHandle(token);
    }
}

/// 当前进程是否以 SYSTEM 身份运行（S-1-5-18）。
pub fn is_system() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut size = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
        if size == 0 {
            CloseHandle(token);
            return false;
        }
        let mut buf = vec![0u8; size as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            size,
            &mut size,
        );
        CloseHandle(token);
        if ok == 0 {
            return false;
        }
        // TOKEN_USER { Sid: PSID, Attributes: u32 }
        let sid = std::ptr::read_unaligned(buf.as_ptr() as *const *const u8);
        if sid.is_null() {
            return false;
        }
        let revision = *sid;
        let count = *sid.add(1);
        let auth = std::slice::from_raw_parts(sid.add(2), 6);
        if revision != 1 || count != 1 {
            return false;
        }
        if auth[..5] != [0, 0, 0, 0, 0] || auth[5] != 5 {
            return false;
        }
        let sub = u32::from_le_bytes([*sid.add(8), *sid.add(9), *sid.add(10), *sid.add(11)]);
        sub == 18
    }
}

/// 当前进程令牌是否已提升（管理员且通过 UAC）。
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// 查询服务状态：(当前状态, 进程 ID)。查不到返回 None。
pub fn service_status(name: &str) -> Option<(u32, u32)> {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc = OpenServiceW(scm, wide(name).as_ptr(), SERVICE_QUERY_STATUS);
        let mut out = None;
        if !svc.is_null() {
            let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            let size = std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32;
            let ok = QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                &mut status as *mut _ as *mut u8,
                size,
                &mut needed,
            );
            if ok != 0 {
                out = Some((status.dwCurrentState, status.dwProcessId));
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        out
    }
}

/// apply 专用：确保 TermService 正在运行，并返回其进程 ID。
pub fn ensure_term_service_running() -> AppResult<u32> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut started = false;
    let mut start_error: Option<u32> = None;

    while Instant::now() < deadline {
        if let Some((state, pid)) = service_status("TermService") {
            if state == SERVICE_RUNNING && pid != 0 {
                return Ok(pid);
            }
            if state == SERVICE_STOPPED && !started {
                started = true;
                unsafe {
                    let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
                    if scm.is_null() {
                        return Err(AppError::Unsupported(last_error("打开服务管理器")));
                    }
                    let svc = OpenServiceW(
                        scm,
                        wide("TermService").as_ptr(),
                        SERVICE_START | SERVICE_QUERY_STATUS,
                    );
                    if !svc.is_null() {
                        if StartServiceW(svc, 0, std::ptr::null()) == 0 {
                            // 1056 = ERROR_SERVICE_ALREADY_RUNNING，不算错误。
                            let code = windows_sys::Win32::Foundation::GetLastError();
                            if code != 1056 {
                                start_error = Some(code);
                            }
                        }
                        CloseServiceHandle(svc);
                    }
                    CloseServiceHandle(scm);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    Err(AppError::Unsupported(match start_error {
        Some(code) => format!("TermService 启动失败（Win32 错误 {code}）"),
        None => "TermService 未能在 20 秒内进入运行状态".into(),
    }))
}

/// 等待指定模块出现在目标进程中。
pub fn wait_module_loaded(pid: u32, module: &str) -> AppResult<LoadedModule> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last = String::new();
    while Instant::now() < deadline {
        match loaded_module(pid, module) {
            Ok(m) => return Ok(m),
            Err(e) => last = e.message().to_string(),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(AppError::Unsupported(format!(
        "等待 {module} 加载超时：{last}"
    )))
}

#[derive(Debug, Clone)]
pub struct LoadedModule {
    pub base: u64,
    pub size: u32,
    pub path: String,
}

/// 枚举目标进程模块，按文件名（不区分大小写）匹配；未找到返回 None。
pub fn find_module(pid: u32, module: &str) -> AppResult<Option<LoadedModule>> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE || snap.is_null() {
            return Err(AppError::Unsupported(last_error("枚举模块快照")));
        }
        let mut entry: MODULEENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut found = None;
        let mut ok = Module32FirstW(snap, &mut entry);
        while ok != 0 {
            let name = utf16z(&entry.szModule);
            if name.eq_ignore_ascii_case(module) {
                found = Some(LoadedModule {
                    base: entry.modBaseAddr as u64,
                    size: entry.modBaseSize,
                    path: utf16z(&entry.szExePath),
                });
                break;
            }
            ok = Module32NextW(snap, &mut entry);
        }
        CloseHandle(snap);
        Ok(found)
    }
}

pub fn loaded_module(pid: u32, module: &str) -> AppResult<LoadedModule> {
    find_module(pid, module)?
        .ok_or_else(|| AppError::Unsupported(format!("进程 {pid} 中未找到 {module}")))
}

fn utf16z(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// 进程映像文件名（含扩展名），用于确认 TermService 的宿主确实是 svchost.exe。
pub fn process_name(pid: u32) -> Option<String> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        let mut ok = Process32FirstW(snap, &mut entry);
        while ok != 0 {
            if entry.th32ProcessID == pid {
                found = Some(utf16z(&entry.szExeFile));
                break;
            }
            ok = Process32NextW(snap, &mut entry);
        }
        CloseHandle(snap);
        found
    }
}

/// 路径比较：忽略大小写与分隔符风格。
pub fn same_path(a: &str, b: &std::path::Path) -> bool {
    let norm = |s: &str| {
        s.replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(&b.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn path_compare() {
        assert!(same_path(
            r"C:\Windows\System32\termsrv.dll",
            Path::new(r"c:/windows/system32/termsrv.dll")
        ));
        assert!(!same_path(
            r"C:\Windows\System32\termsrv.dll",
            Path::new(r"C:\Temp\termsrv.dll")
        ));
    }

    #[test]
    fn module_enumeration_finds_kernel32() {
        // 当前进程一定有 kernel32.dll
        let pid = std::process::id();
        assert!(loaded_module(pid, "kernel32.dll").is_ok());
    }

    #[test]
    fn process_name_of_self_is_an_exe() {
        let name = process_name(std::process::id()).expect("应能查到自身进程名");
        assert!(name.to_ascii_lowercase().ends_with(".exe"), "{name}");
    }
}
