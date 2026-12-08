//! 符号通路：RSDS → 精确 PDB URL → dbghelp 验签 → 函数 RVA。
//!
//! 只做“精确取符号”这一件事：
//! - 以 PDB 的 GUID/age 为键取文件，不按 build 猜；
//! - 用 `SymGetModuleInfoW64` 校验 PdbSig70/PdbAge/PdbUnmatched；
//! - `SymFromNameW` 只给函数 RVA，函数内补丁点由 analyze/synth 负责。

use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FALSE, HANDLE};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SymCleanup, SymFromNameW, SymGetModuleInfoW64, SymInitializeW, SymLoadModuleExW, SymPdb,
    SymSetOptions, SymSetSearchPathW, IMAGEHLP_MODULEW64, SYMBOL_INFOW, SYMOPT_DEBUG,
    SYMOPT_FAIL_CRITICAL_ERRORS, SYMOPT_NO_PROMPTS, SYMOPT_UNDNAME,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::errors::{AppError, AppResult};
use crate::host::HostProfile;
use crate::plan::PdbIdentity;

const MAX_NAME: usize = 2000;
const SYMBOL_HOST: &str = "msdl.microsoft.com";

pub struct Symbols {
    process: HANDLE,
    base: u64,
    pdb: PdbIdentity,
}

impl Symbols {
    pub fn rva(&self, name: &str) -> Option<u32> {
        let address = lookup(self.process, self.base, name)?;
        u32::try_from(address - self.base).ok()
    }

    pub fn pdb(&self) -> &PdbIdentity {
        &self.pdb
    }

    pub fn base(&self) -> u64 {
        self.base
    }
}

impl Drop for Symbols {
    fn drop(&mut self) {
        unsafe {
            SymCleanup(self.process);
        }
    }
}

impl std::fmt::Debug for Symbols {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Symbols")
            .field("base", &format_args!("0x{:X}", self.base))
            .field("pdb", &self.pdb)
            .finish()
    }
}

fn safe_pdb_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.ends_with(".pdb")
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn lookup(process: HANDLE, base: u64, name: &str) -> Option<u64> {
    let mut storage = vec![0u64; (std::mem::size_of::<SYMBOL_INFOW>() + MAX_NAME * 2).div_ceil(8)];
    let info = storage.as_mut_ptr() as *mut SYMBOL_INFOW;
    unsafe {
        (*info).SizeOfStruct = std::mem::size_of::<SYMBOL_INFOW>() as u32;
        (*info).MaxNameLen = MAX_NAME as u32;
        let wname = wide(name);
        if SymFromNameW(process, wname.as_ptr(), info) == 0 {
            return None;
        }
        if (*info).ModBase != base || (*info).Address < base {
            return None;
        }
        Some((*info).Address)
    }
}

fn guid_from_str(s: &str) -> Option<GUID> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let d1 = u32::from_str_radix(parts[0], 16).ok()?;
    let d2 = u16::from_str_radix(parts[1], 16).ok()?;
    let d3 = u16::from_str_radix(parts[2], 16).ok()?;
    let tail = format!("{}{}", parts[3], parts[4]);
    if tail.len() != 16 {
        return None;
    }
    let mut data4 = [0u8; 8];
    for (i, b) in data4.iter_mut().enumerate() {
        *b = u8::from_str_radix(tail.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(GUID {
        data1: d1,
        data2: d2,
        data3: d3,
        data4,
    })
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// 加载与当前 termsrv.dll 严格匹配的符号。
///
/// - `pdb_file` 非空：离线/手动指定，必须与 RSDS 匹配；
/// - 否则按 RSDS 精确 URL 下载到 `sym_dir`，再由 `SymLoadModuleExW` 加载；
/// - `offline` 只读 `sym_dir`，不访问网络；
/// - 在线模式每次都刷新同一路径，不信任可能存在问题的旧缓存。
pub fn load(
    host: &HostProfile,
    sym_dir: &Path,
    offline: bool,
    pdb_file: Option<&Path>,
) -> AppResult<Symbols> {
    let Some(pdb) = &host.module.pdb else {
        return Err(AppError::Unsupported(
            "模块没有调试目录（RSDS），无法使用符号通路".into(),
        ));
    };
    if !safe_pdb_name(&pdb.pdb_name) {
        return Err(AppError::Unsupported(format!(
            "模块调试目录中的 PDB 名称不安全：{:?}",
            pdb.pdb_name
        )));
    }
    let guid = guid_from_str(&pdb.guid)
        .ok_or_else(|| AppError::Unsupported(format!("RSDS 中的 GUID 无法解析：{}", pdb.guid)))?;

    let search_dir = if let Some(file) = pdb_file {
        let parent = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if file.file_name().and_then(|s| s.to_str()).is_none()
            || file.file_name().and_then(|s| s.to_str()) != Some(pdb.pdb_name.as_str())
        {
            return Err(AppError::Unsupported(format!(
                "--pdb 文件名必须与 RSDS 记录一致：{}",
                pdb.pdb_name
            )));
        }
        parent.to_path_buf()
    } else {
        std::fs::create_dir_all(sym_dir).map_err(|e| {
            AppError::Unsupported(format!("创建符号缓存目录 {} 失败：{e}", sym_dir.display()))
        })?;
        let target = sym_dir.join(&pdb.pdb_name);
        if offline {
            if !target.is_file() {
                return Err(AppError::Unsupported(format!(
                    "离线模式缺少 PDB：{}",
                    target.display()
                )));
            }
        } else {
            download_pdb(pdb, &target)?;
        }
        sym_dir.to_path_buf()
    };

    let search = wide(&search_dir.to_string_lossy());

    unsafe {
        SymSetOptions(
            SYMOPT_DEBUG | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS | SYMOPT_UNDNAME,
        );
        let process = GetCurrentProcess();
        if SymInitializeW(process, search.as_ptr(), FALSE) == 0 {
            return Err(AppError::Unsupported("SymInitializeW 失败".into()));
        }
        SymSetSearchPathW(process, search.as_ptr());

        // SymLoadModuleExW 按 PE RSDS 的 GUID/age 精确匹配 PDB；
        // 随后 SymGetModuleInfoW64 再验一次，避免“同名不同内容”。
        let image = wide(&host.module.path.to_string_lossy());
        let base = SymLoadModuleExW(
            process,
            std::ptr::null_mut(),
            image.as_ptr(),
            null(),
            0,
            0,
            null(),
            0,
        );
        if base == 0 {
            SymCleanup(process);
            return Err(AppError::Unsupported(
                "SymLoadModuleExW 失败（PDB 与模块可能不匹配）".into(),
            ));
        }

        // DbgHelp 默认延迟加载符号：先做一次符号查询，触发 PDB 下载/加载，
        // 再校验 PdbSig70/PdbAge，避免把“模块已加载但符号未加载”误判成匹配。
        if lookup(process, base, "CUtils::IsSingleSessionPerUser").is_none() {
            SymCleanup(process);
            return Err(AppError::Unsupported(
                "符号未加载：PDB 不存在或与模块不匹配".into(),
            ));
        }

        let mut info: IMAGEHLP_MODULEW64 = std::mem::zeroed();
        info.SizeOfStruct = std::mem::size_of::<IMAGEHLP_MODULEW64>() as u32;
        if SymGetModuleInfoW64(process, base, &mut info) == 0 {
            SymCleanup(process);
            return Err(AppError::Unsupported("SymGetModuleInfoW64 失败".into()));
        }
        if info.SymType != SymPdb {
            SymCleanup(process);
            return Err(AppError::Unsupported(
                "加载的不是 PDB 符号（SymType != SymPdb）".into(),
            ));
        }
        if info.PdbUnmatched != 0 {
            SymCleanup(process);
            return Err(AppError::Unsupported(
                "PDB 与模块不匹配（PdbUnmatched）".into(),
            ));
        }
        if info.PdbAge != pdb.age || !guid_eq(&info.PdbSig70, &guid) {
            SymCleanup(process);
            return Err(AppError::Unsupported(format!(
                "PDB 身份不符：期望 {} age {}，实际 age {}",
                pdb.guid, pdb.age, info.PdbAge
            )));
        }

        Ok(Symbols {
            process,
            base,
            pdb: PdbIdentity {
                name: pdb.pdb_name.clone(),
                guid: pdb.guid.clone(),
                age: pdb.age,
            },
        })
    }
}

pub fn default_sym_dir() -> PathBuf {
    crate::win::data_dir().join("sym")
}

/// 从微软符号服务器按 GUID/age 精确下载 PDB。
///
/// 这是唯一的传输通路：URL 由 RSDS 决定，下载后仍由 `SymGetModuleInfoW64` 验签。
fn download_pdb(pdb: &crate::pe::DebugInfo, target: &Path) -> AppResult<()> {
    let guid = pdb.guid.replace('-', "").to_ascii_uppercase();
    let path = format!(
        "/download/symbols/{}/{}{}/{}",
        pdb.pdb_name, guid, pdb.age, pdb.pdb_name
    );
    let agent = wide("rdpmulti/0.2");
    let host = wide(SYMBOL_HOST);
    let object = wide(&path);

    struct Internet(*mut std::ffi::c_void);
    impl Drop for Internet {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    unsafe {
        let session = Internet(WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            null(),
            null(),
            0,
        ));
        if session.0.is_null() {
            return Err(AppError::Unsupported(
                "WinHttpOpen 失败（无法初始化 HTTPS）".into(),
            ));
        }
        WinHttpSetTimeouts(session.0, 5_000, 10_000, 10_000, 30_000);
        let connect = Internet(WinHttpConnect(
            session.0,
            host.as_ptr(),
            INTERNET_DEFAULT_HTTPS_PORT,
            0,
        ));
        if connect.0.is_null() {
            return Err(AppError::Unsupported("WinHttpConnect 失败".into()));
        }
        let request = Internet(WinHttpOpenRequest(
            connect.0,
            wide("GET").as_ptr(),
            object.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            return Err(AppError::Unsupported("WinHttpOpenRequest 失败".into()));
        }
        if WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(request.0, null_mut()) == 0
        {
            return Err(AppError::Unsupported(
                "下载 PDB 失败（请求/响应错误）".into(),
            ));
        }
        let mut status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status as *mut u32 as *mut std::ffi::c_void,
            &mut status_len,
            null_mut(),
        ) == 0
        {
            return Err(AppError::Unsupported("读取 PDB 下载状态失败".into()));
        }
        if status != 200 {
            return Err(AppError::Unsupported(format!(
                "微软符号服务器返回 HTTP {status}：{}{}",
                pdb.pdb_name, pdb.age
            )));
        }

        let mut data = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            if WinHttpReadData(
                request.0,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf.len() as u32,
                &mut read,
            ) == 0
            {
                return Err(AppError::Unsupported("读取 PDB 数据失败".into()));
            }
            if read == 0 {
                break;
            }
            data.extend_from_slice(&buf[..read as usize]);
        }
        if data.is_empty() {
            return Err(AppError::Unsupported("下载到的 PDB 为空".into()));
        }
        crate::atomic::write(target, &data).map_err(|e| {
            AppError::Unsupported(format!("写入 PDB {} 失败：{e}", target.display()))
        })?;
        Ok(())
    }
}
