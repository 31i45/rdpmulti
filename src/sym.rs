//! 符号通路：取 PDB（本地缓存优先）、按名字拿函数 RVA。没有符号就明确失败，不静默降级。

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null;

use windows_sys::Win32::Foundation::{BOOL, FALSE, HANDLE};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::errors::{AppError, AppResult};
use crate::host::HostProfile;

const SYMBOL_SERVER: &str = "msdl.microsoft.com";
const SYMBOL_PATH: &str = "/download/symbols";

#[repr(C)]
struct SymbolInfoW {
    size_of_struct: u32,
    type_index: u32,
    // SDK 中 Reserved 的类型是 ULONG64[2]，不能用两个 DWORD 代替，否则后续字段全部错位。
    reserved: [u64; 2],
    index: u32,
    size: u32,
    mod_base: u64,
    flags: u32,
    value: u64,
    address: u64,
    register: u32,
    scope: u32,
    tag: u32,
    name_len: u32,
    max_name_len: u32,
    name: [u16; 1],
}

type FnSymInitializeW = unsafe extern "system" fn(HANDLE, *const u16, BOOL) -> BOOL;
type FnSymLoadModuleExW = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const u16,
    *const u16,
    u64,
    u32,
    *mut c_void,
    u32,
) -> u64;
type FnSymFromNameW = unsafe extern "system" fn(HANDLE, *const u16, *mut SymbolInfoW) -> BOOL;
type FnSymCleanup = unsafe extern "system" fn(HANDLE) -> BOOL;

pub struct Symbols {
    lib: HANDLE,
    process: HANDLE,
    base: u64,
    from_name: FnSymFromNameW,
    cleanup: FnSymCleanup,
}

unsafe impl Send for Symbols {}

impl Symbols {
    pub fn rva(&self, name: &str) -> Option<u32> {
        const MAX_NAME: usize = 2000;
        let extra = (MAX_NAME - 1) * std::mem::size_of::<u16>();
        let size = std::mem::size_of::<SymbolInfoW>() + extra;
        // Vec<u64> 保证按 8 字节对齐；u8 缓冲区在严格平台上可能未对齐。
        let mut storage = vec![0u64; size.div_ceil(8)];
        let info = storage.as_mut_ptr() as *mut SymbolInfoW;
        unsafe {
            (*info).size_of_struct = std::mem::size_of::<SymbolInfoW>() as u32;
            (*info).max_name_len = MAX_NAME as u32;
            let wname = wide(name);
            if (self.from_name)(self.process, wname.as_ptr(), info) == 0 {
                return None;
            }
            let addr = (*info).address;
            if addr < self.base {
                return None;
            }
            Some((addr - self.base) as u32)
        }
    }
}

impl Drop for Symbols {
    fn drop(&mut self) {
        unsafe {
            (self.cleanup)(self.process);
            free_library(self.lib);
        }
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

/// 确保本地有一份与当前模块匹配的 PDB，返回符号搜索目录。
///
/// `force_fresh` 用于提权进程：缓存目录可能由普通用户在首次运行前预置，
/// 此时必须忽略缓存并从微软符号服务器重新获取。
pub fn ensure_pdb(
    host: &HostProfile,
    dir: &Path,
    offline: bool,
    force_fresh: bool,
) -> AppResult<PathBuf> {
    let Some(pdb) = &host.module.pdb else {
        return Err(AppError::Unsupported(
            "模块没有调试目录，无法使用符号通路".into(),
        ));
    };
    if !safe_pdb_name(&pdb.pdb_name) {
        return Err(AppError::Unsupported(format!(
            "模块调试目录中的 PDB 名称不安全：{:?}",
            pdb.pdb_name
        )));
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| AppError::Unsupported(format!("创建符号缓存目录失败：{e}")))?;
    let target = dir.join(&pdb.pdb_name);
    let stamp = dir.join(format!("{}.guid", pdb.pdb_name));
    let want = format!("{}-{}", pdb.guid.to_uppercase(), pdb.age);

    let have_stamp = std::fs::read_to_string(&stamp).unwrap_or_default();
    if !force_fresh && target.is_file() && have_stamp.trim() == want {
        return Ok(dir.to_path_buf());
    }
    if offline {
        if target.is_file() {
            return Ok(dir.to_path_buf());
        }
        return Err(AppError::Unsupported(
            "离线模式且本地没有 PDB，无法走符号通路".into(),
        ));
    }

    let guid_nodash = pdb.guid.replace('-', "").to_uppercase();
    let url = format!(
        "https://{SYMBOL_SERVER}{SYMBOL_PATH}/{name}/{guid}{age}/{name}",
        name = pdb.pdb_name,
        guid = guid_nodash,
        age = pdb.age
    );
    download(&url, &target)
        .map_err(|e| AppError::Unsupported(format!("下载 {} 失败：{e}", pdb.pdb_name)))?;
    crate::atomic::write(&stamp, want.as_bytes())
        .map_err(|e| AppError::Unsupported(format!("写入符号校验标记失败：{e}")))?;
    let _ = crate::win::sys::set_file_owner_admin(&stamp);
    Ok(dir.to_path_buf())
}

/// 用 dbghelp 加载模块符号。搜索目录里必须已有匹配的 PDB。
pub fn load(host: &HostProfile, dir: &Path) -> AppResult<Symbols> {
    unsafe {
        let lib = LoadLibraryExW(
            wide("dbghelp.dll").as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if lib.is_null() {
            return Err(AppError::Unsupported("加载 dbghelp.dll 失败".into()));
        }
        let get = |name: &str| -> Option<unsafe extern "system" fn() -> isize> {
            GetProcAddress(lib, ascii_z(name).as_ptr())
        };
        let Some(init) = get("SymInitializeW") else {
            free_library(lib);
            return Err(AppError::Unsupported("dbghelp 缺少 SymInitializeW".into()));
        };
        let Some(load) = get("SymLoadModuleExW") else {
            free_library(lib);
            return Err(AppError::Unsupported(
                "dbghelp 缺少 SymLoadModuleExW".into(),
            ));
        };
        let Some(from_name) = get("SymFromNameW") else {
            free_library(lib);
            return Err(AppError::Unsupported("dbghelp 缺少 SymFromNameW".into()));
        };
        let Some(cleanup) = get("SymCleanup") else {
            free_library(lib);
            return Err(AppError::Unsupported("dbghelp 缺少 SymCleanup".into()));
        };

        let init: FnSymInitializeW = std::mem::transmute(init);
        let load: FnSymLoadModuleExW = std::mem::transmute(load);
        let from_name: FnSymFromNameW = std::mem::transmute(from_name);
        let cleanup: FnSymCleanup = std::mem::transmute(cleanup);

        let process = GetCurrentProcess();
        let search = wide(&dir.to_string_lossy());
        if init(process, search.as_ptr(), FALSE) == 0 {
            free_library(lib);
            return Err(AppError::Unsupported("SymInitializeW 失败".into()));
        }
        let image = wide(&host.module.path.to_string_lossy());
        let base = load(
            process,
            std::ptr::null_mut(),
            image.as_ptr(),
            null(),
            0,
            0,
            std::ptr::null_mut(),
            0,
        );
        if base == 0 {
            cleanup(process);
            free_library(lib);
            return Err(AppError::Unsupported(
                "SymLoadModuleExW 失败（PDB 与模块可能不匹配）".into(),
            ));
        }

        Ok(Symbols {
            lib,
            process,
            base,
            from_name,
            cleanup,
        })
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn ascii_z(s: &str) -> Vec<u8> {
    s.bytes().chain(std::iter::once(0)).collect()
}

unsafe fn free_library(module: HANDLE) {
    #[link(name = "kernel32")]
    extern "system" {
        fn FreeLibrary(module: HANDLE) -> BOOL;
    }
    FreeLibrary(module);
}

fn download(url: &str, out: &Path) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "只支持 https 链接".to_string())?;
    let (host, path) = rest
        .split_once('/')
        .ok_or_else(|| "URL 缺少路径".to_string())?;
    let path = format!("/{path}");

    // fetch_to_file 内部使用随机临时文件并原子提交，避免固定 .part 名被抢占。
    unsafe { fetch_to_file(host, &path, out) }?;
    // 新建缓存文件默认属主可能是用户 SID，后续安全清理会把它视为不可信。
    let _ = crate::win::sys::set_file_owner_admin(out);
    Ok(())
}

unsafe fn fetch_to_file(host: &str, path: &str, out: &Path) -> Result<(), String> {
    let session = WinHttpOpen(
        wide("rdpmulti/0.1").as_ptr(),
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        null(),
        null(),
        0,
    );
    if session.is_null() {
        return Err("WinHttpOpen 失败".into());
    }
    WinHttpSetTimeouts(session, 5000, 5000, 15000, 60000);

    let connect = WinHttpConnect(session, wide(host).as_ptr(), 443, 0);
    if connect.is_null() {
        WinHttpCloseHandle(session);
        return Err("WinHttpConnect 失败".into());
    }

    let request = WinHttpOpenRequest(
        connect,
        wide("GET").as_ptr(),
        wide(path).as_ptr(),
        null(),
        null(),
        null(),
        WINHTTP_FLAG_SECURE,
    );
    if request.is_null() {
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return Err("WinHttpOpenRequest 失败".into());
    }

    let mut err: Option<String> = None;
    if WinHttpSendRequest(request, null(), 0, null(), 0, 0, 0) == 0 {
        err = Some("WinHttpSendRequest 失败".into());
    } else if WinHttpReceiveResponse(request, std::ptr::null_mut()) == 0 {
        err = Some("WinHttpReceiveResponse 失败".into());
    } else {
        let mut status: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status as *mut _ as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
        ) == 0
            || status != 200
        {
            err = Some(format!("符号服务器返回 HTTP {status}"));
        }
    }

    const MAX_SYMBOL_BYTES: u64 = 512 * 1024 * 1024;
    let mut tmp = None;
    if err.is_none() {
        match crate::atomic::create_temp(out) {
            Ok((path, mut file)) => {
                let mut total = 0u64;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let mut read = 0u32;
                    if WinHttpReadData(
                        request,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len() as u32,
                        &mut read,
                    ) == 0
                    {
                        err = Some("WinHttpReadData 失败".into());
                        break;
                    }
                    if read == 0 {
                        break;
                    }
                    total += read as u64;
                    if total > MAX_SYMBOL_BYTES {
                        err = Some("符号文件体积异常，已拒绝写入".into());
                        break;
                    }
                    use std::io::Write;
                    if let Err(e) = file.write_all(&buf[..read as usize]) {
                        err = Some(format!("写文件失败：{e}"));
                        break;
                    }
                }
                let _ = file.sync_all();
                drop(file);
                tmp = Some(path);
            }
            Err(e) => err = Some(format!("创建文件失败：{e}")),
        }
    }

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    match (err, tmp) {
        (None, Some(tmp)) => crate::atomic::commit(&tmp, out).map_err(|e| e.to_string()),
        (Some(e), Some(tmp)) => {
            let _ = std::fs::remove_file(tmp);
            Err(e)
        }
        (Some(e), None) => Err(e),
        (None, None) => Err("下载未产生文件".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::SymbolInfoW;

    #[test]
    fn imagehlp_symbol_layout_matches_sdk() {
        assert_eq!(std::mem::size_of::<SymbolInfoW>(), 88);
        assert_eq!(std::mem::offset_of!(SymbolInfoW, address), 56);
        assert_eq!(std::mem::offset_of!(SymbolInfoW, max_name_len), 80);
        assert_eq!(std::mem::offset_of!(SymbolInfoW, name), 84);
    }
}
