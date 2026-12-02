//! 开发期符号探测工具：用 dbghelp 拉取 termsrv.pdb，列出函数符号与 RVA。
//!
//! 用法：
//!   `symprobe [dll_path] [keyword ...]`
//!
//! 不参与 rdpmulti 的运行时，也不进安装包。

use std::ffi::c_void;
use std::process::ExitCode;
use std::ptr::addr_of;

use windows_sys::Win32::Foundation::{GetLastError, BOOL, FALSE, HANDLE, TRUE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const SYMOPT_UNDNAME: u32 = 0x0000_0002;
const SYMOPT_DEFERRED_LOADS: u32 = 0x0000_0004;
const SYMOPT_DEBUG: u32 = 0x8000_0000;

const DEFAULT_SYMPATH: &str = "C:\\ProgramData\\rdpmulti\\sym";

const DEFAULT_KEYWORDS: &[&str] = &[
    "defpolicy",
    "localonly",
    "singlesession",
    "maxinstance",
    "sessioncount",
    "sessioncount",
    "cslquery",
    "cenforcement",
    "cterminalserver",
    "csessionarbitration",
    "getturns",
    "maxsessions",
    "policy",
];

#[repr(C)]
struct SymbolInfoW {
    size_of_struct: u32,
    type_index: u32,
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
type FnSymSetOptions = unsafe extern "system" fn(u32) -> u32;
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
type FnSymEnumSymbolsW = unsafe extern "system" fn(
    HANDLE,
    u64,
    *const u16,
    Option<unsafe extern "system" fn(*mut SymbolInfoW, u32, *const c_void) -> BOOL>,
    *const c_void,
) -> BOOL;
type FnSymCleanup = unsafe extern "system" fn(HANDLE) -> BOOL;

struct Symbols {
    lib: HANDLE,
    process: HANDLE,
    base: u64,
    init: FnSymInitializeW,
    load: FnSymLoadModuleExW,
    enumerate: FnSymEnumSymbolsW,
    cleanup: FnSymCleanup,
}

struct CollectCtx<'a> {
    base: u64,
    keywords: &'a [String],
    out: &'a mut Vec<(String, u64)>,
    seen: usize,
}

unsafe extern "system" fn enum_cb(info: *mut SymbolInfoW, _size: u32, ctx: *const c_void) -> BOOL {
    if info.is_null() || ctx.is_null() {
        return TRUE;
    }
    let ctx = &mut *(ctx as *mut CollectCtx<'_>);
    ctx.seen += 1;
    let name_ptr = addr_of!((*info).name) as *const u16;
    let len = (*info).name_len as usize;
    if len == 0 || len > 4096 {
        return TRUE;
    }
    let slice = std::slice::from_raw_parts(name_ptr, len);
    let name = String::from_utf16_lossy(slice);
    let lower = name.to_ascii_lowercase();
    let hit = ctx.keywords.iter().any(|k| lower.contains(k.as_str()));
    if hit {
        let addr = (*info).address;
        let rva = addr.saturating_sub(ctx.base);
        ctx.out.push((name, rva));
    }
    TRUE
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn load_symbols(dll: &str) -> Result<Symbols, String> {
    unsafe {
        let lib = LoadLibraryW(wide("dbghelp.dll").as_ptr());
        if lib.is_null() {
            return Err(format!(
                "LoadLibraryW(dbghelp.dll) 失败：{}",
                GetLastError()
            ));
        }
        let get = |name: &str| -> Result<unsafe extern "system" fn() -> isize, String> {
            match GetProcAddress(lib, wide_cstr(name).as_ptr()) {
                Some(p) => Ok(p),
                None => Err(format!("dbghelp 中找不到 {name}")),
            }
        };
        let init: FnSymInitializeW = std::mem::transmute(get("SymInitializeW")?);
        let set_options: FnSymSetOptions = std::mem::transmute(get("SymSetOptions")?);
        let load: FnSymLoadModuleExW = std::mem::transmute(get("SymLoadModuleExW")?);
        let enumerate: FnSymEnumSymbolsW = std::mem::transmute(get("SymEnumSymbolsW")?);
        let cleanup: FnSymCleanup = std::mem::transmute(get("SymCleanup")?);

        set_options(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_DEBUG);

        let process = GetCurrentProcess();
        let path = wide(DEFAULT_SYMPATH);
        if init(process, path.as_ptr(), FALSE) == 0 {
            return Err(format!("SymInitializeW 失败：{}", GetLastError()));
        }

        let image = wide(dll);
        let base = load(
            process,
            std::ptr::null_mut(),
            image.as_ptr(),
            std::ptr::null(),
            0,
            0,
            std::ptr::null_mut(),
            0,
        );
        if base == 0 {
            return Err(format!("SymLoadModuleExW 失败：{}", GetLastError()));
        }

        Ok(Symbols {
            lib,
            process,
            base,
            init,
            load,
            enumerate,
            cleanup,
        })
    }
}

fn wide_cstr(s: &str) -> Vec<u8> {
    s.bytes().chain(std::iter::once(0)).collect()
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let dll = args
        .next()
        .unwrap_or_else(|| "C:\\Windows\\System32\\termsrv.dll".to_string());
    let keywords: Vec<String> = {
        let rest: Vec<String> = args.collect();
        if rest.is_empty() {
            DEFAULT_KEYWORDS.iter().map(|s| s.to_string()).collect()
        } else {
            rest.into_iter().map(|s| s.to_ascii_lowercase()).collect()
        }
    };

    let sym = match load_symbols(&dll) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("符号加载失败：{e}");
            return ExitCode::from(2);
        }
    };

    let mut out: Vec<(String, u64)> = Vec::new();
    let mut ctx = CollectCtx {
        base: sym.base,
        keywords: &keywords,
        out: &mut out,
        seen: 0,
    };

    let ok = unsafe {
        (sym.enumerate)(
            sym.process,
            sym.base,
            std::ptr::null(),
            Some(enum_cb),
            &mut ctx as *mut _ as *const c_void,
        )
    };

    println!("模块基址 : 0x{:X}", sym.base);
    println!("枚举符号 : {}", ctx.seen);
    println!("命中     : {}", out.len());
    println!();

    out.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, rva) in &out {
        println!("{:08X}  {}", *rva as u32, name);
    }

    unsafe {
        (sym.cleanup)(sym.process);
        let _ = win32_free_library(sym.lib);
    }

    if ok == 0 && out.is_empty() {
        return ExitCode::from(3);
    }
    let _ = sym.init;
    let _ = sym.load;
    ExitCode::SUCCESS
}

unsafe fn win32_free_library(module: HANDLE) -> BOOL {
    #[link(name = "kernel32")]
    extern "system" {
        fn FreeLibrary(module: HANDLE) -> BOOL;
    }
    FreeLibrary(module)
}

#[allow(dead_code)]
fn _assert_true() {
    let _ = TRUE;
}
