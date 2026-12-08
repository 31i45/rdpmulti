//! 主机画像：先把"这是台什么机器"说清楚，再决定能不能做、怎么做。

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable;
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE,
    BCRYPT_SHA256_ALGORITHM,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_ANY};

use crate::errors::{AppError, AppResult};
use crate::pe::{DebugInfo, Parsed};
use crate::proc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductType {
    Client,
    Server,
    Unknown,
}

#[derive(Debug)]
pub struct ModuleInfo {
    pub path: PathBuf,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub timestamp: u32,
    pub checksum: u32,
    pub size_of_image: u32,
    pub pdb: Option<DebugInfo>,
    pub bytes: Vec<u8>,
    pub pe: Parsed,
}

#[derive(Debug)]
pub struct ServiceInfo {
    pub running: bool,
    pub pid: Option<u32>,
    pub start_type: u32,
    pub account: String,
    pub unload_on_stop: Option<u32>,
}

#[derive(Debug)]
pub struct HostProfile {
    pub os_name: String,
    pub edition: String,
    pub build: u32,
    pub ubr: u32,
    pub product_type: ProductType,
    pub arch: &'static str,
    pub module: ModuleInfo,
    pub service: ServiceInfo,
    pub rdp_deny: Option<u32>,
    pub listener_rdp: Option<bool>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Capable,
    Unsupported(String),
}

impl HostProfile {
    pub fn os_line(&self) -> String {
        format!(
            "{} {} · {}.{} · {}",
            self.os_name,
            edition_display(&self.edition),
            self.build,
            self.ubr,
            self.arch
        )
    }

    pub fn edition_display(&self) -> String {
        edition_display(&self.edition)
    }

    pub fn verdict(&self) -> Verdict {
        if self.arch != "x64" {
            return Verdict::Unsupported(format!("不支持此架构：{}", self.arch));
        }
        if self.product_type == ProductType::Unknown {
            return Verdict::Unsupported("无法确认系统产品类型（ProductType 读取失败）".into());
        }
        if self.product_type == ProductType::Server {
            return Verdict::Unsupported("服务器版本身已支持多会话，无需修改".into());
        }
        if self.build == 0 {
            return Verdict::Unsupported("无法读取 Windows 内部版本号".into());
        }
        if self.build < 10_240 {
            return Verdict::Unsupported(format!(
                "Windows build {} 低于 Windows 10（10240），不在支持范围",
                self.build
            ));
        }
        let ed = self.edition.to_ascii_lowercase();
        if matches!(
            ed.as_str(),
            "core" | "coren" | "coresinglelanguage" | "corecountryspecific" | "home"
        ) {
            return Verdict::Unsupported("家庭版没有远程桌面主机服务".into());
        }
        if self.service.start_type == 4 {
            return Verdict::Unsupported("TermService 已被禁用".into());
        }
        Verdict::Capable
    }

    pub fn detect() -> AppResult<Self> {
        let (build, nt_product) = os_info().unwrap_or((0, 0));
        let ubr = reg_u32(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR").unwrap_or(0);
        let edition = reg_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID")
            .unwrap_or_else(|| "Unknown".into());
        let registry_product = reg_string(
            r"SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
        );
        let product_type = product_type_from(registry_product.as_deref(), nt_product);
        let os_name = if build >= 22000 {
            "Windows 11".to_string()
        } else {
            "Windows 10".to_string()
        };

        let path = system32_dir().join("termsrv.dll");
        let bytes = std::fs::read(&path)
            .map_err(|e| AppError::Unsupported(format!("无法读取 {}：{e}", path.display())))?;
        let pe = Parsed::parse(&bytes)
            .map_err(|e| AppError::Unsupported(format!("termsrv.dll 解析失败：{e}")))?;
        let arch = match pe.machine {
            0x8664 => "x64",
            0x14c => "x86",
            0xAA64 => "arm64",
            _ => "unknown",
        };
        let sha256 =
            sha256_hex(&bytes).ok_or_else(|| AppError::Unsupported("SHA-256 计算失败".into()))?;
        let version = file_version(&path).unwrap_or_else(|| "unknown".into());

        let service = service_info();
        let rdp_deny = reg_u32(
            r"SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections",
        );
        // RDP 端口可能被改过（本机实测为 33389），必须以注册表为准
        let rdp_port = reg_u32(
            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "PortNumber",
        )
        .and_then(|v| u16::try_from(v).ok())
        .filter(|p| *p != 0)
        .unwrap_or(3389);
        let listener_rdp = listening_port(rdp_port);

        Ok(HostProfile {
            os_name,
            edition,
            build,
            ubr,
            product_type,
            arch,
            module: ModuleInfo {
                path,
                version,
                sha256,
                size: bytes.len() as u64,
                timestamp: pe.timestamp,
                checksum: pe.checksum,
                size_of_image: pe.size_of_image,
                pdb: pe.debug.clone(),
                bytes,
                pe,
            },
            service,
            rdp_deny,
            listener_rdp,
        })
    }
}

pub fn edition_display(edition: &str) -> String {
    let lower = edition.to_ascii_lowercase();
    match lower.as_str() {
        "enterprise" => "企业版".into(),
        "professional" => "专业版".into(),
        "core" => "家庭版".into(),
        "coresinglelanguage" => "家庭单语言版".into(),
        "corecountryspecific" => "家庭国家版".into(),
        "education" => "教育版".into(),
        "proeducation" => "专业教育版".into(),
        "professionalworkstation" => "专业工作站版".into(),
        "professionaln" => "专业版 N".into(),
        "serverstandard" => "服务器标准版".into(),
        "serverdatacenter" => "服务器数据中心版".into(),
        "" => "未知版本".into(),
        _ => edition.to_string(),
    }
}

pub fn system32_dir() -> PathBuf {
    crate::win::sys::system32_dir()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn reg_get(sub: &str, name: &str) -> Option<(u32, Vec<u8>)> {
    let sub_w = wide(sub);
    let name_w = wide(name);
    let mut kind = 0u32;
    let mut size = 0u32;
    // 第一次只问大小：lpData 传 NULL。
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            name_w.as_ptr(),
            RRF_RT_ANY,
            &mut kind,
            null_mut(),
            &mut size,
        )
    };
    if rc != 0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            name_w.as_ptr(),
            RRF_RT_ANY,
            &mut kind,
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(size as usize);
    Some((kind, buf))
}

fn reg_u32(sub: &str, name: &str) -> Option<u32> {
    let (kind, buf) = reg_get(sub, name)?;
    if kind != 4 || buf.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
}

fn reg_string(sub: &str, name: &str) -> Option<String> {
    let (kind, buf) = reg_get(sub, name)?;
    if kind != 1 || buf.len() < 2 {
        return None;
    }
    let units: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&c| c != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

pub fn sha256_hex(data: &[u8]) -> Option<String> {
    unsafe {
        let mut alg: BCRYPT_ALG_HANDLE = std::mem::zeroed();
        if BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, null(), 0) != 0 {
            return None;
        }
        let mut hash: BCRYPT_HASH_HANDLE = std::mem::zeroed();
        let rc = BCryptCreateHash(alg, &mut hash, null_mut(), 0, null_mut(), 0, 0);
        if rc != 0 {
            BCryptCloseAlgorithmProvider(alg, 0);
            return None;
        }
        if BCryptHashData(hash, data.as_ptr(), data.len() as u32, 0) != 0 {
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(alg, 0);
            return None;
        }
        let mut out = [0u8; 32];
        let rc = BCryptFinishHash(hash, out.as_mut_ptr(), out.len() as u32, 0);
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(alg, 0);
        if rc != 0 {
            return None;
        }
        Some(out.iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// 用 RtlGetVersion 取真实 build 与产品类型（nProductType：1=工作站，2/3=服务器）。
/// 再与注册表 ProductType 交叉校验；两路冲突时返回 Unknown，让 verdict fail-closed。
fn product_type_from(registry: Option<&str>, nt_product: u8) -> ProductType {
    let registry = match registry {
        Some("WinNT") => Some(ProductType::Client),
        Some("ServerNT") | Some("LanmanNT") => Some(ProductType::Server),
        _ => None,
    };
    let nt = match nt_product {
        1 => Some(ProductType::Client),
        2 | 3 => Some(ProductType::Server),
        _ => None,
    };
    match (registry, nt) {
        (Some(a), Some(b)) if a != b => ProductType::Unknown,
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => ProductType::Unknown,
    }
}

fn os_info() -> Option<(u32, u8)> {
    #[repr(C)]
    struct OsVersionInfoExW {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform: u32,
        csd: [u16; 128],
        service_pack_major: u16,
        service_pack_minor: u16,
        suite_mask: u16,
        product_type: u8,
        reserved: u8,
    }
    type FnRtlGetVersion = unsafe extern "system" fn(*mut OsVersionInfoExW) -> i32;
    unsafe {
        let ntdll = LoadLibraryW(wide("ntdll.dll").as_ptr());
        if ntdll.is_null() {
            return None;
        }
        let proc = GetProcAddress(ntdll, c"RtlGetVersion".as_ptr().cast());
        let Some(proc) = proc else {
            FreeLibrary(ntdll);
            return None;
        };
        let f: FnRtlGetVersion = std::mem::transmute(proc);
        let mut vi: OsVersionInfoExW = std::mem::zeroed();
        vi.size = std::mem::size_of::<OsVersionInfoExW>() as u32;
        let rc = f(&mut vi);
        FreeLibrary(ntdll);
        if rc != 0 {
            return None;
        }
        Some((vi.build, vi.product_type))
    }
}

fn file_version(path: &std::path::Path) -> Option<String> {
    let w = wide(&path.to_string_lossy());
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(w.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if unsafe { GetFileVersionInfoW(w.as_ptr(), 0, size, buf.as_mut_ptr() as *mut c_void) } == 0 {
        return None;
    }

    // 优先取字符串块里的 FileVersion（与资源管理器一致）
    if let Some(trans) = ver_query(&buf, "\\VarFileInfo\\Translation") {
        if trans.len() >= 4 {
            let lang = u16::from_le_bytes([trans[0], trans[1]]);
            let cp = u16::from_le_bytes([trans[2], trans[3]]);
            let sub = format!("\\StringFileInfo\\{lang:04X}{cp:04X}\\FileVersion");
            if let Some(text) = ver_query_string(&buf, &sub) {
                if !text.is_empty() {
                    return Some(text);
                }
            }
        }
    }

    // 退回 VS_FIXEDFILEINFO
    let raw = ver_query(&buf, "\\")?;
    if raw.len() < 52 {
        return None;
    }
    let d: Vec<u32> = raw
        .chunks_exact(4)
        .take(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let ms = d[2];
    let ls = d[3];
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xffff,
        ls >> 16,
        ls & 0xffff
    ))
}

fn ver_query(buf: &[u8], sub: &str) -> Option<Vec<u8>> {
    let sub_w = wide(sub);
    let mut ptr: *mut c_void = null_mut();
    let mut len = 0u32;
    let ok = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const c_void,
            sub_w.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if ok == 0 || ptr.is_null() {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    Some(bytes.to_vec())
}

/// 字符串型版本值：VerQueryValue 返回的长度单位是字符，不是字节。
fn ver_query_string(buf: &[u8], sub: &str) -> Option<String> {
    let sub_w = wide(sub);
    let mut ptr: *mut c_void = null_mut();
    let mut len = 0u32;
    let ok = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const c_void,
            sub_w.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if ok == 0 || ptr.is_null() || len == 0 {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize) };
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    Some(String::from_utf16_lossy(&units[..end]))
}

fn service_info() -> ServiceInfo {
    let state = proc::service_status("TermService");
    ServiceInfo {
        running: state.map(|s| s.0 == 4).unwrap_or(false),
        pid: state.and_then(|s| if s.1 == 0 { None } else { Some(s.1) }),
        start_type: reg_u32(r"SYSTEM\CurrentControlSet\Services\TermService", "Start").unwrap_or(3),
        account: reg_string(
            r"SYSTEM\CurrentControlSet\Services\TermService",
            "ObjectName",
        )
        .unwrap_or_else(|| "unknown".into()),
        unload_on_stop: reg_u32(
            r"SYSTEM\CurrentControlSet\Services\TermService\Parameters",
            "ServiceDllUnloadOnStop",
        ),
    }
}

fn listening_port(port: u16) -> Option<bool> {
    let mut size = 0u32;
    unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            2, // AF_INET
            0, // TCP_TABLE_BASIC_LISTENER
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0, 2, 0, 0) };
    if rc != 0 {
        return None;
    }
    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut found = false;
    for i in 0..count {
        let off = 4 + i * 20;
        if off + 20 > buf.len() {
            break;
        }
        let raw_port =
            u32::from_le_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]);
        let p = (((raw_port & 0xFF) << 8) | ((raw_port >> 8) & 0xFF)) as u16;
        if p == port {
            found = true;
            break;
        }
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edition_mapping() {
        assert_eq!(edition_display("Enterprise"), "企业版");
        assert_eq!(edition_display("Core"), "家庭版");
        assert_eq!(edition_display(""), "未知版本");
        assert_eq!(edition_display("WeirdEdition"), "WeirdEdition");
    }

    #[test]
    fn product_type_cross_check() {
        assert_eq!(product_type_from(Some("WinNT"), 1), ProductType::Client);
        assert_eq!(product_type_from(Some("ServerNT"), 3), ProductType::Server);
        assert_eq!(product_type_from(Some("WinNT"), 0), ProductType::Client);
        assert_eq!(product_type_from(None, 2), ProductType::Server);
        assert_eq!(product_type_from(Some("WinNT"), 3), ProductType::Unknown);
        assert_eq!(product_type_from(Some("ServerNT"), 1), ProductType::Unknown);
        assert_eq!(product_type_from(None, 0), ProductType::Unknown);
    }

    #[test]
    fn sha256_matches_known_vector() {
        let h = sha256_hex(b"abc").unwrap();
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn last_error_is_readable() {
        assert!(crate::errors::last_error("测试").contains("测试 失败"));
    }
}
