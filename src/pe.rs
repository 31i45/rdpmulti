//! 只读 PE 解析：节表、重定位表、调试目录、异常表。
//!
//! 这个模块不认识任何符号名，也不做任何判断，只回答"某段 RVA 落在哪里"。

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub raw: u32,
    pub rawsize: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn contains(&self, rva: u32, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        let start = rva as u64;
        let end = start + len as u64;
        let sec_start = self.va as u64;
        let sec_end = sec_start + self.span() as u64;
        start >= sec_start && end <= sec_end
    }

    fn span(&self) -> u32 {
        if self.vsize > 0 {
            self.vsize
        } else {
            self.rawsize
        }
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Reloc {
    pub rva: u32,
    pub size: u8,
    pub kind: u8,
}

#[derive(Debug, Clone)]
pub struct DebugInfo {
    pub pdb_name: String,
    pub guid: String,
    pub age: u32,
}

#[derive(Debug, Clone)]
pub struct Parsed {
    pub machine: u16,
    pub timestamp: u32,
    pub checksum: u32,
    pub size_of_image: u32,
    pub image_base: u64,
    pub sections: Vec<Section>,
    pub relocs: Vec<Reloc>,
    pub debug: Option<DebugInfo>,
    pub functions: Vec<(u32, u32)>,
    /// (函数 begin, .xdata UNWIND_INFO RVA)，与 `functions` 一一对应。
    pub unwind: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnwindInfo {
    pub version: u8,
    pub flags: u8,
    pub prolog_size: u8,
    /// `UNWIND_CODE` 中最小的 CodeOffset；叶子函数没有 code，返回 `u8::MAX`。
    pub first_code_offset: u8,
    pub chained: bool,
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn cstr(b: &[u8], off: usize, max: usize) -> String {
    let end = (off + max).min(b.len());
    if off >= end {
        return String::new();
    }
    let slice = &b[off..end];
    let stop = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..stop]).to_string()
}

fn format_guid(g: &[u8]) -> String {
    if g.len() < 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

impl Parsed {
    pub fn parse(b: &[u8]) -> Result<Self, String> {
        let lfanew = u32_at(b, 0x3C).ok_or("文件过小：读不到 e_lfanew")? as usize;
        if b.get(lfanew..lfanew + 4) != Some(&b"PE\0\0"[..]) {
            return Err("不是有效的 PE 文件（缺少 PE 签名）".into());
        }
        let coff = lfanew + 4;
        let machine = u16_at(b, coff).ok_or("读不到 Machine")?;
        let nsections = u16_at(b, coff + 2).ok_or("读不到 NumberOfSections")? as usize;
        let timestamp = u32_at(b, coff + 4).ok_or("读不到 TimeDateStamp")?;
        let opt_size = u16_at(b, coff + 16).ok_or("读不到 SizeOfOptionalHeader")? as usize;
        let opt = coff + 20;
        let magic = u16_at(b, opt).ok_or("读不到 OptionalHeader.Magic")?;
        let (image_base, checksum, size_of_image, nrva_off, dir_off) = match magic {
            0x20B => (
                u64_at(b, opt + 24).ok_or("读不到 ImageBase")?,
                u32_at(b, opt + 64).ok_or("读不到 CheckSum")?,
                u32_at(b, opt + 56).ok_or("读不到 SizeOfImage")?,
                opt + 108,
                opt + 112,
            ),
            0x10B => (
                u32_at(b, opt + 28).ok_or("读不到 ImageBase")? as u64,
                u32_at(b, opt + 64).ok_or("读不到 CheckSum")?,
                u32_at(b, opt + 56).ok_or("读不到 SizeOfImage")?,
                opt + 92,
                opt + 96,
            ),
            m => return Err(format!("不支持的 OptionalHeader.Magic 0x{m:X}")),
        };
        let nrva = u32_at(b, nrva_off).ok_or("读不到 NumberOfRvaAndSizes")? as usize;

        let sec_off = opt + opt_size;
        let mut sections = Vec::with_capacity(nsections);
        for i in 0..nsections {
            let s = sec_off + i * 40;
            let name = cstr(b, s, 8);
            sections.push(Section {
                name,
                vsize: u32_at(b, s + 8).ok_or("读不到节的 VirtualSize")?,
                va: u32_at(b, s + 12).ok_or("读不到节的 VirtualAddress")?,
                rawsize: u32_at(b, s + 16).ok_or("读不到节的 SizeOfRawData")?,
                raw: u32_at(b, s + 20).ok_or("读不到节的 PointerToRawData")?,
                characteristics: u32_at(b, s + 36).ok_or("读不到节的 Characteristics")?,
            });
        }

        let dir = |idx: usize| -> Option<(u32, u32)> {
            if idx >= nrva {
                return Some((0, 0));
            }
            let off = dir_off + idx * 8;
            Some((u32_at(b, off)?, u32_at(b, off + 4)?))
        };

        let mut parsed = Parsed {
            machine,
            timestamp,
            checksum,
            size_of_image,
            image_base,
            sections,
            relocs: Vec::new(),
            debug: None,
            functions: Vec::new(),
            unwind: Vec::new(),
        };

        let (reloc_rva, reloc_size) = dir(5).ok_or("读不到重定位数据目录")?;
        if reloc_rva != 0 && reloc_size != 0 {
            parsed.relocs = parse_relocs(b, &parsed, reloc_rva, reloc_size);
        }

        let (dbg_rva, dbg_size) = dir(6).ok_or("读不到调试数据目录")?;
        if dbg_rva != 0 && dbg_size != 0 {
            parsed.debug = parse_debug(b, &parsed, dbg_rva, dbg_size);
        }

        let (functions, unwind) = parse_pdata(b, &parsed);
        parsed.functions = functions;
        parsed.unwind = unwind;

        Ok(parsed)
    }

    pub fn offset_of(&self, rva: u32) -> Option<usize> {
        self.sections.iter().find_map(|s| {
            if rva >= s.va && (rva - s.va) < s.rawsize.max(1) {
                Some(s.raw as usize + (rva - s.va) as usize)
            } else {
                None
            }
        })
    }

    pub fn section_at(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|s| s.contains(rva, 1))
    }

    /// 文件偏移 → RVA（与 offset_of 互逆），开发期检索用。
    pub fn rva_of_offset(&self, off: u32) -> Option<u32> {
        self.sections.iter().find_map(|s| {
            if off >= s.raw && (off - s.raw) < s.rawsize.max(1) {
                Some(s.va + (off - s.raw))
            } else {
                None
            }
        })
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn in_section(&self, name: &str, rva: u32, len: usize) -> bool {
        self.section(name)
            .map(|s| s.contains(rva, len))
            .unwrap_or(false)
    }

    pub fn in_text(&self, rva: u32, len: usize) -> bool {
        self.in_section(".text", rva, len)
    }

    /// 目标区间是否与任何重定位条目重叠。重叠意味着磁盘字节 ≠ 内存字节。
    pub fn reloc_covers(&self, rva: u32, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        let start = rva as u64;
        let end = start + len as u64;
        self.relocs.iter().any(|r| {
            let rs = r.rva as u64;
            let re = rs + r.size as u64;
            start < re && rs < end
        })
    }

    pub fn read_at<'a>(&self, bytes: &'a [u8], rva: u32, len: usize) -> Option<&'a [u8]> {
        let off = self.offset_of(rva)?;
        // 跨节读取不可信，直接拒绝
        let sec = self.section_at(rva)?;
        if !sec.contains(rva, len) {
            return None;
        }
        bytes.get(off..off + len)
    }

    pub fn function_at(&self, rva: u32) -> Option<(u32, u32)> {
        let idx = self.functions.partition_point(|(begin, _)| *begin <= rva);
        if idx == 0 {
            return None;
        }
        let (begin, end) = self.functions[idx - 1];
        if rva < end {
            Some((begin, end))
        } else {
            None
        }
    }

    /// `.pdata` 精确函数范围（begin/end）。
    pub fn function_range(&self, rva: u32) -> Option<(u32, u32)> {
        self.function_at(rva)
    }

    /// 解析函数 begin 对应的 `.xdata` UNWIND_INFO。
    pub fn unwind_info(&self, bytes: &[u8], function_begin: u32) -> Option<UnwindInfo> {
        let unwind_rva = self
            .unwind
            .binary_search_by_key(&function_begin, |(begin, _)| *begin)
            .ok()
            .map(|i| self.unwind[i].1)?;
        if unwind_rva == 0 {
            return Some(UnwindInfo {
                version: 0,
                flags: 0,
                prolog_size: 0,
                first_code_offset: u8::MAX,
                chained: false,
            });
        }
        let header = self.read_at(bytes, unwind_rva, 4)?;
        let version = header[0] & 0x7;
        let flags = header[0] >> 3;
        let prolog_size = header[1];
        let count = header[2] as usize;
        let chained = flags & 0x4 != 0;
        let code_bytes = self.read_at(bytes, unwind_rva + 4, count * 2)?;
        let mut first = u8::MAX;
        let mut slot = 0usize;
        while slot < count {
            let pair = &code_bytes[slot * 2..slot * 2 + 2];
            // UNWIND_CODE.CodeOffset 是第一个字节的完整 8 位值。
            first = first.min(pair[0]);
            let op = pair[1] & 0x0F;
            let extra = match op {
                // UWOP_ALLOC_LARGE：OpInfo=0 占 2 槽，OpInfo=1 占 3 槽。
                1 => {
                    if pair[1] >> 4 == 0 {
                        1
                    } else {
                        2
                    }
                }
                // UWOP_SAVE_NONVOL / UWOP_SAVE_XMM128：2 槽。
                4 | 8 => 1,
                // UWOP_SAVE_NONVOL_FAR / UWOP_SAVE_XMM128_FAR：3 槽。
                5 | 9 => 2,
                _ => 0,
            };
            slot += 1 + extra;
        }
        Some(UnwindInfo {
            version,
            flags,
            prolog_size,
            first_code_offset: first,
            chained,
        })
    }
}

fn parse_relocs(b: &[u8], pe: &Parsed, rva: u32, size: u32) -> Vec<Reloc> {
    let mut out = Vec::new();
    let base = match pe.offset_of(rva) {
        Some(v) => v,
        None => return out,
    };
    let total = size as usize;
    let mut cur = 0usize;
    while cur + 8 <= total {
        let block = base + cur;
        let page = match u32_at(b, block) {
            Some(v) => v,
            None => break,
        };
        let block_size = match u32_at(b, block + 4) {
            Some(v) => v as usize,
            None => break,
        };
        if block_size < 8 || cur + block_size > total {
            break;
        }
        let entries = (block_size - 8) / 2;
        for i in 0..entries {
            let e = match u16_at(b, block + 8 + i * 2) {
                Some(v) => v,
                None => break,
            };
            let kind = (e >> 12) as u8;
            let off = (e & 0x0FFF) as u32;
            let width = match kind {
                3 => 4u8,  // HIGHLOW（仅 PE32 会出现）
                10 => 8u8, // DIR64
                0 => 0u8,  // ABSOLUTE，仅用于对齐填充
                _ => 4u8,
            };
            if width == 0 {
                continue;
            }
            out.push(Reloc {
                rva: page.wrapping_add(off),
                size: width,
                kind,
            });
        }
        cur += block_size;
    }
    out
}

fn parse_debug(b: &[u8], pe: &Parsed, rva: u32, size: u32) -> Option<DebugInfo> {
    let base = pe.offset_of(rva)?;
    let count = size as usize / 28;
    for i in 0..count {
        let e = base + i * 28;
        let kind = u32_at(b, e + 12)?;
        if kind != 2 {
            continue;
        }
        let data_size = u32_at(b, e + 16)? as usize;
        let data_ptr = u32_at(b, e + 24)? as usize;
        let chunk = b.get(data_ptr..data_ptr + data_size)?;
        if chunk.get(0..4) != Some(&b"RSDS"[..]) || chunk.len() < 24 {
            continue;
        }
        let guid = format_guid(&chunk[4..20]);
        let age = u32_at(chunk, 20)?;
        let name = cstr(chunk, 24, chunk.len() - 24);
        return Some(DebugInfo {
            pdb_name: name,
            guid,
            age,
        });
    }
    None
}

type PdataTables = (Vec<(u32, u32)>, Vec<(u32, u32)>);

fn parse_pdata(b: &[u8], pe: &Parsed) -> PdataTables {
    let mut out = Vec::new();
    let mut unwind = Vec::new();
    let sec = match pe.section(".pdata") {
        Some(s) => s,
        None => return (out, unwind),
    };
    let count = (sec.vsize / 12) as usize;
    let Some(base) = pe.offset_of(sec.va) else {
        return (out, unwind);
    };
    for i in 0..count {
        let e = base + i * 12;
        let (Some(begin), Some(end), Some(unwind_rva)) =
            (u32_at(b, e), u32_at(b, e + 4), u32_at(b, e + 8))
        else {
            break;
        };
        if begin != 0 && end > begin {
            out.push((begin, end));
            unwind.push((begin, unwind_rva));
        }
    }
    out.sort_unstable();
    unwind.sort_unstable();
    (out, unwind)
}

#[cfg(windows)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn system_termsrv() -> Option<Vec<u8>> {
        let p = Path::new(r"C:\Windows\System32\termsrv.dll");
        std::fs::read(p).ok()
    }

    /// 参考构建 10.0.26100.9949 的映像大小。其他版本的 termsrv.dll 直接跳过，
    /// 避免在 CI 或异机上把版本差异误报成回归。
    const REFERENCE_SIZE: usize = 1_327_104;

    fn reference_termsrv() -> Option<Vec<u8>> {
        let bytes = system_termsrv()?;
        (bytes.len() == REFERENCE_SIZE).then_some(bytes)
    }

    #[test]
    fn parses_real_termsrv_layout() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).expect("解析 termsrv.dll 失败");
        assert_eq!(pe.image_base, 0x1_8000_0000);
        let text = pe.section(".text").expect("缺少 .text");
        assert_eq!(text.va, 0x1000);
        assert_eq!(text.vsize, 0xd663c);
        assert!(
            pe.relocs.len() > 4000,
            "重定位条目过少: {}",
            pe.relocs.len()
        );
        assert!(!pe.functions.is_empty(), "缺少 .pdata 函数表");
    }

    #[test]
    fn reads_pdb_identity() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).unwrap();
        let dbg = pe.debug.expect("缺少调试目录");
        assert_eq!(dbg.pdb_name, "termsrv.pdb");
        assert_eq!(dbg.age, 1);
        assert_eq!(dbg.guid, "7768F6CC-2D68-8C3A-1381-D512BCF27830");
    }

    #[test]
    fn rip_relative_site_is_not_relocated() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).unwrap();
        // 早先只读扫描确认：引用 fSingleSessionPerUser 的 LEA 站点不受重定位影响
        assert!(!pe.reloc_covers(0xAC616, 4));
        assert!(pe.in_text(0xAC616, 4));
    }

    #[test]
    fn reloc_entry_covers_itself() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).unwrap();
        let r = pe.relocs[0];
        assert!(pe.reloc_covers(r.rva, r.size as usize));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Parsed::parse(&[0u8; 8]).is_err());
        assert!(Parsed::parse(b"not a pe file at all").is_err());
    }

    #[test]
    fn read_at_rejects_cross_section() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).unwrap();
        // .text 末尾跨界读取必须被拒绝
        assert!(pe.read_at(&bytes, 0x1000 + 0xd663c - 2, 8).is_none());
    }
}
