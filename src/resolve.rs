//! 生成期：能力驱动定位（符号 → 扫描），产出 plan.json。宁可不写，也不写可疑的 plan。

use std::path::PathBuf;

use crate::cli::Invocation;
use crate::disasm;
use crate::errors::{AppError, AppResult};
use crate::host::{HostProfile, Verdict};
use crate::plan::{Op, PdbRef, Plan};
use crate::report::{emit, Report, Row};
use crate::sym;

/// 扫描锚。字符串可能有多份副本，最终按“引用它的函数集合”取交集，必须唯一。
enum Anchor {
    Wide(&'static str),
    Ascii(&'static str),
    /// 取紧邻某个 UTF-16 策略名的 ASCII 事件名（同一字面量块里的那一份）。
    AsciiNearWide(&'static str, &'static str),
}

/// 每个补丁都必须与函数真实 ABI 对齐（已用反汇编核对本机 termsrv）：
/// - `IsSingleSessionPerUser(rcx = *bool out) -> HRESULT`：写入 false 并返回 S_OK，
///   不能只 `xor eax,eax; ret`，否则调用方读到未初始化的输出参数。
/// - `IgnoreConsoleSessionPolicyInForce(...) -> bool`：直接返回 true。
/// - `GetMaxSessions(rcx, rdx = *DWORD out) -> HRESULT`：写入 255 并返回 S_OK。
struct Gate {
    id: &'static str,
    symbol: &'static str,
    /// 补丁在函数内的偏移；0 表示直接覆盖函数头。
    patch_offset: u32,
    patch: &'static [u8],
    anchors: &'static [Anchor],
}

const GATES: &[Gate] = &[
    Gate {
        id: "single_user",
        symbol: "CUtils::IsSingleSessionPerUser",
        patch_offset: 0,
        // mov dword ptr [rcx], 0; xor eax, eax; ret; nop; nop
        patch: &[
            0xC7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3, 0x90, 0x90,
        ],
        // UTF-16 的 fSingleSessionPerUser 被两个函数引用；只取紧挨它的那份 ASCII 事件名，
        // 它只被目标函数引用，另一个同族函数引用的是别处的名字。
        anchors: &[Anchor::AsciiNearWide(
            "IsSingleSessionPerUser",
            "fSingleSessionPerUser",
        )],
    },
    Gate {
        id: "console_policy",
        symbol: "CSessionArbitrationHelper::IgnoreConsoleSessionPolicyInForce",
        patch_offset: 0,
        // mov eax, 1; ret
        patch: &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3],
        anchors: &[Anchor::Wide("DenyConsoleDisconnect")],
    },
    Gate {
        id: "max_sessions",
        symbol: "CSLQuery::GetMaxSessions",
        patch_offset: 0,
        // mov dword ptr [rdx], 255; xor eax, eax; ret; nop; nop
        patch: &[
            0xC7, 0x02, 0xFF, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3, 0x90, 0x90,
        ],
        anchors: &[Anchor::Wide("-MaxSessions")],
    },
    Gate {
        id: "def_policy",
        symbol: "CDefPolicy::Query",
        // 函数内 0x57 处的 `jne`（InUse != MaxAllowed 才放行）改为无条件 `jmp`：
        // 连接仲裁在 InUse == MaxAllowed（客户端 SKU 的 1/1）时会返回 0xD00A0013
        // 「License not available」，这正是“连接数量有限”的来源。
        patch_offset: 0x57,
        patch: &[0xEB],
        anchors: &[Anchor::Ascii("CDefPolicy::Query called - InUse=")],
    },
];

pub fn default_sym_dir() -> PathBuf {
    crate::win::data_dir().join("sym")
}

pub fn run_with(inv: &Invocation, host: &HostProfile) -> AppResult<()> {
    if let Verdict::Unsupported(m) = host.verdict() {
        return Err(AppError::Unsupported(m));
    }
    let pe = &host.module.pe;
    let bytes = &host.module.bytes;

    let mut notes: Vec<String> = Vec::new();
    let symbols = match &inv.pdb {
        Some(pdb) => {
            if !pdb.is_file() {
                return Err(AppError::Usage(format!(
                    "--pdb 指定的文件不存在：{}",
                    pdb.display()
                )));
            }
            let dir = match pdb.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            match sym::load(host, &dir) {
                Ok(s) => Some(s),
                Err(e) => {
                    notes.push(format!("符号不可用：{}", e.message()));
                    None
                }
            }
        }
        None => {
            let sym_dir = inv.sym_dir.clone().unwrap_or_else(default_sym_dir);
            if inv.sym_dir.is_none() {
                // 默认缓存位于 ProgramData：先清理不可信根目录，再收紧，避免沿用预置 PDB。
                if let Err(e) = crate::win::env::ensure_data_dir() {
                    if crate::proc::is_elevated() {
                        return Err(AppError::Unsupported(e));
                    }
                    notes.push(format!("符号缓存父目录未能收紧 ACL（当前非管理员）：{e}"));
                }
                std::fs::create_dir_all(&sym_dir).map_err(|e| {
                    AppError::Unsupported(format!(
                        "创建符号缓存目录 {} 失败：{e}",
                        sym_dir.display()
                    ))
                })?;
                if let Err(e) = crate::win::sys::acl_restrict(&sym_dir) {
                    if crate::proc::is_elevated() {
                        return Err(AppError::Unsupported(e));
                    }
                    notes.push(format!(
                        "符号缓存目录未能收紧 ACL（当前非管理员）：{e}；建议用 --sym-dir 指向个人目录"
                    ));
                }
            }
            let force_fresh = inv.sym_dir.is_none() && !inv.offline && crate::proc::is_elevated();
            match sym::ensure_pdb(host, &sym_dir, inv.offline, force_fresh) {
                Ok(dir) => match sym::load(host, &dir) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        notes.push(format!("符号不可用：{}", e.message()));
                        None
                    }
                },
                Err(e) => {
                    notes.push(format!("符号不可用：{}", e.message()));
                    None
                }
            }
        }
    };

    let mut located: Vec<(usize, u32, &'static str, String)> = Vec::new();
    for (idx, gate) in GATES.iter().enumerate() {
        let by_symbol = symbols
            .as_ref()
            .and_then(|s| s.rva(gate.symbol))
            .and_then(|rva| disasm::resolve_target(pe, bytes, rva));
        let by_scan = scan_function(pe, bytes, gate.anchors);

        let (rva, source) = match (by_symbol, by_scan) {
            (Some(a), Some(b)) if a == b => (a, "symbol+scan"),
            (Some(a), Some(b)) => {
                return Err(AppError::Unsupported(format!(
                    "{}：符号给出 0x{a:X}，扫描给出 0x{b:X}，两路不一致",
                    gate.id
                )))
            }
            (Some(a), None) => (a, "symbol"),
            (None, Some(b)) => (b, "scan"),
            (None, None) => {
                return Err(AppError::Unsupported(format!(
                    "{}：符号与扫描都没有唯一命中，拒绝生成 plan",
                    gate.id
                )))
            }
        };
        located.push((idx, rva, source, gate.symbol.to_string()));
    }

    let mut ops = Vec::with_capacity(located.len());
    for (idx, func_rva, _, _) in &located {
        let gate = &GATES[*idx];
        let rva = func_rva + gate.patch_offset;
        let len = gate.patch.len();
        let expect = pe.read_at(bytes, rva, len).ok_or_else(|| {
            AppError::Unsupported(format!("{}：0x{rva:X} 处读不到 {len} 字节", gate.id))
        })?;
        if expect == gate.patch {
            return Err(AppError::Unsupported(format!(
                "{}：0x{rva:X} 已是目标字节，疑似已打补丁，拒绝生成 plan",
                gate.id
            )));
        }
        if gate.id == "def_policy" && !matches!(expect, [0x75]) {
            return Err(AppError::Unsupported(format!(
                "def_policy：0x{rva:X} 不是已验证的短条件跳转 JNE（读到 {:02X?}），拒绝生成 plan",
                expect
            )));
        }
        ops.push(Op::Patch {
            rva,
            expect: expect.to_vec(),
            bytes: gate.patch.to_vec(),
        });
    }

    let locator = if located.iter().all(|(_, _, s, _)| *s == "symbol+scan") {
        "symbol+scan"
    } else if located.iter().all(|(_, _, s, _)| *s == "symbol") {
        "symbol"
    } else if located.iter().all(|(_, _, s, _)| *s == "scan") {
        "scan"
    } else {
        "symbol+scan"
    };

    let plan = Plan {
        schema: 1,
        build: host
            .module
            .version
            .split_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_string(),
        arch: host.arch.to_string(),
        locator: locator.to_string(),
        sha256: host.module.sha256.clone(),
        timestamp: host.module.pe.timestamp,
        checksum: host.module.pe.checksum,
        size: host.module.size,
        pdb: host.module.pdb.as_ref().map(|p| PdbRef {
            name: p.pdb_name.clone(),
            guid: p.guid.clone(),
            age: p.age,
        }),
        ops,
    };
    plan.validate(host, pe)?;
    plan.store(&inv.out)?;
    if crate::proc::is_elevated()
        && (inv.out.starts_with(crate::win::data_dir())
            || inv.out.starts_with(crate::win::install_dir()))
    {
        // 暂存计划会在后续 ensure_data_dir 的不可信清理中被检查；提权写入时固定属主。
        crate::win::sys::set_file_owner_admin(&inv.out).map_err(AppError::Unsupported)?;
    }

    let mut rows: Vec<Row> = Vec::new();
    for (idx, rva, source, symbol) in &located {
        let gate = &GATES[*idx];
        let site = rva + gate.patch_offset;
        rows.push(Row {
            key: gate.id.to_string(),
            value: format!(
                "0x{site:X}  {}  [{} · {}]",
                hex(gate.patch),
                source,
                short_symbol(symbol)
            ),
        });
    }
    if !notes.is_empty() {
        rows.push(Row {
            key: "符号".into(),
            value: notes.join("；"),
        });
    }
    emit(&Report {
        title: "RDP 多开 · 定位".into(),
        right: host.os_line(),
        rows,
        result: (
            format!(
                "{} 已写出（{} 项，{locator}）",
                inv.out.display(),
                plan.ops.len()
            ),
            true,
        ),
    });
    Ok(())
}

fn scan_function(pe: &crate::pe::Parsed, bytes: &[u8], anchors: &[Anchor]) -> Option<u32> {
    let mut candidates: Option<std::collections::BTreeSet<u32>> = None;
    for anchor in anchors {
        let addrs = match anchor {
            Anchor::Wide(s) => disasm::find_utf16(pe, bytes, s),
            Anchor::Ascii(s) => disasm::find_ascii_prefix(pe, bytes, s),
            Anchor::AsciiNearWide(a, w) => {
                let wide = disasm::find_utf16(pe, bytes, w);
                if wide.len() != 1 {
                    return None;
                }
                disasm::find_ascii(pe, bytes, a)
                    .into_iter()
                    .filter(|x| x.abs_diff(wide[0]) <= 0x40)
                    .collect()
            }
        };
        if addrs.is_empty() {
            return None;
        }
        let mut funcs: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        for addr in addrs {
            for site in disasm::find_lea_refs(pe, bytes, addr) {
                if let Some((begin, _)) = pe.function_at(site) {
                    funcs.insert(begin);
                }
            }
        }
        if funcs.is_empty() {
            return None;
        }
        candidates = Some(match candidates {
            None => funcs,
            Some(prev) => prev.intersection(&funcs).copied().collect(),
        });
    }
    let found = candidates?;
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn short_symbol(name: &str) -> &str {
    match name.rsplit("::").next() {
        Some(tail) if !tail.is_empty() => tail,
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sym_dir_is_under_programdata() {
        let p = default_sym_dir();
        assert!(p.ends_with("rdpmulti\\sym") || p.ends_with("rdpmulti/sym"));
    }

    #[test]
    fn hex_formats_patch() {
        assert_eq!(hex(&[0x33, 0xC0, 0xC3, 0x90]), "33 C0 C3 90");
    }

    #[test]
    fn symbol_tail() {
        assert_eq!(short_symbol("CSLQuery::GetMaxSessions"), "GetMaxSessions");
    }

    /// 扫描路径必须能在没有符号时独立复现三个站点（仅对已实测的二进制断言）。
    #[test]
    fn scan_locates_all_gates_on_this_build() {
        const KNOWN_SHA: &str = "78a3819896bd4a43d696e41a7e7610213e2b4e686d27d5b092869dbcb36910c7";
        let Ok(host) = crate::host::HostProfile::detect() else {
            return;
        };
        if host.module.sha256 != KNOWN_SHA {
            return;
        }
        for gate in GATES {
            let rva = scan_function(&host.module.pe, &host.module.bytes, gate.anchors)
                .unwrap_or_else(|| panic!("{} 扫描失败", gate.id));
            let want = match gate.id {
                "single_user" => 0xAC534,
                "console_policy" => 0xCD654,
                "max_sessions" => 0xB9D18,
                "def_policy" => 0xA9730,
                other => panic!("未知门 {other}"),
            };
            assert_eq!(rva, want, "{}", gate.id);
        }
    }

    /// 补丁字节必须能完整解码且语义与注释一致，防止手工字节串被截断。
    #[test]
    fn gate_patches_decode_cleanly() {
        use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};

        for gate in GATES {
            // 函数内偏移补丁只替换操作码，位移字节沿用原指令，需补一个占位字节才能解码。
            if gate.patch_offset > 0 {
                let mut buf = gate.patch.to_vec();
                buf.push(0x00);
                let mut d = Decoder::with_ip(64, &buf, 0x1000, DecoderOptions::NONE);
                let insn = d.decode();
                assert!(!insn.is_invalid(), "{}：含无效指令", gate.id);
                assert_eq!(insn.mnemonic(), Mnemonic::Jmp, "{}：应为 jmp", gate.id);
                continue;
            }
            let mut decoder = Decoder::with_ip(64, gate.patch, 0x1000, DecoderOptions::NONE);
            let mut insns = Vec::new();
            while decoder.can_decode() {
                insns.push(decoder.decode());
            }
            let total: usize = insns.iter().map(|i: &Instruction| i.len()).sum();
            assert_eq!(total, gate.patch.len(), "{}：解码长度不符", gate.id);
            assert!(
                !insns.iter().any(|i| i.is_invalid()),
                "{}：含无效指令",
                gate.id
            );
            assert_eq!(
                insns.first().map(|i| i.mnemonic()),
                Some(Mnemonic::Mov),
                "{}：首条指令应为 mov",
                gate.id
            );
            assert!(
                insns.iter().any(|i| i.mnemonic() == Mnemonic::Ret),
                "{}：应以 ret 结束",
                gate.id
            );
        }

        let single = GATES.iter().find(|g| g.id == "single_user").unwrap();
        let mut d = Decoder::with_ip(64, single.patch, 0, DecoderOptions::NONE);
        let mov = d.decode();
        assert_eq!(mov.memory_base(), iced_x86::Register::RCX);
        assert_eq!(mov.memory_displacement64(), 0);
        assert_eq!(d.decode().mnemonic(), Mnemonic::Xor);

        let max = GATES.iter().find(|g| g.id == "max_sessions").unwrap();
        let mut d = Decoder::with_ip(64, max.patch, 0, DecoderOptions::NONE);
        let mov = d.decode();
        assert_eq!(mov.memory_base(), iced_x86::Register::RDX);
        assert_eq!(mov.immediate32(), 255);
    }
}
