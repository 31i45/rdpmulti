//! 符号优先的定位编排：符号 RVA → .pdata → 函数分析 → 补丁合成 → 结构验证 → plan。
//!
//! 生产路径不再使用字符串扫描/启发式；没有匹配 PDB 时拒绝生成 plan。

use std::path::PathBuf;

use crate::analyze;
use crate::cli::Invocation;
use crate::disasm;
use crate::errors::{AppError, AppResult};
use crate::gates::{GateSpec, GATES};
use crate::host::{HostProfile, Verdict};
use crate::plan::{GateEvidence, ModuleIdentity, Op, PdbIdentity, Plan};
use crate::report::{emit, Report, Row};
use crate::sym;
use crate::synth;

pub fn default_sym_dir() -> PathBuf {
    crate::win::data_dir().join("sym")
}

pub fn run_with(inv: &Invocation, host: &HostProfile) -> AppResult<()> {
    if let Verdict::Unsupported(m) = host.verdict() {
        return Err(AppError::Unsupported(m));
    }
    let pe = &host.module.pe;
    let bytes = &host.module.bytes;

    if let Some(pdb) = &inv.pdb {
        if !pdb.is_file() {
            return Err(AppError::Usage(format!(
                "--pdb 指定的文件不存在：{}",
                pdb.display()
            )));
        }
    }

    let mut notes: Vec<String> = Vec::new();
    let sym_dir = inv.sym_dir.clone().unwrap_or_else(default_sym_dir);
    if inv.pdb.is_none() && inv.sym_dir.is_none() {
        if let Err(e) = crate::win::env::ensure_data_dir() {
            if crate::proc::is_elevated() {
                return Err(AppError::Unsupported(e));
            }
            notes.push(format!("符号缓存父目录未能收紧 ACL（当前非管理员）：{e}"));
        }
        std::fs::create_dir_all(&sym_dir).map_err(|e| {
            AppError::Unsupported(format!("创建符号缓存目录 {} 失败：{e}", sym_dir.display()))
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

    let symbols = sym::load(host, &sym_dir, inv.offline, inv.pdb.as_deref())
        .map_err(|e| AppError::Unsupported(format!("符号不可用：{}", e.message())))?;
    let pdb = symbols.pdb().clone();

    let mut ops: Vec<Op> = Vec::new();
    let mut gates: Vec<GateEvidence> = Vec::new();
    let mut rows: Vec<Row> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for gate in GATES {
        // 符号不存在 = 该版本没有这项策略，跳过是语义正确的；符号存在但结构无法证明则拒绝。
        if symbols.rva(gate.symbol).is_none() {
            rows.push(Row {
                key: gate.id.to_string(),
                value: "未出现 · 该版本无此策略".into(),
            });
            continue;
        }
        match locate_gate(pe, bytes, &symbols, gate) {
            Ok((evidence, mut patch_ops)) => {
                let start = ops.len();
                let expect: Vec<u8> = patch_ops
                    .iter()
                    .flat_map(|op| op.expect().unwrap_or_default())
                    .collect();
                let target: Vec<u8> = patch_ops.iter().flat_map(|op| op.target()).collect();
                let preimage = crate::host::sha256_hex(&expect)
                    .ok_or_else(|| AppError::Verify("SHA-256 计算失败".into()))?;
                let postimage = crate::host::sha256_hex(&target)
                    .ok_or_else(|| AppError::Verify("SHA-256 计算失败".into()))?;
                let site = patch_ops.first().map(|op| op.rva()).unwrap_or(0);
                rows.push(Row {
                    key: gate.id.to_string(),
                    value: format!(
                        "0x{site:X}  {} · {}",
                        evidence.transformation,
                        short_symbol(gate.symbol)
                    ),
                });
                ops.append(&mut patch_ops);
                let op_indices = (start..ops.len()).collect();
                gates.push(GateEvidence {
                    op_indices,
                    preimage_sha256: preimage,
                    postimage_sha256: postimage,
                    ..evidence
                });
            }
            Err(e) => errors.push(format!("{}：{}", gate.id, e.message())),
        }
    }

    if !errors.is_empty() {
        return Err(AppError::Unsupported(format!(
            "符号/结构验证未通过，拒绝生成 plan：\n  - {}",
            errors.join("\n  - ")
        )));
    }

    let plan = Plan {
        schema: 2,
        build: host
            .module
            .version
            .split_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_string(),
        module: ModuleIdentity {
            sha256: host.module.sha256.clone(),
            size: host.module.size,
            timestamp: pe.timestamp,
            checksum: pe.checksum,
            arch: host.arch.to_string(),
        },
        pdb: PdbIdentity {
            name: pdb.name.clone(),
            guid: pdb.guid.clone(),
            age: pdb.age,
        },
        locator: "symbol+pdb+structure".into(),
        gates,
        ops,
    };
    plan.validate(host, pe)?;
    plan.store(&inv.out)?;
    if crate::proc::is_elevated()
        && (inv.out.starts_with(crate::win::data_dir())
            || inv.out.starts_with(crate::win::install_dir()))
    {
        crate::win::sys::set_file_owner_admin(&inv.out).map_err(AppError::Unsupported)?;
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
                "{} 已写出（{} 项，symbol+pdb+structure）",
                inv.out.display(),
                plan.ops.len()
            ),
            true,
        ),
    });
    Ok(())
}

fn locate_gate(
    pe: &crate::pe::Parsed,
    bytes: &[u8],
    symbols: &sym::Symbols,
    gate: &GateSpec,
) -> AppResult<(GateEvidence, Vec<Op>)> {
    let symbol_rva = symbols
        .rva(gate.symbol)
        .ok_or_else(|| AppError::Unsupported(format!("符号 {} 未命中", gate.symbol)))?;
    let begin = locate_function(pe, bytes, symbol_rva)?;
    let (_, end) = pe
        .function_range(begin)
        .ok_or_else(|| AppError::Unsupported(format!("0x{begin:X} 不在 .pdata")))?;
    let unwind = pe
        .unwind_info(bytes, begin)
        .ok_or_else(|| AppError::Unsupported(format!("0x{begin:X} 没有 .xdata 信息")))?;
    if unwind.chained {
        return Err(AppError::Unsupported(format!(
            "0x{begin:X} 使用 chained unwind info，当前实现拒绝（fail-closed）"
        )));
    }
    let facts = analyze::decode(pe, bytes, begin, end, unwind.first_code_offset)?;
    let patch = synth::synthesize(pe, bytes, &facts, gate.effect)?;
    let evidence = GateEvidence {
        id: gate.id.to_string(),
        symbol: gate.symbol.to_string(),
        function_rva: begin,
        function_end: end,
        prolog_size: unwind.prolog_size,
        first_unwind_code: unwind.first_code_offset,
        transformation: patch.transformation,
        cfg_sha256: facts.cfg_sha256.clone(),
        preimage_sha256: String::new(),
        postimage_sha256: String::new(),
        op_indices: Vec::new(),
    };
    Ok((evidence, patch.ops))
}

fn locate_function(pe: &crate::pe::Parsed, bytes: &[u8], symbol_rva: u32) -> AppResult<u32> {
    if let Some((begin, _)) = pe.function_range(symbol_rva) {
        if begin == symbol_rva {
            return Ok(begin);
        }
        return Err(AppError::Unsupported(format!(
            "符号 RVA 0x{symbol_rva:X} 落在函数 0x{begin:X} 内部但不是起点（可能是内联/冷热块）"
        )));
    }
    if let Some(target) = disasm::resolve_target(pe, bytes, symbol_rva) {
        if target != symbol_rva {
            if let Some((begin, _)) = pe.function_range(target) {
                if begin == target {
                    return Ok(target);
                }
            }
        }
    }
    Err(AppError::Unsupported(format!(
        "符号 RVA 0x{symbol_rva:X} 不在任何 .pdata 函数起点，且无法解析为 thunk"
    )))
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
    fn symbol_tail() {
        assert_eq!(short_symbol("CSLQuery::GetMaxSessions"), "GetMaxSessions");
    }

    #[test]
    fn gate_ids_are_unique() {
        let mut ids: Vec<&str> = GATES.iter().map(|g| g.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), GATES.len());
    }
}
