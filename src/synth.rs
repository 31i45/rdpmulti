//! 补丁合成：按 `Effect` 选择“生产者改写 / 拒绝路径中和 / 入口 stub”。
//!
//! 不读取 gate.id；新增门禁只改 gates.rs 的数据行。

use std::collections::BTreeMap;

use iced_x86::{Mnemonic, OpKind, Register};

use crate::analyze::{self, FunctionFacts, ProducerKind, ProducerSite, StoreSite};
use crate::errors::{AppError, AppResult};
use crate::gates::{Arg, Effect};
use crate::pe::Parsed;
use crate::plan::Op;

#[derive(Debug, Clone)]
pub struct GatePatch {
    pub ops: Vec<Op>,
    pub transformation: String,
}

pub fn synthesize(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    effect: Effect,
) -> AppResult<GatePatch> {
    let patch = match effect {
        Effect::ReturnConst { value } => return_const(pe, bytes, facts, value),
        Effect::WriteOut {
            arg,
            width,
            value,
            preserve_null_check,
        } => write_out(pe, bytes, facts, arg, width, value, preserve_null_check),
        Effect::NeutralizeDeny { error } => neutralize(pe, bytes, facts, error),
    }?;
    for op in &patch.ops {
        crate::verify::verify(pe, bytes, facts, effect, op, &patch.transformation)?;
    }
    Ok(patch)
}

fn return_const(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    value: u32,
) -> AppResult<GatePatch> {
    let mut patches = BTreeMap::new();
    let mut ok = true;
    for (_, producer) in facts.ret_producers() {
        match producer_patch(pe, bytes, facts, producer, value as u64) {
            Some(op) => {
                patches.insert(op.rva(), op);
            }
            None => {
                ok = false;
                break;
            }
        }
    }
    if ok && !patches.is_empty() {
        return Ok(GatePatch {
            ops: patches.into_values().collect(),
            transformation: "return-const".into(),
        });
    }
    let stub = vec![
        0xB8,
        value as u8,
        (value >> 8) as u8,
        (value >> 16) as u8,
        (value >> 24) as u8,
        0xC3,
    ];
    let op = entry_op(pe, bytes, facts, facts.begin, stub)?;
    Ok(GatePatch {
        ops: vec![op],
        transformation: "entry-stub".into(),
    })
}

fn write_out(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    arg: Arg,
    width: u8,
    value: u64,
    preserve_null_check: bool,
) -> AppResult<GatePatch> {
    if width != 4 || value > u32::MAX as u64 {
        return Err(AppError::Verify(format!(
            "暂不支持 width={width} value=0x{value:X} 的输出效果"
        )));
    }
    let stores = facts.output_stores(arg);
    if !stores.is_empty() {
        let mut patches = BTreeMap::new();
        let mut ok = true;
        for site in stores {
            match store_patch(pe, bytes, facts, site, value as u32) {
                Some(op) => {
                    patches.insert(op.rva(), op);
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && !patches.is_empty() {
            return Ok(GatePatch {
                ops: patches.into_values().collect(),
                transformation: "write-out".into(),
            });
        }
    }

    let stub = if arg == Arg::Rdx && preserve_null_check {
        let mut v = vec![
            0x48, 0x85, 0xD2, // test rdx,rdx
            0x74, 0x09, // jz +9
            0xC7, 0x02, 0, 0, 0, 0, // mov dword [rdx], imm32
            0x31, 0xC0, // xor eax,eax
            0xC3, // ret
            0xB8, 0x57, 0x00, 0x07, 0x80, // mov eax,0x80070057
            0xC3, // ret
        ];
        v[7..11].copy_from_slice(&(value as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![
            0xC7,
            if arg == Arg::Rcx { 0x01 } else { 0x02 },
            0,
            0,
            0,
            0, // mov dword [rcx/rdx], imm32
            0x31,
            0xC0, // xor eax,eax
            0xC3, // ret
            0x90,
            0x90,
        ];
        v[2..6].copy_from_slice(&(value as u32).to_le_bytes());
        v
    };
    let op = entry_op(pe, bytes, facts, facts.begin, stub)?;
    Ok(GatePatch {
        ops: vec![op],
        transformation: "entry-stub".into(),
    })
}

fn neutralize(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    error: u32,
) -> AppResult<GatePatch> {
    let site = facts
        .deny_site(error)
        .ok_or_else(|| AppError::Verify(format!("找不到唯一的拒绝路径（error=0x{error:X}）")))?;
    let original = read(pe, bytes, facts, site.branch_ip, site.branch_len)?;
    let bytes = if site.deny_is_fallthrough {
        // 让 branch 无条件跳到安全目标，拒绝块不再可达。
        if site.branch_len == 2 {
            let next = site.branch_ip + 2;
            let rel = site.target as i64 - next as i64;
            let rel = i8::try_from(rel)
                .map_err(|_| AppError::Verify("拒绝路径短跳位移超出 i8".into()))?;
            vec![0xEB, rel as u8]
        } else if site.branch_len == 6 {
            let next = site.branch_ip + 5;
            let rel = site.target as i64 - next as i64;
            let rel = i32::try_from(rel)
                .map_err(|_| AppError::Verify("拒绝路径近跳位移超出 i32".into()))?;
            let mut v = vec![0xE9];
            v.extend_from_slice(&rel.to_le_bytes());
            v.push(0x90);
            v
        } else {
            return Err(AppError::Verify(format!(
                "不支持的拒绝分支长度 {}",
                site.branch_len
            )));
        }
    } else {
        // 拒绝块是 branch 的目标：把 branch 变成 NOP，走 fallthrough（安全路径）。
        vec![0x90; site.branch_len]
    };
    let op = Op::Patch {
        rva: site.branch_ip,
        expect: original,
        bytes,
    };
    Ok(GatePatch {
        ops: vec![op],
        transformation: "neutralize-deny".into(),
    })
}

fn store_patch(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    site: StoreSite,
    value: u32,
) -> Option<Op> {
    let insn = facts.insns.get(site.index)?;
    if insn.mnemonic() != Mnemonic::Mov || site.width != 4 {
        return None;
    }
    let original = read(pe, bytes, facts, site.ip, insn.len()).ok()?;
    if insn.op1_kind() == OpKind::Immediate32 {
        // mov dword [base], imm32（C7 /0 + ModRM [+ SIB] [+ disp]）
        if original.len() < 6 || original[0] != 0xC7 {
            return None;
        }
        let modrm = original[1];
        let mod_bits = modrm >> 6;
        let rm = modrm & 0x7;
        let sib = (mod_bits != 3 && rm == 0x4) as usize;
        let disp = match mod_bits {
            0 if rm == 0x5 => 4,
            1 => 1,
            2 => 4,
            _ => 0,
        };
        let imm_at = 2 + sib + disp;
        if imm_at + 4 != original.len() {
            return None;
        }
        let mut patched = original.clone();
        patched[imm_at..imm_at + 4].copy_from_slice(&value.to_le_bytes());
        return Some(Op::Patch {
            rva: site.ip,
            expect: original,
            bytes: patched,
        });
    }
    if insn.op1_kind() == OpKind::Register {
        let src = insn.op1_register();
        let src32 = analyze::reg8_to_reg32(src)?;
        let producer = facts.last_write_before(src32, site.ip)?;
        return producer_patch(pe, bytes, facts, producer, value as u64);
    }
    None
}

fn producer_patch(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    producer: ProducerSite,
    value: u64,
) -> Option<Op> {
    let original = read(pe, bytes, facts, producer.ip, producer.len).ok()?;
    let bytes = match producer.kind {
        ProducerKind::SetNe(reg8) => setcc_bytes(reg8, value)?,
        ProducerKind::MovImm(reg32, _) => mov_imm_bytes(reg32, value)?,
        ProducerKind::XorSelf(_) if value == 0 => return None,
        ProducerKind::MovReg(dst, src) => {
            let src32 = analyze::reg8_to_reg32(src)?;
            let next = facts.last_write_before(src32, producer.ip)?;
            let _ = dst;
            return producer_patch(pe, bytes, facts, next, value);
        }
        _ => return None,
    };
    if bytes.len() != producer.len {
        return None;
    }
    Some(Op::Patch {
        rva: producer.ip,
        expect: original,
        bytes,
    })
}

fn setcc_bytes(reg8: Register, value: u64) -> Option<Vec<u8>> {
    let reg32 = analyze::reg8_to_reg32(reg8)?;
    if value == 0 {
        let opcode = match reg32 {
            Register::EAX => 0xC0,
            Register::ECX => 0xC9,
            Register::EDX => 0xD2,
            Register::EBX => 0xDB,
            Register::ESI => 0xF6,
            Register::EDI => 0xFF,
            _ => return None,
        };
        Some(vec![0x31, opcode, 0x90])
    } else if value == 1 {
        let opcode = match reg8 {
            Register::AL => 0xB0,
            Register::CL => 0xB1,
            Register::DL => 0xB2,
            Register::BL => 0xB3,
            Register::AH => 0xB4,
            Register::CH => 0xB5,
            Register::DH => 0xB6,
            Register::BH => 0xB7,
            _ => return None,
        };
        Some(vec![opcode, 0x01, 0x90])
    } else {
        None
    }
}

fn mov_imm_bytes(reg32: Register, value: u64) -> Option<Vec<u8>> {
    if value > u32::MAX as u64 {
        return None;
    }
    let opcode = match reg32 {
        Register::EAX => 0xB8,
        Register::ECX => 0xB9,
        Register::EDX => 0xBA,
        Register::EBX => 0xBB,
        Register::ESP => 0xBC,
        Register::EBP => 0xBD,
        Register::ESI => 0xBE,
        Register::EDI => 0xBF,
        _ => return None,
    };
    let mut out = vec![opcode];
    out.extend_from_slice(&(value as u32).to_le_bytes());
    Some(out)
}

fn entry_op(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    rva: u32,
    stub: Vec<u8>,
) -> AppResult<Op> {
    if rva != facts.begin {
        return Err(AppError::Verify("入口 stub 必须覆盖函数起点".into()));
    }
    if stub.len() > (facts.end - facts.begin) as usize {
        return Err(AppError::Verify("入口 stub 超过函数范围".into()));
    }
    let original = read(pe, bytes, facts, rva, stub.len())?;
    if pe.reloc_covers(rva, stub.len()) {
        return Err(AppError::Verify("入口 stub 与重定位重叠".into()));
    }
    Ok(Op::Patch {
        rva,
        expect: original,
        bytes: stub,
    })
}

fn read(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    rva: u32,
    len: usize,
) -> AppResult<Vec<u8>> {
    if rva < facts.begin || rva as u64 + len as u64 > facts.end as u64 {
        return Err(AppError::Verify(format!(
            "0x{rva:X}+{len} 超出函数范围 0x{:X}..0x{:X}",
            facts.begin, facts.end
        )));
    }
    pe.read_at(bytes, rva, len)
        .map(|s| s.to_vec())
        .ok_or_else(|| AppError::Verify(format!("读不到 0x{rva:X}+{len} 的字节")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::GATES;
    use std::path::Path;

    const REFERENCE_SHA: &str = "78a3819896bd4a43d696e41a7e7610213e2b4e686d27d5b092869dbcb36910c7";

    fn reference() -> Option<(Vec<u8>, Parsed)> {
        let bytes = std::fs::read(Path::new(r"C:\Windows\System32\termsrv.dll")).ok()?;
        if crate::host::sha256_hex(&bytes)? != REFERENCE_SHA {
            return None;
        }
        let pe = Parsed::parse(&bytes).ok()?;
        Some((bytes, pe))
    }

    fn synth(gate: &str, probe: u32) -> Option<GatePatch> {
        let (bytes, pe) = reference()?;
        let spec = GATES.iter().find(|g| g.id == gate)?;
        let (begin, end) = pe.function_range(probe)?;
        let unwind = pe.unwind_info(&bytes, begin)?;
        let facts = analyze::decode(&pe, &bytes, begin, end, unwind.first_code_offset).ok()?;
        synthesize(&pe, &bytes, &facts, spec.effect).ok()
    }

    fn fake_pe(len: usize) -> Parsed {
        Parsed {
            machine: 0x8664,
            timestamp: 0,
            checksum: 0,
            size_of_image: 0x2000,
            image_base: 0x1_8000_0000,
            sections: vec![crate::pe::Section {
                name: ".text".into(),
                va: 0x1000,
                vsize: len as u32,
                raw: 0,
                rawsize: len as u32,
                characteristics: 0x6000_0020,
            }],
            relocs: Vec::new(),
            debug: None,
            functions: Vec::new(),
            unwind: Vec::new(),
        }
    }

    #[test]
    fn synthesizes_without_any_reference_build_offsets() {
        // mov eax,0; ret
        let code = [0xB8, 0, 0, 0, 0, 0xC3];
        let pe = fake_pe(code.len());
        let facts = analyze::decode(&pe, &code, 0x1000, 0x1006, 0).unwrap();
        let patch = synthesize(&pe, &code, &facts, Effect::ReturnConst { value: 1 }).unwrap();
        assert_eq!(patch.transformation, "return-const");
        assert_eq!(patch.ops[0].rva(), 0x1000);
        assert_eq!(patch.ops[0].target(), vec![0xB8, 1, 0, 0, 0]);

        // mov dword [rcx],0; ret
        let code = [0xC7, 0x01, 0, 0, 0, 0, 0xC3];
        let pe = fake_pe(code.len());
        let facts = analyze::decode(&pe, &code, 0x1000, 0x1007, 0).unwrap();
        let patch = synthesize(
            &pe,
            &code,
            &facts,
            Effect::WriteOut {
                arg: Arg::Rcx,
                width: 4,
                value: 7,
                preserve_null_check: false,
            },
        )
        .unwrap();
        assert_eq!(patch.transformation, "write-out");
        assert_eq!(patch.ops[0].rva(), 0x1000);
        assert_eq!(patch.ops[0].target(), vec![0xC7, 0x01, 7, 0, 0, 0]);
    }

    #[test]
    fn reference_build_gate_patches_are_stable() {
        let Some(single) = synth("single_user", 0xAC5A9) else {
            return;
        };
        assert_eq!(single.transformation, "write-out");
        assert_eq!(
            single.ops.iter().map(Op::rva).collect::<Vec<_>>(),
            vec![0xAC5A9, 0xAC772]
        );

        let Some(console) = synth("console_policy", 0xCD6F6) else {
            return;
        };
        assert_eq!(console.transformation, "return-const");
        assert_eq!(
            console.ops.iter().map(Op::rva).collect::<Vec<_>>(),
            vec![0xCD6F6]
        );

        let Some(max) = synth("max_sessions", 0xB9D18) else {
            return;
        };
        assert_eq!(max.transformation, "entry-stub");
        assert_eq!(
            max.ops.iter().map(Op::rva).collect::<Vec<_>>(),
            vec![0xB9D18]
        );

        let Some(def) = synth("def_policy", 0xA9787) else {
            return;
        };
        assert_eq!(def.transformation, "neutralize-deny");
        assert_eq!(
            def.ops.iter().map(Op::rva).collect::<Vec<_>>(),
            vec![0xA9787]
        );
    }
}
