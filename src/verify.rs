//! 独立验证器：补丁必须满足“范围/前置字节/指令边界/CFG/效果”后置条件。

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};

use crate::analyze::{self, FunctionFacts};
use crate::errors::{AppError, AppResult};
use crate::gates::{Arg, Effect};
use crate::pe::Parsed;
use crate::plan::Op;

pub fn verify(
    pe: &Parsed,
    bytes: &[u8],
    facts: &FunctionFacts,
    effect: Effect,
    op: &Op,
    transformation: &str,
) -> AppResult<()> {
    let rva = op.rva();
    let len = op.byte_len();
    if rva < facts.begin || rva as u64 + len as u64 > facts.end as u64 {
        return Err(AppError::Verify(format!(
            "补丁 0x{rva:X}+{len} 超出函数范围 0x{:X}..0x{:X}",
            facts.begin, facts.end
        )));
    }
    if !pe.in_text(rva, len) {
        return Err(AppError::Verify(format!("补丁 0x{rva:X}+{len} 不在 .text")));
    }
    if pe.reloc_covers(rva, len) {
        return Err(AppError::Verify(format!(
            "补丁 0x{rva:X}+{len} 与重定位重叠"
        )));
    }
    let expect = op
        .expect()
        .ok_or_else(|| AppError::Verify("补丁缺少 expect".into()))?;
    let actual = pe
        .read_at(bytes, rva, len)
        .ok_or_else(|| AppError::Verify(format!("读不到 0x{rva:X}+{len}")))?;
    if actual != expect.as_slice() {
        return Err(AppError::Verify(format!(
            "前置字节不符：0x{rva:X} 期望 {}，实际 {}",
            hex(&expect),
            hex(actual)
        )));
    }
    let target = op.target();
    if target.len() != len || target == expect {
        return Err(AppError::Verify("补丁前后字节无效".into()));
    }
    decode_exact(&target, rva)?;

    // 除入口外，任何分支/call 都不允许跳进补丁区间的内部。
    for insn in &facts.insns {
        if !is_branch_or_call(insn) {
            continue;
        }
        let t = insn.near_branch64() as u32;
        if t > rva && t < rva + len as u32 {
            return Err(AppError::Verify(format!(
                "0x{:X} 的分支目标 0x{t:X} 落在补丁区间内部",
                insn.ip()
            )));
        }
        let next = (insn.ip() + insn.len() as u64) as u32;
        if next > rva && next < rva + len as u32 {
            return Err(AppError::Verify(format!(
                "0x{:X} 的 fallthrough 0x{next:X} 落在补丁区间内部",
                insn.ip()
            )));
        }
    }

    match (effect, transformation) {
        (Effect::ReturnConst { .. }, "entry-stub") => {
            if rva != facts.begin {
                return Err(AppError::Verify(
                    "return-const entry stub 不在函数起点".into(),
                ));
            }
            if target.len() < 6 || target[0] != 0xB8 || target[5] != 0xC3 {
                return Err(AppError::Verify(
                    "return-const stub 必须是 mov eax,imm32; ret".into(),
                ));
            }
        }
        (Effect::WriteOut { arg, .. }, "entry-stub") => {
            if rva != facts.begin {
                return Err(AppError::Verify("write-out entry stub 不在函数起点".into()));
            }
            let write_offset = stub_write_offset(&target, arg)?;
            if facts.first_unwind_code != u8::MAX && write_offset >= facts.first_unwind_code {
                return Err(AppError::Verify(format!(
                    "入口 stub 的写内存指令 offset {write_offset} 不在首条 unwind code {} 之前",
                    facts.first_unwind_code
                )));
            }
        }
        (Effect::NeutralizeDeny { error }, "neutralize-deny") => {
            verify_deny(facts, op, &target, error, rva)?;
        }
        (Effect::ReturnConst { .. }, "return-const") | (Effect::WriteOut { .. }, "write-out") => {}
        _ => {
            return Err(AppError::Verify(format!(
                "效果与变换不匹配：{effect:?} / {transformation}"
            )));
        }
    }
    Ok(())
}

fn verify_deny(
    facts: &FunctionFacts,
    _op: &Op,
    target: &[u8],
    error: u32,
    rva: u32,
) -> AppResult<()> {
    let site = facts
        .deny_site(error)
        .ok_or_else(|| AppError::Verify("拒绝路径不再唯一".into()))?;
    if site.branch_ip != rva {
        return Err(AppError::Verify(format!(
            "拒绝分支 0x{:X} 与补丁 0x{rva:X} 不一致",
            site.branch_ip
        )));
    }
    let first = decode_one(target, rva)?;
    if site.deny_is_fallthrough {
        if first.mnemonic() != Mnemonic::Jmp || first.near_branch64() as u32 != site.target {
            return Err(AppError::Verify(
                "拒绝块是 fallthrough 时，补丁必须无条件跳到安全目标".into(),
            ));
        }
    } else {
        if !target.iter().all(|b| *b == 0x90) {
            return Err(AppError::Verify(
                "拒绝块是 branch 目标时，补丁必须是等长 NOP".into(),
            ));
        }
        if (rva + target.len() as u32) != site.target {
            return Err(AppError::Verify(
                "NOP 后的 fallthrough 必须等于安全目标".into(),
            ));
        }
    }

    // 拒绝块不能从任何其它地方进入。
    for insn in &facts.insns {
        if (insn.ip() as u32) == site.branch_ip {
            continue;
        }
        if is_branch_or_call(insn) && insn.near_branch64() as u32 == site.block_start {
            return Err(AppError::Verify(format!(
                "0x{:X} 仍跳入拒绝块 0x{:X}",
                insn.ip(),
                site.block_start
            )));
        }
        if analyze::is_jcc(insn) {
            let fall = (insn.ip() + insn.len() as u64) as u32;
            if fall == site.block_start {
                return Err(AppError::Verify(format!(
                    "0x{:X} 仍 fallthrough 进入拒绝块 0x{:X}",
                    insn.ip(),
                    site.block_start
                )));
            }
        }
    }
    Ok(())
}

fn stub_write_offset(target: &[u8], arg: Arg) -> AppResult<u8> {
    // test rdx,rdx; jz rel8; mov dword [rdx],imm32
    if arg == Arg::Rdx && target.len() >= 6 && target[0..3] == [0x48, 0x85, 0xD2] {
        if target[3] != 0x74 || target[5] != 0xC7 || target[6] != 0x02 {
            return Err(AppError::Verify("rdx 空指针 stub 编码不符".into()));
        }
        return Ok(5);
    }
    let modrm = match arg {
        Arg::Rcx => 0x01,
        Arg::Rdx => 0x02,
    };
    if target.len() >= 6 && target[0] == 0xC7 && target[1] == modrm {
        return Ok(0);
    }
    Err(AppError::Verify("write-out stub 编码不符".into()))
}

fn decode_exact(bytes: &[u8], rva: u32) -> AppResult<()> {
    let mut decoder = Decoder::with_ip(64, bytes, rva as u64, DecoderOptions::NONE);
    let mut total = 0usize;
    while decoder.can_decode() {
        let insn = decoder.decode();
        if insn.is_invalid() {
            return Err(AppError::Verify(format!(
                "补丁在 0x{:X} 处无法解码",
                insn.ip()
            )));
        }
        if insn.ip() + insn.len() as u64 > rva as u64 + bytes.len() as u64 {
            return Err(AppError::Verify("补丁指令跨出补丁区间".into()));
        }
        total += insn.len();
    }
    if total != bytes.len() {
        return Err(AppError::Verify(format!(
            "补丁未在指令边界结束（解码 {total}/{} 字节）",
            bytes.len()
        )));
    }
    Ok(())
}

fn decode_one(bytes: &[u8], rva: u32) -> AppResult<Instruction> {
    let mut decoder = Decoder::with_ip(64, bytes, rva as u64, DecoderOptions::NONE);
    let insn = decoder.decode();
    if insn.is_invalid() {
        return Err(AppError::Verify("补丁首指令无法解码".into()));
    }
    Ok(insn)
}

fn is_branch_or_call(insn: &Instruction) -> bool {
    analyze::is_jcc(insn) || matches!(insn.mnemonic(), Mnemonic::Jmp | Mnemonic::Call)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02X}"));
    }
    out
}
