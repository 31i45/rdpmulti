//! 函数内分析：线性解码 + 基本块/CFG + 值生产者/输出 store/拒绝块识别。
//!
//! 这里不做完整定理证明；只产出足够让 synth 做出可验证决策的事实。

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Decoder, DecoderOptions, Instruction, MemorySize, Mnemonic, OpKind, Register};

use crate::errors::{AppError, AppResult};
use crate::gates::{Arg, Effect};
use crate::pe::Parsed;

#[derive(Debug, Clone)]
pub struct FunctionFacts {
    pub begin: u32,
    pub end: u32,
    pub first_unwind_code: u8,
    pub insns: Vec<Instruction>,
    pub index: BTreeMap<u32, usize>,
    pub blocks: Vec<Block>,
    pub block_of_ip: BTreeMap<u32, usize>,
    pub cfg_sha256: String,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub start: u32,
    pub end: u32,
    pub first: usize,
    pub last: usize,
    pub succs: Vec<usize>,
    pub ret: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreSite {
    pub ip: u32,
    pub index: usize,
    pub width: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProducerSite {
    pub ip: u32,
    pub index: usize,
    pub len: usize,
    pub kind: ProducerKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProducerKind {
    /// `setne/setnz reg8`
    SetNe(Register),
    /// `mov reg, imm`
    MovImm(Register, u64),
    /// `xor reg, reg`
    XorSelf(Register),
    /// `mov dst, src`
    MovReg(Register, Register),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DenySite {
    pub block_start: u32,
    pub branch_ip: u32,
    pub branch_index: usize,
    pub branch_len: usize,
    pub target: u32,
    pub deny_is_fallthrough: bool,
}

impl FunctionFacts {
    pub fn insn_at(&self, ip: u32) -> Option<&Instruction> {
        self.index.get(&ip).map(|i| &self.insns[*i])
    }

    pub fn last_write_before(&self, reg32: Register, before_ip: u32) -> Option<ProducerSite> {
        let before = *self.index.get(&before_ip)?;
        for i in (0..before).rev() {
            let insn = &self.insns[i];
            if writes_reg32(insn, reg32) {
                return producer_of(insn, i);
            }
        }
        None
    }

    /// 输出参数可能的寄存器别名：`mov rsi, rcx`、`mov r12, rdx` 等。
    pub fn arg_aliases(&self, arg: Arg) -> BTreeSet<Register> {
        let mut aliases = BTreeSet::new();
        aliases.insert(match arg {
            Arg::Rcx => Register::RCX,
            Arg::Rdx => Register::RDX,
        });
        for insn in &self.insns {
            if insn.mnemonic() != Mnemonic::Mov
                || insn.op_count() < 2
                || insn.op0_kind() != OpKind::Register
                || insn.op1_kind() != OpKind::Register
            {
                continue;
            }
            let dst = insn.op0_register();
            let src = insn.op1_register();
            if aliases.contains(&src) {
                aliases.insert(dst);
            }
        }
        aliases
    }

    pub fn output_stores(&self, arg: Arg) -> Vec<StoreSite> {
        let aliases = self.arg_aliases(arg);
        let mut out = Vec::new();
        for (i, insn) in self.insns.iter().enumerate() {
            if insn.mnemonic() != Mnemonic::Mov || insn.op0_kind() != OpKind::Memory {
                continue;
            }
            if !aliases.contains(&insn.memory_base()) {
                continue;
            }
            let width = mem_width(insn.memory_size());
            if width == 0 {
                continue;
            }
            out.push(StoreSite {
                ip: insn.ip() as u32,
                index: i,
                width,
            });
        }
        out
    }

    pub fn deny_site(&self, error: u32) -> Option<DenySite> {
        let (error_idx, _) = self
            .insns
            .iter()
            .enumerate()
            .find(|(_, insn)| insn_has_imm32(insn, error))?;
        let error_ip = self.insns[error_idx].ip() as u32;
        let block = *self.block_of_ip.get(&error_ip)?;
        let block_start = self.blocks[block].start;
        let mut candidate = None;
        for (i, insn) in self.insns.iter().enumerate() {
            if !is_jcc(insn) {
                continue;
            }
            let fallthrough = (insn.ip() + insn.len() as u64) as u32;
            let target = insn.near_branch64() as u32;
            if fallthrough == block_start {
                if candidate.is_some() {
                    return None;
                }
                candidate = Some(DenySite {
                    block_start,
                    branch_ip: insn.ip() as u32,
                    branch_index: i,
                    branch_len: insn.len(),
                    target,
                    deny_is_fallthrough: true,
                });
            } else if target == block_start {
                if candidate.is_some() {
                    return None;
                }
                candidate = Some(DenySite {
                    block_start,
                    branch_ip: insn.ip() as u32,
                    branch_index: i,
                    branch_len: insn.len(),
                    target: fallthrough,
                    deny_is_fallthrough: false,
                });
            }
        }
        candidate
    }

    pub fn ret_producers(&self) -> Vec<(u32, ProducerSite)> {
        let mut out = Vec::new();
        for insn in &self.insns {
            if insn.mnemonic() != Mnemonic::Ret {
                continue;
            }
            let ret_ip = insn.ip() as u32;
            if let Some(p) = self.last_write_before(Register::EAX, ret_ip) {
                out.push((ret_ip, p));
            }
        }
        out
    }
}

pub fn decode(
    pe: &Parsed,
    bytes: &[u8],
    begin: u32,
    end: u32,
    first_unwind_code: u8,
) -> AppResult<FunctionFacts> {
    if end <= begin {
        return Err(AppError::Verify(format!(
            "函数范围非法：0x{begin:X}..0x{end:X}"
        )));
    }
    let code = pe
        .read_at(bytes, begin, (end - begin) as usize)
        .ok_or_else(|| AppError::Verify(format!("读不到函数 0x{begin:X}..0x{end:X} 的字节")))?;
    let mut decoder = Decoder::with_ip(64, code, begin as u64, DecoderOptions::NONE);
    let mut insns = Vec::new();
    while decoder.can_decode() {
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            return Err(AppError::Verify(format!(
                "0x{:X} 处指令无法解码，拒绝分析",
                insn.ip()
            )));
        }
        let ip = insn.ip();
        let next = ip + insn.len() as u64;
        if ip >= end as u64 {
            break;
        }
        if next > end as u64 {
            return Err(AppError::Verify(format!(
                "0x{:X} 处指令跨出函数末尾 0x{end:X}",
                ip
            )));
        }
        insns.push(insn);
    }
    if insns.is_empty() {
        return Err(AppError::Verify("函数没有可解码指令".into()));
    }

    let mut index = BTreeMap::new();
    for (i, insn) in insns.iter().enumerate() {
        index.insert(insn.ip() as u32, i);
    }

    let mut leaders: BTreeSet<u32> = BTreeSet::new();
    leaders.insert(begin);
    for insn in &insns {
        if is_jcc(insn) || insn.mnemonic() == Mnemonic::Jmp {
            let target = insn.near_branch64() as u32;
            if target > begin && target < end {
                leaders.insert(target);
            }
            let next = (insn.ip() + insn.len() as u64) as u32;
            if next < end {
                leaders.insert(next);
            }
        } else if insn.mnemonic() == Mnemonic::Ret {
            let next = (insn.ip() + insn.len() as u64) as u32;
            if next < end {
                leaders.insert(next);
            }
        }
    }

    let mut starts: Vec<u32> = leaders.into_iter().collect();
    starts.sort_unstable();
    let mut blocks = Vec::with_capacity(starts.len());
    let mut block_of_ip = BTreeMap::new();
    for (b, start) in starts.iter().enumerate() {
        let Some(first) = index.get(start).copied() else {
            continue;
        };
        let next_start = starts.get(b + 1).copied().unwrap_or(end);
        let mut last = first;
        while last + 1 < insns.len() && (insns[last + 1].ip() as u32) < next_start {
            last += 1;
        }
        let block_end = (insns[last].ip() + insns[last].len() as u64) as u32;
        let ret = insns[last].mnemonic() == Mnemonic::Ret;
        for insn in &insns[first..=last] {
            block_of_ip.insert(insn.ip() as u32, b);
        }
        blocks.push(Block {
            start: *start,
            end: block_end,
            first,
            last,
            succs: Vec::new(),
            ret,
        });
    }

    // 第二遍：用 block_of_ip 填后继。
    for block in &mut blocks {
        let insn = &insns[block.last];
        let next_ip = (insn.ip() + insn.len() as u64) as u32;
        if insn.mnemonic() == Mnemonic::Ret {
            continue;
        }
        if insn.mnemonic() == Mnemonic::Jmp {
            if let Some(t) = block_of_ip.get(&(insn.near_branch64() as u32)) {
                block.succs.push(*t);
            }
            continue;
        }
        if is_jcc(insn) {
            if let Some(t) = block_of_ip.get(&(insn.near_branch64() as u32)) {
                block.succs.push(*t);
            }
            if let Some(t) = block_of_ip.get(&next_ip) {
                block.succs.push(*t);
            }
            continue;
        }
        if let Some(t) = block_of_ip.get(&next_ip) {
            block.succs.push(*t);
        }
    }

    let mut canonical = String::new();
    for insn in &insns {
        canonical.push_str(&format!(
            "{:X}:{}:{:?}\n",
            insn.ip(),
            insn.len(),
            insn.mnemonic()
        ));
    }
    let cfg_sha256 = crate::host::sha256_hex(canonical.as_bytes())
        .ok_or_else(|| AppError::Verify("SHA-256 计算失败".into()))?;

    Ok(FunctionFacts {
        begin,
        end,
        first_unwind_code,
        insns,
        index,
        blocks,
        block_of_ip,
        cfg_sha256,
    })
}

fn producer_of(insn: &Instruction, index: usize) -> Option<ProducerSite> {
    let len = insn.len();
    let ip = insn.ip() as u32;
    match insn.mnemonic() {
        Mnemonic::Setne if insn.op0_kind() == OpKind::Register => Some(ProducerSite {
            ip,
            index,
            len,
            kind: ProducerKind::SetNe(insn.op0_register()),
        }),
        Mnemonic::Mov if insn.op0_kind() == OpKind::Register => {
            let reg = insn.op0_register();
            if insn.op1_kind() == OpKind::Immediate32 {
                Some(ProducerSite {
                    ip,
                    index,
                    len,
                    kind: ProducerKind::MovImm(reg, insn.immediate32() as u64),
                })
            } else if insn.op1_kind() == OpKind::Register {
                Some(ProducerSite {
                    ip,
                    index,
                    len,
                    kind: ProducerKind::MovReg(reg, insn.op1_register()),
                })
            } else {
                None
            }
        }
        Mnemonic::Xor
            if insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Register
                && insn.op0_register() == insn.op1_register() =>
        {
            Some(ProducerSite {
                ip,
                index,
                len,
                kind: ProducerKind::XorSelf(insn.op0_register()),
            })
        }
        _ => None,
    }
}

fn writes_reg32(insn: &Instruction, reg32: Register) -> bool {
    if insn.mnemonic() == Mnemonic::Cmp || insn.mnemonic() == Mnemonic::Test {
        return false;
    }
    if insn.op_count() == 0 || insn.op0_kind() != OpKind::Register {
        return false;
    }
    same_reg_family(insn.op0_register(), reg32)
}

pub fn same_reg_family(reg: Register, reg32: Register) -> bool {
    match reg32 {
        Register::EAX => matches!(
            reg,
            Register::AL | Register::AH | Register::AX | Register::EAX | Register::RAX
        ),
        Register::EBX => matches!(
            reg,
            Register::BL | Register::BH | Register::BX | Register::EBX | Register::RBX
        ),
        Register::ECX => matches!(
            reg,
            Register::CL | Register::CH | Register::CX | Register::ECX | Register::RCX
        ),
        Register::EDX => matches!(
            reg,
            Register::DL | Register::DH | Register::DX | Register::EDX | Register::RDX
        ),
        Register::ESI => matches!(reg, Register::SI | Register::ESI | Register::RSI),
        Register::EDI => matches!(reg, Register::DI | Register::EDI | Register::RDI),
        _ => reg == reg32,
    }
}

pub fn reg8_to_reg32(reg: Register) -> Option<Register> {
    match reg {
        Register::AL | Register::AH | Register::AX | Register::EAX | Register::RAX => {
            Some(Register::EAX)
        }
        Register::BL | Register::BH | Register::BX | Register::EBX | Register::RBX => {
            Some(Register::EBX)
        }
        Register::CL | Register::CH | Register::CX | Register::ECX | Register::RCX => {
            Some(Register::ECX)
        }
        Register::DL | Register::DH | Register::DX | Register::EDX | Register::RDX => {
            Some(Register::EDX)
        }
        _ => None,
    }
}

pub fn is_jcc(insn: &Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        Mnemonic::Je
            | Mnemonic::Jne
            | Mnemonic::Ja
            | Mnemonic::Jae
            | Mnemonic::Jb
            | Mnemonic::Jbe
            | Mnemonic::Jg
            | Mnemonic::Jge
            | Mnemonic::Jl
            | Mnemonic::Jle
            | Mnemonic::Jo
            | Mnemonic::Jno
            | Mnemonic::Js
            | Mnemonic::Jns
            | Mnemonic::Jp
            | Mnemonic::Jnp
    )
}

fn mem_width(size: MemorySize) -> u8 {
    match size {
        MemorySize::UInt8 | MemorySize::Int8 => 1,
        MemorySize::UInt16 | MemorySize::Int16 => 2,
        MemorySize::UInt32 | MemorySize::Int32 | MemorySize::Float32 => 4,
        MemorySize::UInt64 | MemorySize::Int64 | MemorySize::Float64 => 8,
        _ => 0,
    }
}

fn insn_has_imm32(insn: &Instruction, value: u32) -> bool {
    for i in 0..insn.op_count() {
        if insn.op_kind(i) == OpKind::Immediate32 && insn.immediate32() == value {
            return true;
        }
    }
    false
}

pub fn effect_arg(effect: Effect) -> Option<Arg> {
    match effect {
        Effect::WriteOut { arg, .. } => Some(arg),
        _ => None,
    }
}
