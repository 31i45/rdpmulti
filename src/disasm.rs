//! 反汇编：只做两件事——判断函数入口是不是转发跳板，找出引用某个 RVA 的 LEA 站点。

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};

use crate::pe::Parsed;

pub enum Prologue {
    /// 真正的函数体：第一个指令不是跳转
    Real { first_len: usize },
    /// 转发跳板：直接跳到另一个 RVA
    Thunk { target: u32 },
    /// 无法解码或落在节外
    Invalid,
}

pub fn prologue(pe: &Parsed, bytes: &[u8], rva: u32) -> Prologue {
    let Some(code) = pe.read_at(bytes, rva, 16) else {
        return Prologue::Invalid;
    };
    let mut decoder = Decoder::with_ip(64, code, rva as u64, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return Prologue::Invalid;
    }
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    if insn.is_invalid() {
        return Prologue::Invalid;
    }
    if insn.mnemonic() == Mnemonic::Jmp {
        return Prologue::Thunk {
            target: insn.near_branch64() as u32,
        };
    }
    Prologue::Real {
        first_len: insn.len(),
    }
}

/// 沿转发跳板追到真正的函数体，最多 4 跳。
pub fn resolve_target(pe: &Parsed, bytes: &[u8], rva: u32) -> Option<u32> {
    let mut cur = rva;
    for _ in 0..4 {
        match prologue(pe, bytes, cur) {
            Prologue::Real { .. } => return Some(cur),
            Prologue::Thunk { target } if target != 0 => cur = target,
            _ => return None,
        }
    }
    None
}

/// 找出 .text 内所有 `lea reg, [rip+disp]` 且目标等于 target_rva 的指令 RVA。
pub fn find_lea_refs(pe: &Parsed, bytes: &[u8], target_rva: u32) -> Vec<u32> {
    let Some(text) = pe.section(".text") else {
        return Vec::new();
    };
    let Some(code) = bytes.get(text.raw as usize..text.raw as usize + text.rawsize as usize) else {
        return Vec::new();
    };
    let mut decoder = Decoder::with_ip(64, code, text.va as u64, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut out = Vec::new();
    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            continue;
        }
        if insn.mnemonic() == Mnemonic::Lea
            && insn.is_ip_rel_memory_operand()
            && insn.ip_rel_memory_address() == target_rva as u64
        {
            out.push(insn.ip() as u32);
        }
    }
    out
}

/// 在 .rdata / .data 中查找一个 UTF-16 字符串，返回其 RVA。
pub fn find_utf16(pe: &Parsed, bytes: &[u8], needle: &str) -> Vec<u32> {
    let encoded: Vec<u8> = needle
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let mut out = Vec::new();
    for sec in &pe.sections {
        if sec.name != ".rdata" && sec.name != ".data" {
            continue;
        }
        let start = sec.raw as usize;
        let end = start + sec.rawsize as usize;
        if end > bytes.len() || encoded.is_empty() {
            continue;
        }
        let hay = &bytes[start..end];
        if hay.len() < encoded.len() {
            continue;
        }
        for i in 0..=(hay.len() - encoded.len()) {
            if &hay[i..i + encoded.len()] == encoded.as_slice() {
                out.push(sec.va + i as u32);
            }
        }
    }
    out
}

/// 在 .rdata / .data 中查找一个以 NUL 结尾的 ASCII 字符串，返回其 RVA。
pub fn find_ascii(pe: &Parsed, bytes: &[u8], needle: &str) -> Vec<u32> {
    let mut encoded = needle.as_bytes().to_vec();
    encoded.push(0);
    find_ascii_bytes(pe, bytes, &encoded)
}

/// 前缀式 ASCII 查找（不要求以 NUL 结束），用于定位日志格式串这类长字面量。
pub fn find_ascii_prefix(pe: &Parsed, bytes: &[u8], needle: &str) -> Vec<u32> {
    find_ascii_bytes(pe, bytes, needle.as_bytes())
}

fn find_ascii_bytes(pe: &Parsed, bytes: &[u8], encoded: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    for sec in &pe.sections {
        if sec.name != ".rdata" && sec.name != ".data" {
            continue;
        }
        let start = sec.raw as usize;
        let end = start + sec.rawsize as usize;
        if end > bytes.len() || encoded.is_empty() {
            continue;
        }
        let hay = &bytes[start..end];
        if hay.len() < encoded.len() {
            continue;
        }
        for i in 0..=(hay.len() - encoded.len()) {
            if hay[i..i + encoded.len()] == *encoded {
                out.push(sec.va + i as u32);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 参考构建 10.0.26100.9949 的映像大小。其他版本的 termsrv.dll 直接跳过，
    /// 避免在 CI 或异机上把版本差异误报成回归。
    const REFERENCE_SIZE: usize = 1_327_104;

    fn reference_termsrv() -> Option<Vec<u8>> {
        let bytes = std::fs::read(r"C:\Windows\System32\termsrv.dll").ok()?;
        (bytes.len() == REFERENCE_SIZE).then_some(bytes)
    }

    #[test]
    fn finds_policy_string_in_real_module() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).unwrap();
        let hits = find_utf16(&pe, &bytes, "fSingleSessionPerUser");
        assert_eq!(hits, vec![0x1128A8]);
    }

    #[test]
    fn finds_lea_refs_to_policy_string() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).unwrap();
        let refs = find_lea_refs(&pe, &bytes, 0x1128A8);
        assert!(refs.len() >= 2, "LEA 引用过少: {refs:?}");
        assert!(refs.iter().all(|r| pe.in_text(*r, 4)));
    }

    #[test]
    fn prologue_of_real_function() {
        let Some(bytes) = reference_termsrv() else {
            return;
        };
        let pe = Parsed::parse(&bytes).unwrap();
        match prologue(&pe, &bytes, 0xB9D18) {
            Prologue::Real { .. } | Prologue::Thunk { .. } => {}
            Prologue::Invalid => panic!("CSLQuery::GetMaxSessions 入口无法解码"),
        }
    }
}
