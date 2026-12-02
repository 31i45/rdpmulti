//! 开发期反汇编：打印某个 RVA 起的若干条指令，用于人工核对补丁点语义。

use std::process::ExitCode;

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, NasmFormatter, OpKind};
use rdpmulti::pe::Parsed;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(first) = args.next() else {
        eprintln!("用法：disas <rva-hex> [count] | disas calls <rva-hex>");
        return ExitCode::from(1);
    };

    let path = r"C:\Windows\System32\termsrv.dll";
    let Ok(bytes) = std::fs::read(path) else {
        eprintln!("读不到 {path}");
        return ExitCode::from(2);
    };
    let Ok(pe) = Parsed::parse(&bytes) else {
        eprintln!("PE 解析失败");
        return ExitCode::from(2);
    };
    let Some(text) = pe.section(".text") else {
        return ExitCode::from(2);
    };

    if first == "findstr" || first == "str" {
        let arg = args.next().unwrap_or_default();
        if first == "findstr" {
            if arg.is_empty() {
                eprintln!("用法：disas findstr <文本>");
                return ExitCode::from(1);
            }
            let needle: Vec<u8> = arg.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let mut hits = 0;
            let mut i = 0usize;
            while i + needle.len() <= bytes.len() {
                if bytes[i..].starts_with(&needle) {
                    if let Some(rva) = pe.rva_of_offset(i as u32) {
                        println!("{:08X}", rva);
                        hits += 1;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if hits == 0 {
                eprintln!("没有命中");
            }
            return ExitCode::SUCCESS;
        }

        let Ok(rva) = u32::from_str_radix(arg.trim_start_matches("0x"), 16) else {
            eprintln!("用法：disas str <rva-hex>");
            return ExitCode::from(1);
        };
        let Some(off) = pe.offset_of(rva) else {
            eprintln!("RVA 不在任何节内");
            return ExitCode::from(2);
        };
        let mut units = Vec::new();
        let mut p = off;
        while p + 1 < bytes.len() && units.len() < 256 {
            let u = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
            if u == 0 {
                break;
            }
            units.push(u);
            p += 2;
        }
        println!("{}", String::from_utf16_lossy(&units));
        return ExitCode::SUCCESS;
    }

    if first == "leas" {
        let Some(arg) = args.next() else {
            eprintln!("用法：disas leas <rva-hex>");
            return ExitCode::from(1);
        };
        let Ok(rva) = u32::from_str_radix(arg.trim_start_matches("0x"), 16) else {
            eprintln!("非法 RVA");
            return ExitCode::from(1);
        };
        for site in rdpmulti::disasm::find_lea_refs(&pe, &bytes, rva) {
            let func = pe
                .function_at(site)
                .map(|(b, e)| format!("{b:08X}..{e:08X}"))
                .unwrap_or_else(|| "no-pdata".into());
            println!("{:08X}  func {func}", site);
        }
        return ExitCode::SUCCESS;
    }

    if first == "fnstrs" {
        let Some(arg) = args.next() else {
            eprintln!("用法：disas fnstrs <rva-hex>");
            return ExitCode::from(1);
        };
        let Ok(rva) = u32::from_str_radix(arg.trim_start_matches("0x"), 16) else {
            eprintln!("非法 RVA");
            return ExitCode::from(1);
        };
        let Some((begin, end)) = pe.function_at(rva) else {
            eprintln!("RVA 不在 .pdata 函数表内");
            return ExitCode::from(2);
        };
        let Some(off) = pe.offset_of(begin) else {
            return ExitCode::from(2);
        };
        let code = &bytes[off..off + (end - begin) as usize];
        let mut decoder = Decoder::with_ip(64, code, begin as u64, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut seen = std::collections::BTreeSet::new();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                continue;
            }
            if insn.mnemonic() == iced_x86::Mnemonic::Lea
                && insn.memory_base() == iced_x86::Register::RIP
            {
                let target = insn.ip_rel_memory_address() as u32;
                let Some(o) = pe.offset_of(target) else {
                    continue;
                };
                let mut units = Vec::new();
                let mut p = o;
                while p + 1 < bytes.len() && units.len() < 128 {
                    let u = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                    p += 2;
                }
                let s = String::from_utf16_lossy(&units);
                if !s.is_empty() && !s.chars().any(|c| c.is_control()) && seen.insert(s.clone()) {
                    println!("{:08X}  {s}", target);
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    if first == "refs" {
        let Some(arg) = args.next() else {
            eprintln!("用法：disas refs <rva-hex>");
            return ExitCode::from(1);
        };
        let Ok(target) = u32::from_str_radix(arg.trim_start_matches("0x"), 16) else {
            eprintln!("非法 RVA");
            return ExitCode::from(1);
        };
        let code = &bytes[text.raw as usize..text.raw as usize + text.rawsize as usize];
        let mut decoder = Decoder::with_ip(64, code, text.va as u64, DecoderOptions::NONE);
        let mut formatter = NasmFormatter::new();
        let mut insn = Instruction::default();
        let mut buf = String::new();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                continue;
            }
            if insn.memory_base() == iced_x86::Register::RIP
                && insn.ip_rel_memory_address() as u32 == target
            {
                buf.clear();
                formatter.format(&insn, &mut buf);
                println!("{:08X}  {buf}", insn.ip() as u32);
            }
        }
        return ExitCode::SUCCESS;
    }

    if first == "raw" {
        let Some(arg) = args.next() else {
            eprintln!("用法：disas raw <rva-hex> [len]");
            return ExitCode::from(1);
        };
        let Ok(rva) = u32::from_str_radix(arg.trim_start_matches("0x"), 16) else {
            eprintln!("非法 RVA");
            return ExitCode::from(1);
        };
        let len: usize = args.next().and_then(|v| v.parse().ok()).unwrap_or(64);
        let Some(off) = pe.offset_of(rva) else {
            eprintln!("RVA 不在任何节内");
            return ExitCode::from(2);
        };
        let end = (off + len).min(bytes.len());
        let slice = &bytes[off..end];
        println!(
            "{}",
            slice
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        println!(
            "{}",
            slice
                .iter()
                .map(|&b| if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                })
                .collect::<String>()
        );
        return ExitCode::SUCCESS;
    }

    if first == "search" {
        let Some(arg) = args.next() else {
            eprintln!("用法：disas search <hexbytes>");
            return ExitCode::from(1);
        };
        let hex: String = arg.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let mut needle = Vec::new();
        let mut i = 0;
        while i + 1 < hex.len() {
            needle.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0));
            i += 2;
        }
        if needle.is_empty() {
            eprintln!("空字节串");
            return ExitCode::from(1);
        }
        let raw = text.raw as usize;
        let end = raw + text.rawsize as usize;
        let mut hits = 0;
        let mut p = raw;
        while p + needle.len() <= end {
            if bytes[p..].starts_with(&needle) {
                println!("{:08X}", text.va + (p - raw) as u32);
                hits += 1;
            }
            p += 1;
        }
        if hits == 0 {
            eprintln!("没有命中");
        }
        return ExitCode::SUCCESS;
    }

    if first == "disp" {
        let Some(arg) = args.next() else {
            eprintln!("用法：disas disp <disp-hex>");
            return ExitCode::from(1);
        };
        let Ok(disp) = u64::from_str_radix(arg.trim_start_matches("0x"), 16) else {
            eprintln!("非法位移");
            return ExitCode::from(1);
        };
        let code = &bytes[text.raw as usize..text.raw as usize + text.rawsize as usize];
        let mut decoder = Decoder::with_ip(64, code, text.va as u64, DecoderOptions::NONE);
        let mut formatter = NasmFormatter::new();
        let mut insn = Instruction::default();
        let mut buf = String::new();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                continue;
            }
            let hit = if insn.memory_base() == iced_x86::Register::RIP {
                insn.ip_rel_memory_address() == disp
            } else {
                insn.memory_displacement64() == disp
            };
            if hit {
                buf.clear();
                formatter.format(&insn, &mut buf);
                println!("{:08X}  {buf}", insn.ip() as u32);
            }
        }
        return ExitCode::SUCCESS;
    }

    if first == "calls" {
        let Some(target_text) = args.next() else {
            eprintln!("用法：disas calls <rva-hex>");
            return ExitCode::from(1);
        };
        let Ok(target) = u32::from_str_radix(target_text.trim_start_matches("0x"), 16) else {
            eprintln!("非法 RVA");
            return ExitCode::from(1);
        };
        let code = &bytes[text.raw as usize..text.raw as usize + text.rawsize as usize];
        let mut decoder = Decoder::with_ip(64, code, text.va as u64, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                continue;
            }
            if insn.mnemonic() == iced_x86::Mnemonic::Call
                && matches!(
                    insn.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                )
                && insn.near_branch_target() as u32 == target
            {
                println!("call site {:08X}", insn.ip() as u32);
            }
        }
        return ExitCode::SUCCESS;
    }

    let Ok(rva_base) = u32::from_str_radix(first.trim_start_matches("0x"), 16) else {
        eprintln!("非法 RVA");
        return ExitCode::from(1);
    };
    let count: usize = args.next().and_then(|v| v.parse().ok()).unwrap_or(40);

    let Some(off) = pe.offset_of(rva_base) else {
        eprintln!("RVA 不在任何节内");
        return ExitCode::from(2);
    };
    let start_in_text = (rva_base - text.va) as usize;
    let avail = (text.rawsize as usize).saturating_sub(start_in_text);
    let code = &bytes[off..off + avail];

    let mut decoder = Decoder::with_ip(64, code, rva_base as u64, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    let mut insn = Instruction::default();
    let mut buf = String::new();
    for _ in 0..count {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut insn);
        buf.clear();
        formatter.format(&insn, &mut buf);
        println!(
            "{:08X}  {:<40} {}",
            insn.ip() as u32,
            buf,
            if insn.is_invalid() { "<invalid>" } else { "" }
        );
        if insn.mnemonic() == iced_x86::Mnemonic::Ret
            && (insn.ip() as u32) > rva_base
            && insn.len() == 1
        {
            break;
        }
    }
    ExitCode::SUCCESS
}
