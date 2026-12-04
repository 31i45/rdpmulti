//! plan.json 契约（schema 1）。apply 只认这个文件，不认符号、不认反汇编。

use std::path::Path;

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::errors::{AppError, AppResult};
use crate::host::HostProfile;
use crate::pe::Parsed;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdbRef {
    pub name: String,
    pub guid: String,
    #[serde(default)]
    pub age: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub schema: u32,
    pub build: String,
    pub arch: String,
    #[serde(default)]
    pub locator: String,
    pub sha256: String,
    pub timestamp: u32,
    #[serde(default)]
    pub checksum: u32,
    pub size: u64,
    #[serde(default)]
    pub pdb: Option<PdbRef>,
    pub ops: Vec<Op>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Op {
    Write {
        #[serde(with = "hex_u32")]
        rva: u32,
        size: u8,
        value: u64,
        /// 可选：写入前应有的字节。resolve 会填，apply 用它做安全校验。
        #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_vec_opt")]
        expect: Option<Vec<u8>>,
    },
    Patch {
        #[serde(with = "hex_u32")]
        rva: u32,
        #[serde(with = "hex_vec")]
        expect: Vec<u8>,
        #[serde(with = "hex_vec")]
        bytes: Vec<u8>,
    },
}

impl Op {
    pub fn rva(&self) -> u32 {
        match self {
            Op::Write { rva, .. } | Op::Patch { rva, .. } => *rva,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Op::Write { .. } => "write",
            Op::Patch { .. } => "patch",
        }
    }

    pub fn byte_len(&self) -> usize {
        match self {
            Op::Write { size, .. } => *size as usize,
            Op::Patch { bytes, .. } => bytes.len(),
        }
    }

    pub fn target(&self) -> Vec<u8> {
        match self {
            Op::Write { size, value, .. } => {
                let all = value.to_le_bytes();
                all[..(*size as usize).min(8)].to_vec()
            }
            Op::Patch { bytes, .. } => bytes.clone(),
        }
    }

    pub fn expect(&self) -> Option<Vec<u8>> {
        match self {
            Op::Write { expect, .. } => expect.clone(),
            Op::Patch { expect, .. } => Some(expect.clone()),
        }
    }
}

impl Plan {
    pub fn load(path: &Path) -> AppResult<Self> {
        const MAX_PLAN_BYTES: u64 = 1024 * 1024;
        let meta = std::fs::metadata(path).map_err(|e| {
            AppError::Unsupported(format!(
                "读不到 {}：{e}（先运行 rdpmulti resolve）",
                path.display()
            ))
        })?;
        if meta.len() > MAX_PLAN_BYTES {
            return Err(AppError::Verify(format!(
                "{} 体积异常（{} 字节），拒绝加载",
                path.display(),
                meta.len()
            )));
        }
        let text = std::fs::read_to_string(path).map_err(|e| {
            AppError::Unsupported(format!(
                "读不到 {}：{e}（先运行 rdpmulti resolve）",
                path.display()
            ))
        })?;
        // 容忍 Windows 工具（如 PowerShell 5.1 的 UTF8 编码）写入的 BOM
        let text = text.trim_start_matches('\u{feff}');
        serde_json::from_str(text)
            .map_err(|e| AppError::Verify(format!("{} 解析失败：{e}", path.display())))
    }

    /// 先写临时文件再改名，避免半截文件被 apply 读到。
    pub fn store(&self, path: &Path) -> AppResult<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| AppError::Verify(format!("plan 序列化失败：{e}")))?;
        crate::atomic::write(path, text.as_bytes())
            .map_err(|e| AppError::Verify(format!("落盘 {} 失败：{e}", path.display())))?;
        Ok(())
    }

    pub fn validate(&self, host: &HostProfile, pe: &Parsed) -> AppResult<()> {
        if self.schema != 1 {
            return Err(AppError::Verify(format!(
                "不认识的 plan.schema={}（只支持 1）",
                self.schema
            )));
        }
        if self.arch != host.arch {
            return Err(AppError::Verify(format!(
                "plan 架构 {} 与主机 {} 不一致",
                self.arch, host.arch
            )));
        }
        if !self.sha256.eq_ignore_ascii_case(&host.module.sha256) {
            return Err(AppError::Verify(format!(
                "二进制已变化（plan {}… / 当前 {}…），请重新运行 resolve",
                short(&self.sha256),
                short(&host.module.sha256)
            )));
        }
        if self.size != host.module.size {
            return Err(AppError::Verify(format!(
                "文件大小不符（plan {} / 当前 {}）",
                self.size, host.module.size
            )));
        }
        if self.timestamp != pe.timestamp {
            return Err(AppError::Verify(format!(
                "PE 时间戳不符（plan 0x{:08X} / 当前 0x{:08X}）",
                self.timestamp, pe.timestamp
            )));
        }
        if self.checksum != pe.checksum {
            return Err(AppError::Verify(format!(
                "PE 校验和不符（plan 0x{:08X} / 当前 0x{:08X}）",
                self.checksum, pe.checksum
            )));
        }
        if let (Some(a), Some(b)) = (&self.pdb, &host.module.pdb) {
            if !a.guid.eq_ignore_ascii_case(&b.guid) || a.age != b.age {
                return Err(AppError::Verify(format!(
                    "PDB 身份不符（plan {} age {} / 当前 {} age {}）",
                    a.guid, a.age, b.guid, b.age
                )));
            }
        }
        if self.ops.is_empty() {
            return Err(AppError::Verify("plan 里没有任何 op".into()));
        }

        for (i, op) in self.ops.iter().enumerate() {
            let rva = op.rva();
            let len = op.byte_len();
            if len == 0 || len > 16 {
                return Err(AppError::Verify(format!(
                    "第 {} 项长度 {len} 超出 1..=16",
                    i + 1
                )));
            }
            if !pe.in_text(rva, len) {
                return Err(AppError::Verify(format!(
                    "第 {} 项 RVA 0x{rva:X}（{len} 字节）不在 .text 内",
                    i + 1
                )));
            }
            if pe.reloc_covers(rva, len) {
                return Err(AppError::Verify(format!(
                    "第 {} 项 RVA 0x{rva:X} 落在重定位范围内，磁盘字节不可信",
                    i + 1
                )));
            }
            if let Op::Patch { expect, bytes, .. } = op {
                if expect.len() != bytes.len() {
                    return Err(AppError::Verify(format!(
                        "第 {} 项 expect/bytes 长度不一致",
                        i + 1
                    )));
                }
                if expect == bytes {
                    return Err(AppError::Verify(format!(
                        "第 {} 项期望与目标相同，无意义",
                        i + 1
                    )));
                }
            }
            if let Op::Write { size, .. } = op {
                if *size == 0 || *size > 8 {
                    return Err(AppError::Verify(format!(
                        "第 {} 项 write.size={} 超出 1..=8 字节",
                        i + 1,
                        size
                    )));
                }
            }
            if let Op::Write {
                expect: Some(exp),
                size,
                ..
            } = op
            {
                if exp.len() != *size as usize {
                    return Err(AppError::Verify(format!(
                        "第 {} 项 expect 长度与 size 不一致",
                        i + 1
                    )));
                }
                if op.target() == *exp {
                    return Err(AppError::Verify(format!(
                        "第 {} 项期望与目标相同，无意义",
                        i + 1
                    )));
                }
            }
        }

        let mut ranges: Vec<(u64, u64)> = self
            .ops
            .iter()
            .map(|op| {
                let start = u64::from(op.rva());
                (start, start + op.byte_len() as u64)
            })
            .collect();
        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            if pair[1].0 < pair[0].1 {
                return Err(AppError::Verify(format!(
                    "op 区间重叠：0x{:X}..0x{:X} 与 0x{:X}..0x{:X}",
                    pair[0].0, pair[0].1, pair[1].0, pair[1].1
                )));
            }
        }
        Ok(())
    }
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

mod hex_u32 {
    use super::*;

    pub fn serialize<S: Serializer>(v: &u32, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:X}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
        let raw = String::deserialize(d)?;
        let text = raw.trim();
        let text = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        u32::from_str_radix(text, 16)
            .map_err(|_| D::Error::custom(format!("非法十六进制 RVA '{raw}'")))
    }
}

mod hex_vec {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        let mut out = String::with_capacity(v.len() * 2);
        for b in v {
            out.push_str(&format!("{b:02X}"));
        }
        s.serialize_str(&out)
    }

    pub fn parse(raw: &str) -> Result<Vec<u8>, String> {
        let text: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        if text.len() % 2 != 0 {
            return Err("十六进制字节串长度必须为偶数".into());
        }
        let mut out = Vec::with_capacity(text.len() / 2);
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let pair = std::str::from_utf8(&bytes[i..i + 2])
                .map_err(|_| "十六进制字节串含非 ASCII 字符".to_string())?;
            out.push(u8::from_str_radix(pair, 16).map_err(|_| format!("非法字节 '{pair}'"))?);
            i += 2;
        }
        Ok(out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let raw = String::deserialize(d)?;
        parse(&raw).map_err(D::Error::custom)
    }
}

mod hex_vec_opt {
    use super::*;

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => hex_vec::serialize(bytes, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let raw = Option::<String>::deserialize(d)?;
        match raw {
            Some(text) => hex_vec::parse(&text).map(Some).map_err(D::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "schema": 1,
      "build": "10.0.26100.9949",
      "arch": "x64",
      "locator": "symbol",
      "sha256": "78a3819896bd4a43d696e41a7e7610213e2b4e686d27d5b092869dbcb36910c7",
      "timestamp": 2470234038,
      "checksum": 0,
      "size": 1327104,
      "pdb": { "name": "termsrv.pdb", "guid": "7768F6CC-2D68-8C3A-1381-D512BCF27830", "age": 1 },
      "ops": [
        { "kind": "write", "rva": "EF3C0", "size": 4, "value": 1 },
        { "kind": "patch", "rva": "1C185", "expect": "0F85", "bytes": "9090" }
      ]
    }"#;

    #[test]
    fn parses_hex_contract() {
        let plan: Plan = serde_json::from_str(SAMPLE).unwrap();
        assert_eq!(plan.ops[0].rva(), 0xEF3C0);
        assert_eq!(plan.ops[0].target(), vec![1, 0, 0, 0]);
        assert_eq!(plan.ops[1].rva(), 0x1C185);
        assert_eq!(plan.ops[1].expect().unwrap(), vec![0x0F, 0x85]);
        assert_eq!(plan.ops[1].target(), vec![0x90, 0x90]);
    }

    #[test]
    fn round_trip_is_stable() {
        let plan: Plan = serde_json::from_str(SAMPLE).unwrap();
        let text = serde_json::to_string(&plan).unwrap();
        let again: Plan = serde_json::from_str(&text).unwrap();
        assert_eq!(again.ops.len(), plan.ops.len());
        assert_eq!(again.ops[1].rva(), plan.ops[1].rva());
    }

    #[test]
    fn load_tolerates_utf8_bom() {
        let path = std::env::temp_dir().join(format!("rdpmulti-bom-{}.json", std::process::id()));
        std::fs::write(&path, format!("\u{feff}{SAMPLE}")).unwrap();
        let plan = Plan::load(&path).expect("带 BOM 的 plan 应可读");
        assert_eq!(plan.ops.len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_garbage_as_verify_error() {
        let path = std::env::temp_dir().join(format!("rdpmulti-bad-{}.json", std::process::id()));
        std::fs::write(&path, b"{ not json").unwrap();
        let err = Plan::load(&path).expect_err("坏 JSON 必须失败");
        assert_eq!(err.code(), 4, "损坏的 plan 属于校验失败");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_odd_hex() {
        let bad = SAMPLE.replace("\"0F85\"", "\"0F8\"");
        assert!(serde_json::from_str::<Plan>(&bad).is_err());
    }

    #[test]
    fn rejects_bad_rva() {
        let bad = SAMPLE.replace("\"EF3C0\"", "\"ZZZ\"");
        assert!(serde_json::from_str::<Plan>(&bad).is_err());
    }

    #[cfg(windows)]
    fn real_host() -> Option<crate::host::HostProfile> {
        crate::host::HostProfile::detect().ok()
    }

    #[cfg(windows)]
    #[test]
    fn validate_accepts_consistent_identity() {
        let Some(host) = real_host() else { return };
        let pe = &host.module.pe;
        let rva = 0xAC616u32;
        let expect = pe.read_at(&host.module.bytes, rva, 4).unwrap().to_vec();
        let plan = Plan {
            schema: 1,
            build: host.module.version.clone(),
            arch: host.arch.to_string(),
            locator: "test".into(),
            sha256: host.module.sha256.clone(),
            timestamp: pe.timestamp,
            checksum: pe.checksum,
            size: host.module.size,
            pdb: None,
            ops: vec![Op::Patch {
                rva,
                expect,
                bytes: vec![0x90, 0x90, 0x90, 0x90],
            }],
        };
        plan.validate(&host, pe).expect("自洽的 plan 应通过校验");
    }

    #[cfg(windows)]
    #[test]
    fn validate_rejects_sha_and_reloc_and_outside_text() {
        let Some(host) = real_host() else { return };
        let pe = &host.module.pe;
        let base = Plan {
            schema: 1,
            build: host.module.version.clone(),
            arch: host.arch.to_string(),
            locator: "test".into(),
            sha256: host.module.sha256.clone(),
            timestamp: pe.timestamp,
            checksum: pe.checksum,
            size: host.module.size,
            pdb: None,
            ops: vec![Op::Patch {
                rva: 0xAC616,
                expect: pe.read_at(&host.module.bytes, 0xAC616, 4).unwrap().to_vec(),
                bytes: vec![0x90; 4],
            }],
        };

        let mut bad = base.clone();
        bad.sha256 = "0".repeat(64);
        assert!(bad.validate(&host, pe).is_err(), "sha 不符应拒绝");

        let mut bad = base.clone();
        bad.ops[0] = Op::Patch {
            rva: 0xE0000, // .rdata
            expect: vec![0; 4],
            bytes: vec![0x90; 4],
        };
        assert!(bad.validate(&host, pe).is_err(), ".rdata 应拒绝");

        // 找一个落在 .text 且被重定位覆盖的 RVA
        if let Some(rel) = pe.relocs.iter().find(|r| pe.in_text(r.rva, 4)) {
            let mut bad = base.clone();
            let expect = pe.read_at(&host.module.bytes, rel.rva, 4).unwrap().to_vec();
            bad.ops[0] = Op::Patch {
                rva: rel.rva,
                expect,
                bytes: vec![0x90; 4],
            };
            assert!(bad.validate(&host, pe).is_err(), "重定位覆盖应拒绝");
        }
    }
}
