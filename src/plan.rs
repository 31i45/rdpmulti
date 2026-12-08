//! plan.json 契约（schema 2）。apply 只认这个文件，不认符号、不认反汇编。
//!
//! schema 2 绑定：模块身份 + PDB 身份 + 每个门的函数范围/变换/证据哈希 + 补丁字节。
//! 旧 schema 1 直接拒绝——这是有意的 fail-closed，不做兼容垫片。

use std::path::Path;

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::errors::{AppError, AppResult};
use crate::host::HostProfile;
use crate::pe::Parsed;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PdbIdentity {
    pub name: String,
    pub guid: String,
    #[serde(default)]
    pub age: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleIdentity {
    pub sha256: String,
    pub size: u64,
    pub timestamp: u32,
    #[serde(default)]
    pub checksum: u32,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateEvidence {
    pub id: String,
    pub symbol: String,
    #[serde(with = "hex_u32")]
    pub function_rva: u32,
    #[serde(with = "hex_u32")]
    pub function_end: u32,
    pub prolog_size: u8,
    pub first_unwind_code: u8,
    pub transformation: String,
    pub cfg_sha256: String,
    pub preimage_sha256: String,
    pub postimage_sha256: String,
    pub op_indices: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub schema: u32,
    /// 仅用于展示/诊断，不参与身份判定。
    #[serde(default)]
    pub build: String,
    pub module: ModuleIdentity,
    pub pdb: PdbIdentity,
    pub locator: String,
    pub gates: Vec<GateEvidence>,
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
        /// 写入前应有的字节。apply 用它做安全校验。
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
        let text = text.trim_start_matches('\u{feff}');
        serde_json::from_str(text)
            .map_err(|e| AppError::Verify(format!("{} 解析失败：{e}", path.display())))
    }

    pub fn store(&self, path: &Path) -> AppResult<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| AppError::Verify(format!("plan 序列化失败：{e}")))?;
        crate::atomic::write(path, text.as_bytes())
            .map_err(|e| AppError::Verify(format!("落盘 {} 失败：{e}", path.display())))?;
        Ok(())
    }

    pub fn validate(&self, host: &HostProfile, pe: &Parsed) -> AppResult<()> {
        if self.schema != 2 {
            return Err(AppError::Verify(format!(
                "不认识的 plan.schema={}（只支持 2；旧 plan 请重新运行 resolve）",
                self.schema
            )));
        }
        if self.module.arch != host.arch {
            return Err(AppError::Verify(format!(
                "plan 架构 {} 与主机 {} 不一致",
                self.module.arch, host.arch
            )));
        }
        if !self.module.sha256.eq_ignore_ascii_case(&host.module.sha256) {
            return Err(AppError::Verify(format!(
                "二进制已变化（plan {}… / 当前 {}…），请重新运行 resolve",
                short(&self.module.sha256),
                short(&host.module.sha256)
            )));
        }
        if self.module.size != host.module.size {
            return Err(AppError::Verify(format!(
                "文件大小不符（plan {} / 当前 {}）",
                self.module.size, host.module.size
            )));
        }
        if self.module.timestamp != pe.timestamp {
            return Err(AppError::Verify(format!(
                "PE 时间戳不符（plan 0x{:08X} / 当前 0x{:08X}）",
                self.module.timestamp, pe.timestamp
            )));
        }
        if self.module.checksum != pe.checksum {
            return Err(AppError::Verify(format!(
                "PE 校验和不符（plan 0x{:08X} / 当前 0x{:08X}）",
                self.module.checksum, pe.checksum
            )));
        }
        let Some(pdb) = &host.module.pdb else {
            return Err(AppError::Verify(
                "当前模块没有 RSDS，无法验证 plan 的 PDB 身份".into(),
            ));
        };
        if !self.pdb.guid.eq_ignore_ascii_case(&pdb.guid) || self.pdb.age != pdb.age {
            return Err(AppError::Verify(format!(
                "PDB 身份不符（plan {} age {} / 当前 {} age {}）",
                self.pdb.guid, self.pdb.age, pdb.guid, pdb.age
            )));
        }
        if !self.pdb.name.eq_ignore_ascii_case(&pdb.pdb_name) {
            return Err(AppError::Verify(format!(
                "PDB 名称不符（plan {} / 当前 {}）",
                self.pdb.name, pdb.pdb_name
            )));
        }
        if self.locator != "symbol+pdb+structure" {
            return Err(AppError::Verify(format!(
                "未知 locator '{}'（只接受 symbol+pdb+structure）",
                self.locator
            )));
        }
        if self.ops.is_empty() {
            return Err(AppError::Verify("plan 里没有任何 op".into()));
        }
        if self.gates.is_empty() {
            return Err(AppError::Verify("plan 里没有任何 gate 证据".into()));
        }

        for (i, op) in self.ops.iter().enumerate() {
            let rva = op.rva();
            let len = op.byte_len();
            if len == 0 || len > 32 {
                return Err(AppError::Verify(format!(
                    "第 {} 项长度 {len} 超出 1..=32",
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
            let Some(expect) = op.expect() else {
                return Err(AppError::Verify(format!(
                    "第 {} 项缺少 expect，拒绝覆盖未知字节",
                    i + 1
                )));
            };
            if expect.len() != len {
                return Err(AppError::Verify(format!(
                    "第 {} 项 expect/bytes 长度不一致",
                    i + 1
                )));
            }
            if op.target() == expect {
                return Err(AppError::Verify(format!(
                    "第 {} 项期望与目标相同，无意义",
                    i + 1
                )));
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

        let mut seen = vec![false; self.ops.len()];
        for gate in &self.gates {
            if gate.id.is_empty() || gate.symbol.is_empty() || gate.transformation.is_empty() {
                return Err(AppError::Verify("gate 证据字段为空".into()));
            }
            if gate.function_end <= gate.function_rva {
                return Err(AppError::Verify(format!(
                    "{}：函数范围 0x{:X}..0x{:X} 非法",
                    gate.id, gate.function_rva, gate.function_end
                )));
            }
            if gate.op_indices.is_empty() {
                return Err(AppError::Verify(format!("{}：没有关联 op", gate.id)));
            }
            if gate.cfg_sha256.len() != 64
                || gate.preimage_sha256.len() != 64
                || gate.postimage_sha256.len() != 64
            {
                return Err(AppError::Verify(format!(
                    "{}：证据哈希长度不是 64 个十六进制字符",
                    gate.id
                )));
            }
            let mut expects = Vec::new();
            let mut targets = Vec::new();
            for idx in &gate.op_indices {
                let Some(op) = self.ops.get(*idx) else {
                    return Err(AppError::Verify(format!(
                        "{}：op 索引 {} 越界",
                        gate.id, idx
                    )));
                };
                if seen[*idx] {
                    return Err(AppError::Verify(format!(
                        "{}：op 索引 {} 重复归属",
                        gate.id, idx
                    )));
                }
                seen[*idx] = true;
                let start = u64::from(op.rva());
                let end = start + op.byte_len() as u64;
                if start < gate.function_rva as u64 || end > gate.function_end as u64 {
                    return Err(AppError::Verify(format!(
                        "{}：op 0x{start:X}..0x{end:X} 超出函数范围 0x{:X}..0x{:X}",
                        gate.id, gate.function_rva, gate.function_end
                    )));
                }
                expects.extend(op.expect().unwrap_or_default());
                targets.extend(op.target());
            }
            let expect_hash = crate::host::sha256_hex(&expects)
                .ok_or_else(|| AppError::Verify("SHA-256 计算失败".into()))?;
            let target_hash = crate::host::sha256_hex(&targets)
                .ok_or_else(|| AppError::Verify("SHA-256 计算失败".into()))?;
            if !expect_hash.eq_ignore_ascii_case(&gate.preimage_sha256) {
                return Err(AppError::Verify(format!("{}：preimage 哈希不符", gate.id)));
            }
            if !target_hash.eq_ignore_ascii_case(&gate.postimage_sha256) {
                return Err(AppError::Verify(format!("{}：postimage 哈希不符", gate.id)));
            }
        }
        if seen.iter().any(|v| !v) {
            return Err(AppError::Verify("存在未归属到任何 gate 的 op，拒绝".into()));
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
      "schema": 2,
      "build": "10.0.26100.9949",
      "module": {
        "sha256": "78a3819896bd4a43d696e41a7e7610213e2b4e686d27d5b092869dbcb36910c7",
        "size": 1327104,
        "timestamp": 2470234038,
        "checksum": 0,
        "arch": "x64"
      },
      "pdb": { "name": "termsrv.pdb", "guid": "7768F6CC-2D68-8C3A-1381-D512BCF27830", "age": 1 },
      "locator": "symbol+pdb+structure",
      "gates": [
        {
          "id": "test",
          "symbol": "CUtils::IsSingleSessionPerUser",
          "function_rva": "AC534",
          "function_end": "AC7B5",
          "prolog_size": 47,
          "first_unwind_code": 16,
          "transformation": "write-out",
          "cfg_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
          "preimage_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
          "postimage_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
          "op_indices": [0, 1]
        }
      ],
      "ops": [
        { "kind": "write", "rva": "AC5A9", "size": 4, "value": 0, "expect": "01000000" },
        { "kind": "patch", "rva": "AC772", "expect": "0F95C1", "bytes": "31C990" }
      ]
    }"#;

    #[test]
    fn parses_hex_contract() {
        let plan: Plan = serde_json::from_str(SAMPLE).unwrap();
        assert_eq!(plan.ops[0].rva(), 0xAC5A9);
        assert_eq!(plan.ops[0].target(), vec![0, 0, 0, 0]);
        assert_eq!(plan.ops[1].rva(), 0xAC772);
        assert_eq!(plan.ops[1].expect().unwrap(), vec![0x0F, 0x95, 0xC1]);
        assert_eq!(plan.ops[1].target(), vec![0x31, 0xC9, 0x90]);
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
        let bad = SAMPLE.replace("\"0F95C1\"", "\"0F95C\"");
        assert!(serde_json::from_str::<Plan>(&bad).is_err());
    }

    #[test]
    fn rejects_bad_rva() {
        let bad = SAMPLE.replace("\"AC772\"", "\"ZZZ\"");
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
        let Some(pdb) = &host.module.pdb else { return };
        let rva = 0xAC772u32;
        let expect = pe.read_at(&host.module.bytes, rva, 3).unwrap().to_vec();
        let bytes = vec![0x90, 0x90, 0x90];
        let gate = GateEvidence {
            id: "test".into(),
            symbol: "CUtils::IsSingleSessionPerUser".into(),
            function_rva: 0xAC534,
            function_end: 0xAC7B5,
            prolog_size: 0x2F,
            first_unwind_code: 0x10,
            transformation: "write-out".into(),
            cfg_sha256: "0".repeat(64),
            preimage_sha256: crate::host::sha256_hex(&expect).unwrap(),
            postimage_sha256: crate::host::sha256_hex(&bytes).unwrap(),
            op_indices: vec![0],
        };
        let plan = Plan {
            schema: 2,
            build: host.module.version.clone(),
            module: ModuleIdentity {
                sha256: host.module.sha256.clone(),
                size: host.module.size,
                timestamp: pe.timestamp,
                checksum: pe.checksum,
                arch: host.arch.to_string(),
            },
            pdb: PdbIdentity {
                name: pdb.pdb_name.clone(),
                guid: pdb.guid.clone(),
                age: pdb.age,
            },
            locator: "symbol+pdb+structure".into(),
            gates: vec![gate],
            ops: vec![Op::Patch { rva, expect, bytes }],
        };
        plan.validate(&host, pe).expect("自洽的 plan 应通过校验");
    }

    #[cfg(windows)]
    #[test]
    fn validate_rejects_old_schema_and_bad_identity() {
        let Some(host) = real_host() else { return };
        let pe = &host.module.pe;
        let Some(pdb) = &host.module.pdb else { return };
        let rva = 0xAC772u32;
        let expect = pe.read_at(&host.module.bytes, rva, 3).unwrap().to_vec();
        let bytes = vec![0x90, 0x90, 0x90];
        let gate = GateEvidence {
            id: "test".into(),
            symbol: "CUtils::IsSingleSessionPerUser".into(),
            function_rva: 0xAC534,
            function_end: 0xAC7B5,
            prolog_size: 0x2F,
            first_unwind_code: 0x10,
            transformation: "write-out".into(),
            cfg_sha256: "0".repeat(64),
            preimage_sha256: crate::host::sha256_hex(&expect).unwrap(),
            postimage_sha256: crate::host::sha256_hex(&bytes).unwrap(),
            op_indices: vec![0],
        };
        let base = Plan {
            schema: 2,
            build: host.module.version.clone(),
            module: ModuleIdentity {
                sha256: host.module.sha256.clone(),
                size: host.module.size,
                timestamp: pe.timestamp,
                checksum: pe.checksum,
                arch: host.arch.to_string(),
            },
            pdb: PdbIdentity {
                name: pdb.pdb_name.clone(),
                guid: pdb.guid.clone(),
                age: pdb.age,
            },
            locator: "symbol+pdb+structure".into(),
            gates: vec![gate],
            ops: vec![Op::Patch { rva, expect, bytes }],
        };

        let mut bad = base.clone();
        bad.schema = 1;
        assert!(bad.validate(&host, pe).is_err(), "schema 1 应拒绝");

        let mut bad = base.clone();
        bad.module.sha256 = "0".repeat(64);
        assert!(bad.validate(&host, pe).is_err(), "sha 不符应拒绝");

        let mut bad = base.clone();
        bad.pdb.guid = "00000000-0000-0000-0000-000000000000".into();
        assert!(bad.validate(&host, pe).is_err(), "PDB 不符应拒绝");

        let mut bad = base;
        bad.gates[0].preimage_sha256 = "0".repeat(64);
        assert!(bad.validate(&host, pe).is_err(), "证据哈希不符应拒绝");
    }
}
