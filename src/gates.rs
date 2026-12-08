//! 门禁语义数据表：只描述“要达成什么效果”，不描述任何版本偏移或补丁字节。
//!
//! 新增门禁 = 增加一行 `GateSpec`；定位/合成/验证引擎不按门禁 ID 分支。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arg {
    Rcx,
    Rdx,
}

impl Arg {
    pub fn register(self) -> &'static str {
        match self {
            Arg::Rcx => "rcx",
            Arg::Rdx => "rdx",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// 函数返回常量（例如 bool getter 强制 true）。
    ReturnConst { value: u32 },
    /// 通过第 N 个参数写输出（BOOL*/DWORD*）。
    WriteOut {
        arg: Arg,
        width: u8,
        value: u64,
        preserve_null_check: bool,
    },
    /// 中和“拒绝路径”：让设置指定 HRESULT 的块从入口不可达。
    NeutralizeDeny { error: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invariant {
    HResultReturn,
    OutputWrittenOnAllExits,
    BoolReturn,
    NullCheckReturnsInvalidArg,
}

#[derive(Debug, Clone, Copy)]
pub struct GateSpec {
    pub id: &'static str,
    pub symbol: &'static str,
    pub effect: Effect,
    pub invariants: &'static [Invariant],
}

pub const GATES: &[GateSpec] = &[
    GateSpec {
        id: "single_user",
        symbol: "CUtils::IsSingleSessionPerUser",
        effect: Effect::WriteOut {
            arg: Arg::Rcx,
            width: 4,
            value: 0,
            preserve_null_check: false,
        },
        invariants: &[Invariant::HResultReturn, Invariant::OutputWrittenOnAllExits],
    },
    GateSpec {
        id: "console_policy",
        symbol: "CSessionArbitrationHelper::IgnoreConsoleSessionPolicyInForce",
        effect: Effect::ReturnConst { value: 1 },
        invariants: &[Invariant::BoolReturn],
    },
    GateSpec {
        id: "max_sessions",
        symbol: "CSLQuery::GetMaxSessions",
        effect: Effect::WriteOut {
            arg: Arg::Rdx,
            width: 4,
            value: 255,
            preserve_null_check: true,
        },
        invariants: &[
            Invariant::HResultReturn,
            Invariant::NullCheckReturnsInvalidArg,
        ],
    },
    GateSpec {
        id: "def_policy",
        symbol: "CDefPolicy::Query",
        effect: Effect::NeutralizeDeny { error: 0xD00A_0013 },
        invariants: &[Invariant::HResultReturn],
    },
];
