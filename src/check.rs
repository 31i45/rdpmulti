//! 只读状态：当前主机能不能打、打了没有。需要管理员，但不需要 SYSTEM。

use std::path::Path;

use crate::errors::{AppError, AppResult};
use crate::host::{HostProfile, Verdict};
use crate::mem::ProcMem;
use crate::plan::Plan;
use crate::proc;

#[derive(Debug, PartialEq, Eq)]
pub enum CheckState {
    /// 当前进程里所有补丁已是目标字节
    Applied,
    /// 一个都没打
    NotApplied,
    /// 打了一部分
    Partial(usize),
    /// 环境不满足，无法判定
    Unsupported(Unsupported),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// TermService 进程尚未加载 termsrv.dll（通常先启用 RDP 即可）
    ModuleNotLoaded,
    Other(String),
}

impl Unsupported {
    pub fn message(&self) -> &str {
        match self {
            Unsupported::ModuleNotLoaded => "TermService 尚未加载 termsrv.dll",
            Unsupported::Other(m) => m,
        }
    }
}

#[derive(Debug)]
pub struct Check {
    pub total: usize,
    pub state: CheckState,
}

pub fn require_admin() -> AppResult<()> {
    if !proc::is_elevated() && !proc::is_system() {
        return Err(AppError::Unsupported(
            "check 需要管理员权限（读取系统进程内存）".into(),
        ));
    }
    Ok(())
}

pub fn run(host: &HostProfile, plan: Option<&Plan>, plan_path: &Path) -> AppResult<Check> {
    require_admin()?;
    crate::proc::enable_debug_privilege();
    if let Verdict::Unsupported(m) = host.verdict() {
        return Ok(Check {
            total: 0,
            state: CheckState::Unsupported(Unsupported::Other(m)),
        });
    }

    let Some(plan) = plan else {
        return Ok(Check {
            total: 0,
            state: CheckState::Unsupported(Unsupported::Other(format!(
                "未找到计划文件 {}；点击「一键启用」会自动生成",
                plan_path.display()
            ))),
        });
    };
    plan.validate(host, &host.module.pe)?;

    if !host.service.running {
        return Ok(Check {
            total: plan.ops.len(),
            state: CheckState::Unsupported(Unsupported::Other(
                "TermService 未运行，补丁未生效".into(),
            )),
        });
    }
    let Some(pid) = host.service.pid else {
        return Ok(Check {
            total: plan.ops.len(),
            state: CheckState::Unsupported(Unsupported::Other("TermService 没有宿主进程".into())),
        });
    };
    match proc::process_name(pid) {
        Some(name) if name.eq_ignore_ascii_case("svchost.exe") => {}
        Some(name) => {
            return Ok(Check {
                total: plan.ops.len(),
                state: CheckState::Unsupported(Unsupported::Other(format!(
                    "承载 TermService 的进程 PID {pid} 是 {name}，不是 svchost.exe"
                ))),
            })
        }
        None => {
            return Ok(Check {
                total: plan.ops.len(),
                state: CheckState::Unsupported(Unsupported::Other(format!(
                    "无法确认 PID {pid} 的进程映像名"
                ))),
            })
        }
    }
    let module = match proc::find_module(pid, "termsrv.dll") {
        Ok(Some(m)) => m,
        Ok(None) => {
            return Ok(Check {
                total: plan.ops.len(),
                state: CheckState::Unsupported(Unsupported::ModuleNotLoaded),
            })
        }
        Err(e) => {
            return Ok(Check {
                total: plan.ops.len(),
                state: CheckState::Unsupported(Unsupported::Other(format!(
                    "读取 TermService 模块失败：{}",
                    e.message()
                ))),
            })
        }
    };
    if !proc::same_path(&module.path, &host.module.path) {
        return Ok(Check {
            total: plan.ops.len(),
            state: CheckState::Unsupported(Unsupported::Other(format!(
                "进程里的 termsrv.dll 不是 System32 中的那个：{}",
                module.path
            ))),
        });
    }

    let mem = ProcMem::open(pid)?;
    if let Err(e) = crate::apply::verify_memory_image(&mem, module.base, host) {
        return Ok(Check {
            total: plan.ops.len(),
            state: CheckState::Unsupported(Unsupported::Other(e.message().to_string())),
        });
    }
    let mut applied = 0usize;
    for (i, op) in plan.ops.iter().enumerate() {
        let addr = module.base + op.rva() as u64;
        let current = mem.read(addr, op.byte_len()).map_err(|e| {
            AppError::Unsupported(format!(
                "读取第 {} 项（RVA 0x{:X}）失败：{}",
                i + 1,
                op.rva(),
                e.message()
            ))
        })?;
        if current == op.target() {
            applied += 1;
        }
    }

    let state = if applied == plan.ops.len() {
        CheckState::Applied
    } else if applied == 0 {
        CheckState::NotApplied
    } else {
        CheckState::Partial(applied)
    };

    Ok(Check {
        total: plan.ops.len(),
        state,
    })
}
