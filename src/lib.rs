//! rdpmulti：在单台 Windows 10/11 客户端上启用多账户并发 RDP，并保留控制台会话。
//!
//! 一个只认字节和地址的执行器（[`apply`]），加一个可替换的定位器（[`resolve`]），
//! 中间只隔着一份 JSON（[`plan`]）。体检（[`check`]）与执行共享同一套计划校验。
//!
//! 安全契约：只写运行中 `termsrv.dll` 的内存，不落盘、不改注册表；任何校验不通过即整次拒绝。

pub mod analyze;
pub mod apply;
pub(crate) mod atomic;
pub mod check;
pub mod cli;
pub mod console;
pub mod disasm;
pub mod errors;
pub mod gates;
pub mod gui;
pub mod host;
pub mod mem;
pub mod pe;
pub mod plan;
pub mod proc;
pub mod report;
pub mod resolve;
pub mod sym;
pub mod synth;
pub mod verify;
pub mod win;

use std::process::ExitCode;

use check::CheckState;
use cli::{Cli, Command, Invocation};
use errors::{AppError, AppResult};
use host::{HostProfile, ProductType, Verdict};
use plan::Plan;
use report::{emit, Report, Row};

pub fn run() -> ExitCode {
    let args = std::env::args().skip(1);
    match cli::parse(args) {
        Ok(Cli::Help) => {
            println!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Cli::Version) => {
            println!("rdpmulti {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Cli::Run(inv)) => dispatch(inv),
        Err(e) => {
            eprintln!("rdpmulti: {}", e.message());
            ExitCode::from(e.code() as u8)
        }
    }
}

fn dispatch(inv: Invocation) -> ExitCode {
    let host = match HostProfile::detect() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("rdpmulti: {}", e.message());
            return ExitCode::from(e.code() as u8);
        }
    };
    let code = match inv.command {
        Command::Resolve => resolve::run_with(&inv, &host).map(|()| ExitCode::SUCCESS),
        Command::Check => run_check(&inv, &host).map(|usable| {
            if usable {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }),
        Command::Apply => {
            crate::win::env::clear_apply_error();
            let result = run_apply(&inv, &host);
            if let Err(e) = &result {
                crate::win::env::record_apply_error(&format!(
                    "退出码 {}：{}",
                    e.code(),
                    e.message()
                ));
            }
            result.map(|()| ExitCode::SUCCESS)
        }
    };
    match code {
        Ok(code) => code,
        Err(e) => {
            let title = if inv.command == Command::Resolve {
                "RDP 多开 · 定位"
            } else {
                "RDP 多会话"
            };
            fail(Some(&host), title, &e)
        }
    }
}

fn run_check(inv: &Invocation, host: &HostProfile) -> AppResult<bool> {
    check::require_admin()?;
    let plan = if inv.plan.exists() {
        Some(Plan::load(&inv.plan)?)
    } else {
        None
    };
    let chk = check::run(host, plan.as_ref(), &inv.plan)?;

    let host_row = host_row(host);
    let module_row = match &plan {
        Some(p) if p.module.sha256.eq_ignore_ascii_case(&host.module.sha256) => {
            "✓ 匹配".to_string()
        }
        Some(_) => "✗ 与当前二进制不符".to_string(),
        None => "✗ 缺少 plan.json".to_string(),
    };
    let service_row = if host.service.running {
        format!(
            "TermService Running ({})",
            short_account(&host.service.account)
        )
    } else {
        "TermService Stopped".to_string()
    };
    let patch_row = match chk.state {
        CheckState::Applied => format!("{} 项已应用", chk.total),
        CheckState::NotApplied => format!("0/{} 已应用", chk.total),
        CheckState::Partial(n) => format!("{n}/{} 已应用", chk.total),
        CheckState::Unsupported(_) => "—".to_string(),
    };
    let (result, ok) = match &chk.state {
        CheckState::Applied => ("✓ 可用".to_string(), true),
        CheckState::NotApplied => ("✗ 未应用（运行 rdpmulti apply）".to_string(), false),
        CheckState::Partial(n) => (format!("✗ 只有 {n}/{} 项生效", chk.total), false),
        CheckState::Unsupported(m) => (format!("✗ {}", m.message()), false),
    };

    emit(&Report {
        title: "RDP 多会话".into(),
        right: host.os_line(),
        rows: vec![
            Row {
                key: "主机".into(),
                value: host_row,
            },
            Row {
                key: "模块".into(),
                value: module_row,
            },
            Row {
                key: "服务".into(),
                value: service_row,
            },
            Row {
                key: "补丁".into(),
                value: patch_row,
            },
        ],
        result: (result, ok),
    });
    Ok(ok)
}

fn run_apply(inv: &Invocation, host: &HostProfile) -> AppResult<()> {
    apply::require_system()?;
    let plan = Plan::load(&inv.plan)?;
    let outcome = apply::run(host, &plan)?;

    let patch_row = if outcome.already {
        format!("{} 项已是目标值", outcome.total)
    } else {
        format!("{} 项已应用", outcome.written)
    };
    emit(&Report {
        title: "RDP 多会话".into(),
        right: host.os_line(),
        rows: vec![
            Row {
                key: "主机".into(),
                value: host_row(host),
            },
            Row {
                key: "模块".into(),
                value: "✓ 匹配".into(),
            },
            Row {
                key: "补丁".into(),
                value: patch_row,
            },
        ],
        result: ("✓ 可用".into(), true),
    });
    Ok(())
}

fn fail(host: Option<&HostProfile>, title: &str, e: &AppError) -> ExitCode {
    match host {
        Some(h) => emit(&Report {
            title: title.to_string(),
            right: h.os_line(),
            rows: vec![Row {
                key: "主机".into(),
                value: host_row(h),
            }],
            result: (format!("✗ {}", e.message()), false),
        }),
        None => eprintln!("rdpmulti: {}", e.message()),
    }
    ExitCode::from(e.code() as u8)
}

fn host_row(host: &HostProfile) -> String {
    match host.verdict() {
        Verdict::Unsupported(m) => format!("✗ {m}"),
        Verdict::Capable => {
            let kind = match host.product_type {
                ProductType::Client => "客户端版",
                ProductType::Server => "服务器版",
                ProductType::Unknown => "",
            };
            if kind.is_empty() {
                format!("✓ 支持（{}）", host.edition_display())
            } else {
                format!("✓ 支持（{kind} · {}）", host.edition_display())
            }
        }
    }
}

fn short_account(account: &str) -> &str {
    account.rsplit('\\').next().unwrap_or(account)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_tail() {
        assert_eq!(
            short_account(r"NT AUTHORITY\NetworkService"),
            "NetworkService"
        );
        assert_eq!(short_account("LocalSystem"), "LocalSystem");
    }
}
