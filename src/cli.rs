//! 手写参数解析：只支持三个子命令与四个选项，不引入 clap。

use std::path::PathBuf;

use crate::errors::{AppError, AppResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Check,
    Resolve,
    Apply,
}

impl Command {
    pub fn name(self) -> &'static str {
        match self {
            Command::Check => "check",
            Command::Resolve => "resolve",
            Command::Apply => "apply",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Invocation {
    pub command: Command,
    pub plan: PathBuf,
    pub out: PathBuf,
    pub sym_dir: Option<PathBuf>,
    pub pdb: Option<PathBuf>,
    pub offline: bool,
}

#[derive(Debug)]
pub enum Cli {
    Run(Invocation),
    Help,
    Version,
}

pub const USAGE: &str = "\
用法：
  rdpmulti check   [--plan <path>]
  rdpmulti resolve [--out <path>] [--pdb <file>] [--sym-dir <dir>] [--offline]
  rdpmulti apply   [--plan <path>]

说明：
  check     只读：当前主机能不能打、打了没有（需管理员）
  resolve   生成期：定位补丁点并写出 plan.json（允许联网取符号）
  apply     执行期：读 plan → 校验 → 写内存 → 回读（需 SYSTEM，零网络）

退出码：0 可用 / 1 用法错误 / 2 不可用 / 3 写入失败 / 4 校验失败";

pub fn parse<I>(args: I) -> AppResult<Cli>
where
    I: IntoIterator<Item = String>,
{
    let mut it = args.into_iter();
    let Some(sub) = it.next() else {
        return Ok(Cli::Help);
    };

    let command = match sub.as_str() {
        "-h" | "--help" | "help" => return Ok(Cli::Help),
        "-V" | "--version" | "version" => return Ok(Cli::Version),
        "check" => Command::Check,
        "resolve" => Command::Resolve,
        "apply" => Command::Apply,
        other => {
            return Err(AppError::Usage(format!(
                "未知子命令 '{other}'。\n\n{USAGE}"
            )))
        }
    };

    let mut plan: Option<PathBuf> = None;
    let mut out = PathBuf::from("plan.json");
    let mut sym_dir: Option<PathBuf> = None;
    let mut pdb: Option<PathBuf> = None;
    let mut offline = false;

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--plan" => plan = Some(take_path(&mut it, "--plan")?),
            "--out" => out = take_path(&mut it, "--out")?,
            "--sym-dir" => sym_dir = Some(take_path(&mut it, "--sym-dir")?),
            "--pdb" => pdb = Some(take_path(&mut it, "--pdb")?),
            "--offline" => offline = true,
            "-h" | "--help" => return Ok(Cli::Help),
            other => return Err(AppError::Usage(format!("未知参数 '{other}'。\n\n{USAGE}"))),
        }
    }

    if pdb.is_some() && sym_dir.is_some() {
        return Err(AppError::Usage(
            "--pdb 与 --sym-dir 只能选一个（前者直接指定 PDB 文件）".into(),
        ));
    }

    let plan = plan.unwrap_or_else(|| default_plan(command));

    Ok(Cli::Run(Invocation {
        command,
        plan,
        out,
        sym_dir,
        pdb,
        offline,
    }))
}

/// check/apply 默认读 exe 同目录的 plan.json（安装后无论从哪个目录启动都能自洽）；
/// resolve 默认写到当前目录，适合手工生成后再分发。
fn default_plan(command: Command) -> PathBuf {
    if command == Command::Resolve {
        return PathBuf::from("plan.json");
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("plan.json")))
        .unwrap_or_else(|| PathBuf::from("plan.json"))
}

fn take_path<I>(it: &mut I, flag: &str) -> AppResult<PathBuf>
where
    I: Iterator<Item = String>,
{
    match it.next() {
        Some(v) if !v.is_empty() => Ok(PathBuf::from(v)),
        _ => Err(AppError::Usage(format!("{flag} 需要一个路径参数"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(items: &[&str]) -> AppResult<Cli> {
        parse(items.iter().map(|s| s.to_string()))
    }

    #[test]
    fn defaults() {
        let Cli::Run(inv) = p(&["apply"]).unwrap() else {
            panic!("应为 Run");
        };
        assert_eq!(inv.command, Command::Apply);
        // check/apply 默认解析到 exe 同目录，保证安装后从任意 cwd 启动都能找到 plan
        assert!(inv.plan.ends_with("plan.json"), "实际: {:?}", inv.plan);
        assert!(inv.plan.is_absolute() || inv.plan == std::path::Path::new("plan.json"));
        assert!(!inv.offline);

        let Cli::Run(inv) = p(&["resolve"]).unwrap() else {
            panic!("应为 Run");
        };
        assert_eq!(inv.plan, PathBuf::from("plan.json"));
    }

    #[test]
    fn flags() {
        let Cli::Run(inv) = p(&["resolve", "--out", "x.json", "--offline"]).unwrap() else {
            panic!("应为 Run");
        };
        assert_eq!(inv.out, PathBuf::from("x.json"));
        assert!(inv.offline);
        assert!(inv.pdb.is_none());
    }

    #[test]
    fn pdb_requires_a_file_and_excludes_sym_dir() {
        let Cli::Run(inv) = p(&["resolve", "--pdb", r"C:\sym\termsrv.pdb"]).unwrap() else {
            panic!("应为 Run");
        };
        assert_eq!(inv.pdb, Some(PathBuf::from(r"C:\sym\termsrv.pdb")));
        assert!(p(&["resolve", "--pdb", "a.pdb", "--sym-dir", "d"]).is_err());
    }

    #[test]
    fn rejects_unknown() {
        assert!(p(&["nope"]).is_err());
        assert!(p(&["apply", "--plan"]).is_err());
        assert!(p(&["apply", "--what"]).is_err());
    }
}
