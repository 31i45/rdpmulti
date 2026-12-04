//! Windows 平台能力层。GUI 只调用这里，不直接散落 Win32 调用。

pub mod env;
pub mod install;
pub mod sys;
pub mod task;

use std::path::PathBuf;

pub const TASK_NAME: &str = "rdpmulti";

pub fn program_files() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

pub fn install_dir() -> PathBuf {
    program_files().join("rdpmulti")
}

pub fn installed_exe() -> PathBuf {
    install_dir().join("rdpmulti.exe")
}

pub fn installed_plan() -> PathBuf {
    install_dir().join("plan.json")
}

pub fn is_installed() -> bool {
    installed_exe().is_file() && installed_plan().is_file()
}

pub fn is_elevated() -> bool {
    crate::proc::is_elevated()
}

pub fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// 本程序独占的数据目录。绝不要把 ProgramData 根目录本身交给 ACL 收紧逻辑。
pub fn data_dir() -> PathBuf {
    program_data().join("rdpmulti")
}
