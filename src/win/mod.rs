//! Windows 平台能力层。GUI 只调用这里，不直接散落 Win32 调用。

pub mod env;
pub mod install;
pub mod sys;
pub mod task;

use std::path::PathBuf;

use windows::core::GUID;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System, FOLDERID_UserProfiles,
    SHGetKnownFolderPath, KF_FLAG_DEFAULT,
};

pub const TASK_NAME: &str = "rdpmulti";

/// 安全路径必须来自系统 Known Folder，不能来自可能被调用者污染的环境变量。
fn known_folder(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let raw = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let text = raw.to_string().ok();
        CoTaskMemFree(Some(raw.0 as *const std::ffi::c_void));
        text.map(PathBuf::from)
    }
}

pub fn program_files() -> PathBuf {
    known_folder(&FOLDERID_ProgramFiles).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

pub fn users_dir() -> PathBuf {
    known_folder(&FOLDERID_UserProfiles).unwrap_or_else(|| PathBuf::from(r"C:\Users"))
}

pub(crate) fn system_dir() -> PathBuf {
    known_folder(&FOLDERID_System).unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"))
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
    known_folder(&FOLDERID_ProgramData).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// 本程序独占的数据目录。绝不要把 ProgramData 根目录本身交给 ACL 收紧逻辑。
pub fn data_dir() -> PathBuf {
    program_data().join("rdpmulti")
}
