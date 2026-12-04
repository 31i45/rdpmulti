//! 单 exe 同时承担 GUI 与命令行：GUI 子系统启动时没有控制台，
//! 命令行模式要显式接回父控制台；计划任务场景则把标准输出接到 NUL，避免写入失败。

use windows::core::w;
use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TYPE_UNKNOWN, OPEN_EXISTING,
};
use windows::Win32::System::Console::{
    AttachConsole, GetConsoleWindow, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS,
    STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
};

fn open(name: windows::core::PCWSTR, access: u32) -> Option<HANDLE> {
    unsafe {
        CreateFileW(
            name,
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()
    }
}

fn usable(h: HANDLE) -> bool {
    !h.0.is_null() && h != INVALID_HANDLE_VALUE && unsafe { GetFileType(h) } != FILE_TYPE_UNKNOWN
}

/// 有父控制台就接回去；没有就接到 NUL。已重定向到文件/管道时保持原句柄不变。
pub fn attach_or_null() {
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE).unwrap_or_default();
        let err = GetStdHandle(STD_ERROR_HANDLE).unwrap_or_default();
        let out_ok = usable(out);
        let err_ok = usable(err);
        if out_ok && err_ok {
            return;
        }

        if GetConsoleWindow().0.is_null() {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
        if !GetConsoleWindow().0.is_null() {
            if !out_ok {
                if let Some(h) = open(w!("CONOUT$"), 0xC000_0000) {
                    let _ = SetStdHandle(STD_OUTPUT_HANDLE, h);
                }
            }
            if !err_ok {
                if let Some(h) = open(w!("CONOUT$"), 0xC000_0000) {
                    let _ = SetStdHandle(STD_ERROR_HANDLE, h);
                }
            }
        } else {
            if !out_ok {
                if let Some(h) = open(w!("NUL"), 0x4000_0000) {
                    let _ = SetStdHandle(STD_OUTPUT_HANDLE, h);
                }
            }
            if !err_ok {
                if let Some(h) = open(w!("NUL"), 0x4000_0000) {
                    let _ = SetStdHandle(STD_ERROR_HANDLE, h);
                }
            }
        }
    }
}
