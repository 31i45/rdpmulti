//! 目标进程内存：读、写、改保护、挂起线程。这里不懂 plan 的语义。

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    FlushInstructionCache, ReadProcessMemory, WriteProcessMemory,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::Memory::{
    VirtualProtectEx, PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenThread, ResumeThread, SuspendThread, PROCESS_QUERY_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE, THREAD_SUSPEND_RESUME,
};

use crate::errors::{last_error, AppError, AppResult};

pub struct ProcMem {
    handle: HANDLE,
    pid: u32,
}

impl ProcMem {
    pub fn open(pid: u32) -> AppResult<Self> {
        crate::proc::enable_debug_privilege();
        let access =
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION;
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(AppError::Unsupported(format!(
                "{}（目标 PID {pid}）",
                last_error("打开进程")
            )));
        }
        Ok(Self { handle, pid })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn read(&self, addr: u64, len: usize) -> AppResult<Vec<u8>> {
        if len == 0 {
            return Err(AppError::Write("读取长度为 0".into()));
        }
        let mut buf = vec![0u8; len];
        let mut got = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                self.handle,
                addr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                len,
                &mut got,
            )
        };
        if ok == 0 || got != len {
            return Err(AppError::Write(format!(
                "{}（地址 0x{addr:X}，{len} 字节，实读 {got}）",
                last_error("ReadProcessMemory")
            )));
        }
        Ok(buf)
    }

    /// 写代码字节：挂起全部线程 → 改保护 → 写 → 刷指令缓存 → 还原保护 → 恢复线程。
    pub fn write_code(&self, addr: u64, bytes: &[u8]) -> AppResult<()> {
        if bytes.is_empty() || bytes.len() > 64 {
            return Err(AppError::Write("写入长度非法".into()));
        }
        let threads = suspend_threads(self.pid)?;
        let result = self.write_inner(addr, bytes);
        resume_threads(&threads);
        result
    }

    fn write_inner(&self, addr: u64, bytes: &[u8]) -> AppResult<()> {
        let mut old: PAGE_PROTECTION_FLAGS = 0;
        let ok = unsafe {
            VirtualProtectEx(
                self.handle,
                addr as *const c_void,
                bytes.len(),
                PAGE_EXECUTE_READWRITE,
                &mut old,
            )
        };
        if ok == 0 {
            return Err(AppError::Write(last_error("VirtualProtectEx")));
        }

        let mut written = 0usize;
        let ok = unsafe {
            WriteProcessMemory(
                self.handle,
                addr as *const c_void,
                bytes.as_ptr() as *const c_void,
                bytes.len(),
                &mut written,
            )
        };

        let mut restored: PAGE_PROTECTION_FLAGS = 0;
        let restore_ok = unsafe {
            VirtualProtectEx(
                self.handle,
                addr as *const c_void,
                bytes.len(),
                old,
                &mut restored,
            )
        };
        let flush_ok =
            unsafe { FlushInstructionCache(self.handle, addr as *const c_void, bytes.len()) };

        let restore_err = if restore_ok == 0 {
            Some(last_error("恢复内存保护"))
        } else {
            None
        };
        let flush_err = if flush_ok == 0 {
            Some(last_error("刷新指令缓存"))
        } else {
            None
        };

        if ok == 0 || written != bytes.len() {
            return Err(AppError::Write(format!(
                "{}（地址 0x{addr:X}，实写 {written}/{}）",
                last_error("WriteProcessMemory"),
                bytes.len()
            )));
        }
        if let Some(err) = restore_err {
            return Err(AppError::Write(format!("{err}（地址 0x{addr:X}）")));
        }
        if let Some(err) = flush_err {
            return Err(AppError::Write(format!("{err}（地址 0x{addr:X}）")));
        }
        Ok(())
    }
}

impl Drop for ProcMem {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

fn suspend_threads(pid: u32) -> AppResult<Vec<HANDLE>> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap.is_null() || snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(AppError::Write(last_error("枚举线程快照")));
        }
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        if Thread32First(snap, &mut entry) == 0 {
            let err = last_error("枚举线程");
            CloseHandle(snap);
            return Err(AppError::Write(err));
        }
        loop {
            if entry.th32OwnerProcessID == pid {
                let h = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if h.is_null() {
                    // 枚举与打开之间线程可能已退出，这不是错误。
                    let code = GetLastError();
                    if code != ERROR_INVALID_PARAMETER {
                        resume_threads(&out);
                        CloseHandle(snap);
                        return Err(AppError::Write(format!(
                            "打开目标线程失败（Win32 错误 {code}）"
                        )));
                    }
                } else if SuspendThread(h) == u32::MAX {
                    let code = GetLastError();
                    CloseHandle(h);
                    if code != ERROR_INVALID_PARAMETER {
                        resume_threads(&out);
                        CloseHandle(snap);
                        return Err(AppError::Write(format!(
                            "挂起目标线程失败（Win32 错误 {code}）"
                        )));
                    }
                } else {
                    out.push(h);
                }
            }
            if Thread32Next(snap, &mut entry) == 0 {
                break;
            }
        }
        CloseHandle(snap);
    }
    if out.is_empty() {
        return Err(AppError::Write("目标进程没有可挂起的线程".into()));
    }
    Ok(out)
}

fn resume_threads(threads: &[HANDLE]) {
    for h in threads.iter().rev() {
        unsafe {
            ResumeThread(*h);
            CloseHandle(*h);
        }
    }
}
