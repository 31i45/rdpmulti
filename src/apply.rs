//! 执行期：读 plan → 校验 → 写 → 回读 → 报告。零网络、零符号。

use windows::core::w;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

use crate::errors::{AppError, AppResult};
use crate::host::{HostProfile, Verdict};
use crate::mem::ProcMem;
use crate::plan::Plan;
use crate::proc;

/// 串行化所有 apply：开机任务、手动 run_now 与其它 SYSTEM 调用不能交错写同一份映像。
struct ApplyGuard(HANDLE);

impl Drop for ApplyGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = ReleaseMutex(self.0);
            let _ = CloseHandle(self.0);
        }
    }
}

fn apply_lock() -> AppResult<ApplyGuard> {
    unsafe {
        let handle = CreateMutexW(None, false, w!("Global\\rdpmulti.apply"))
            .map_err(|e| AppError::Unsupported(format!("创建 apply 互斥体失败：{e}")))?;
        let wait = WaitForSingleObject(handle, 120_000);
        if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
            let _ = CloseHandle(handle);
            return Err(AppError::Unsupported(
                "另一个 apply 正在运行，等待超时；请稍后重试".into(),
            ));
        }
        Ok(ApplyGuard(handle))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub written: usize,
    pub total: usize,
    pub already: bool,
}

enum OpState {
    Pending,
    Applied,
}

pub fn require_system() -> AppResult<()> {
    if !proc::is_system() {
        return Err(AppError::Unsupported(
            "apply 需要 SYSTEM 身份（用计划任务或 psexec -s 运行）".into(),
        ));
    }
    Ok(())
}

pub fn run(host: &HostProfile, plan: &Plan) -> AppResult<Outcome> {
    require_system()?;
    let _lock = apply_lock()?;
    if let Verdict::Unsupported(m) = host.verdict() {
        return Err(AppError::Unsupported(m));
    }
    plan.validate(host, &host.module.pe)?;

    let pid = proc::ensure_term_service_running()?;
    match proc::process_name(pid) {
        Some(name) if name.eq_ignore_ascii_case("svchost.exe") => {}
        Some(name) => {
            return Err(AppError::Unsupported(format!(
                "承载 TermService 的进程 PID {pid} 是 {name}，不是 svchost.exe"
            )))
        }
        None => {
            return Err(AppError::Unsupported(format!(
                "无法确认 PID {pid} 的进程映像名"
            )))
        }
    }
    let module = proc::wait_module_loaded(pid, "termsrv.dll")?;
    if !proc::same_path(&module.path, &host.module.path) {
        return Err(AppError::Unsupported(format!(
            "进程里的 termsrv.dll 不是 System32 中的那个：{}",
            module.path
        )));
    }
    if module.size < host.module.size_of_image {
        return Err(AppError::Verify(format!(
            "内存映像大小 0x{:X} 小于磁盘 PE 的 0x{:X}，可能正在热修复",
            module.size, host.module.size_of_image
        )));
    }

    let mem = ProcMem::open(pid)?;
    verify_memory_image(&mem, module.base, host)?;

    // 第一遍：全部读取并判定，冲突就整次拒绝，一个字节都不写。
    let mut states = Vec::with_capacity(plan.ops.len());
    let mut pending = 0usize;
    for (i, op) in plan.ops.iter().enumerate() {
        let addr = module.base + op.rva() as u64;
        let current = mem.read(addr, op.byte_len())?;
        let target = op.target();
        let state = if current == target {
            OpState::Applied
        } else {
            match op.expect() {
                Some(exp) if exp == current => {
                    pending += 1;
                    OpState::Pending
                }
                Some(_) => {
                    return Err(AppError::Verify(format!(
                        "第 {} 项（RVA 0x{:X}）当前字节 {:02X?} 既不是期望也不是目标值",
                        i + 1,
                        op.rva(),
                        current
                    )))
                }
                None => {
                    return Err(AppError::Verify(format!(
                        "第 {} 项（RVA 0x{:X}）缺少 expect，拒绝覆盖未知字节",
                        i + 1,
                        op.rva()
                    )))
                }
            }
        };
        states.push(state);
    }

    if pending == 0 {
        return Ok(Outcome {
            written: 0,
            total: plan.ops.len(),
            already: true,
        });
    }

    // 第二遍：先冻结目标进程全部线程，再按顺序写；任何一项失败就逆序回滚。
    // 冻结窗口覆盖所有 op，避免线程执行到“写了一半”的指令流。
    let _frozen = proc::suspend_threads(pid)?;
    let mut done: Vec<(u64, Vec<u8>)> = Vec::new();
    for (i, op) in plan.ops.iter().enumerate() {
        if matches!(states[i], OpState::Applied) {
            continue;
        }
        let addr = module.base + op.rva() as u64;
        let original = match mem.read(addr, op.byte_len()) {
            Ok(v) => v,
            Err(e) => return Err(append(e, &rollback(&mem, &done))),
        };
        // 两遍之间如果内存被热补丁/其他实例改动，拒绝覆盖未知字节。
        if let Some(exp) = op.expect() {
            if original != exp {
                let e = AppError::Verify(format!(
                    "第 {} 项（RVA 0x{:X}）在写入前发生变化，已回滚",
                    i + 1,
                    op.rva()
                ));
                return Err(append(e, &rollback(&mem, &done)));
            }
        }
        if let Err(e) = mem.write_code(addr, &op.target()) {
            // WriteProcessMemory 可能部分写入；先尽量恢复原字节，再回滚已完成的项。
            let e = match mem.write_code(addr, &original) {
                Ok(()) => e,
                Err(restore) => AppError::Write(format!(
                    "{}；原字节恢复失败：{}",
                    e.message(),
                    restore.message()
                )),
            };
            return Err(append(e, &rollback(&mem, &done)));
        }
        done.push((addr, original));

        match mem.read(addr, op.byte_len()) {
            Ok(back) if back == op.target() => {}
            Ok(back) => {
                let e = AppError::Write(format!("第 {} 项回读不一致：{:02X?}", i + 1, back));
                return Err(append(e, &rollback(&mem, &done)));
            }
            Err(e) => return Err(append(e, &rollback(&mem, &done))),
        }
    }

    Ok(Outcome {
        written: done.len(),
        total: plan.ops.len(),
        already: false,
    })
}

fn rollback(mem: &ProcMem, done: &[(u64, Vec<u8>)]) -> Vec<String> {
    let mut failures = Vec::new();
    for (addr, bytes) in done.iter().rev() {
        if let Err(e) = mem.write_code(*addr, bytes) {
            failures.push(format!("回滚 0x{addr:X} 失败：{}", e.message()));
        }
    }
    failures
}

/// 把回滚失败附加到原始错误上，避免调用方误以为内存已完全恢复。
fn append(err: AppError, failures: &[String]) -> AppError {
    if failures.is_empty() {
        return err;
    }
    let message = format!(
        "{}；另外回滚未完全成功：{}",
        err.message(),
        failures.join("；")
    );
    match err {
        AppError::Usage(_) => AppError::Usage(message),
        AppError::Unsupported(_) => AppError::Unsupported(message),
        AppError::Verify(_) => AppError::Verify(message),
        AppError::Write(_) => AppError::Write(message),
    }
}

/// 磁盘 termsrv.dll 与 TermService 内存里映射的映像必须一致，
/// 否则热修复/更新后可能会把新 plan 的 RVA 写到旧映像上。
pub(crate) fn verify_memory_image(mem: &ProcMem, base: u64, host: &HostProfile) -> AppResult<()> {
    let hdr = mem.read(base, 0x200)?;
    let (timestamp, size_of_image, checksum) = pe_header_fields(&hdr)?;
    if timestamp != host.module.pe.timestamp
        || checksum != host.module.pe.checksum
        || size_of_image != host.module.pe.size_of_image
    {
        return Err(AppError::Verify(
            "运行中的 termsrv.dll 与磁盘文件不一致（可能刚更新或正在热修复），请重启后重试".into(),
        ));
    }
    Ok(())
}

/// 从内存 PE 头读取 (TimeDateStamp, SizeOfImage, CheckSum)。
/// 注意：coff 已经指向 COFF 头开头，TimeDateStamp 在 coff+4，不是 coff+8。
fn pe_header_fields(hdr: &[u8]) -> AppResult<(u32, u32, u32)> {
    if hdr.len() < 0x40 {
        return Err(AppError::Verify("内存 PE 头越界".into()));
    }
    let e_lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
    let sig = hdr
        .get(e_lfanew..e_lfanew + 4)
        .ok_or_else(|| AppError::Verify("内存 PE 头越界".into()))?;
    if sig != b"PE\0\0" {
        return Err(AppError::Verify("内存中不是有效的 PE 映像".into()));
    }
    let coff = e_lfanew + 4;
    let opt = coff + 20;
    if hdr.len() < opt + 68 {
        return Err(AppError::Verify("内存 PE 可选头不完整".into()));
    }
    let timestamp =
        u32::from_le_bytes([hdr[coff + 4], hdr[coff + 5], hdr[coff + 6], hdr[coff + 7]]);
    let size_of_image =
        u32::from_le_bytes([hdr[opt + 56], hdr[opt + 57], hdr[opt + 58], hdr[opt + 59]]);
    let checksum = u32::from_le_bytes([hdr[opt + 64], hdr[opt + 65], hdr[opt + 66], hdr[opt + 67]]);
    Ok((timestamp, size_of_image, checksum))
}

#[cfg(test)]
mod tests {
    use super::pe_header_fields;

    #[test]
    fn pe_header_fields_reads_coff_timestamp_not_symbol_table() {
        let mut hdr = vec![0u8; 0x200];
        let e_lfanew = 0x80usize;
        hdr[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        hdr[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        let coff = e_lfanew + 4;
        let opt = coff + 20;
        // TimeDateStamp 在 COFF+4；COFF+8 是 PointerToSymbolTable，通常为 0。
        hdr[coff + 4..coff + 8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        hdr[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        hdr[opt + 64..opt + 68].copy_from_slice(&0xABCD_EF01u32.to_le_bytes());
        assert_eq!(
            pe_header_fields(&hdr).unwrap(),
            (0x1234_5678, 0x2000, 0xABCD_EF01)
        );
    }
}
