//! 原子落盘：随机临时名 + `CREATE_NEW` + 同目录改名。
//!
//! 旧实现使用固定 `*.tmp` 名称，预置硬链接/符号链接的普通用户可以诱导
//! 提权进程或 SYSTEM 任务写到链接目标。这里临时文件必须由本次调用独占创建，
//! 失败就换名重试，绝不跟随已有路径。

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_else(|| "data".into());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    target.with_file_name(format!(
        ".{name}.{}.{nanos}.{seq}.rdpmulti-tmp",
        std::process::id()
    ))
}

/// 创建一个独占的临时文件，返回路径与句柄。
pub(crate) fn create_temp(target: &Path) -> io::Result<(PathBuf, std::fs::File)> {
    let mut last = None;
    for _ in 0..8 {
        let tmp = temp_path(target);
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "无法创建临时文件")))
}

/// 用临时文件替换目标；目标若是链接，只替换链接本身。
pub(crate) fn commit(tmp: &Path, target: &Path) -> io::Result<()> {
    let result = std::fs::rename(tmp, target);
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

/// 写入并替换 `target`。
pub fn write(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let (tmp, mut file) = create_temp(target)?;
    let result = file
        .write_all(bytes)
        .and_then(|_| file.sync_all())
        .and_then(|_| {
            drop(file);
            commit(&tmp, target)
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
