//! 统一错误类型与退出码映射。退出码即接口。

use std::fmt;

#[derive(Debug)]
pub enum AppError {
    /// 参数错误 —— 1
    Usage(String),
    /// 当前主机/环境不支持，或前置条件不满足 —— 2
    Unsupported(String),
    /// 校验失败：身份不符、字节不符、越界 —— 4
    Verify(String),
    /// 写入或回读失败 —— 3
    Write(String),
}

pub type AppResult<T> = std::result::Result<T, AppError>;

impl AppError {
    pub fn code(&self) -> i32 {
        match self {
            AppError::Usage(_) => 1,
            AppError::Unsupported(_) => 2,
            AppError::Write(_) => 3,
            AppError::Verify(_) => 4,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            AppError::Usage(m)
            | AppError::Unsupported(m)
            | AppError::Verify(m)
            | AppError::Write(m) => m,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for AppError {}

pub fn last_error(ctx: &str) -> String {
    let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    format!("{ctx} 失败（Win32 错误 {code}）")
}
