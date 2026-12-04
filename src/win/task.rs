//! 计划任务：以 SYSTEM 身份在开机 30 秒后执行 `apply`，并支持立即触发与查询。

use windows::core::{Interface, BSTR};
use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};
use windows::Win32::System::TaskScheduler::{
    IBootTrigger, IExecAction, IRegisteredTask, ITaskService, TaskScheduler, TASK_ACTION_EXEC,
    TASK_CREATE_OR_UPDATE, TASK_INSTANCES_IGNORE_NEW, TASK_LOGON_SERVICE_ACCOUNT,
    TASK_RUNLEVEL_HIGHEST, TASK_STATE_QUEUED, TASK_STATE_RUNNING, TASK_TRIGGER_BOOT,
};
use windows::Win32::System::Variant::VARIANT;

use super::TASK_NAME;

fn service() -> Result<ITaskService, String> {
    unsafe {
        let svc: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_ALL)
            .map_err(|e| format!("连接计划任务服务失败（0x{:08X}）", e.code().0))?;
        svc.Connect(
            &VARIANT::default(),
            &VARIANT::default(),
            &VARIANT::default(),
            &VARIANT::default(),
        )
        .map_err(|e| format!("连接计划任务服务失败（0x{:08X}）", e.code().0))?;
        Ok(svc)
    }
}

fn root() -> Result<windows::Win32::System::TaskScheduler::ITaskFolder, String> {
    let svc = service()?;
    unsafe {
        svc.GetFolder(&BSTR::from("\\"))
            .map_err(|e| format!("打开计划任务根目录失败（0x{:08X}）", e.code().0))
    }
}

pub fn exists() -> Result<bool, String> {
    let root = root()?;
    match unsafe { root.GetTask(&BSTR::from(TASK_NAME)) } {
        Ok(_) => Ok(true),
        Err(e) => {
            let hr = e.code().0 as u32;
            // 0x80070002 / 0x80070490：任务确实不存在。
            if hr == 0x8007_0002 || hr == 0x8007_0490 {
                Ok(false)
            } else {
                Err(format!("查询计划任务失败（0x{hr:08X}）"))
            }
        }
    }
}

pub fn register(exe: &str, plan: &str) -> Result<(), String> {
    let svc = service()?;
    unsafe {
        let task = svc
            .NewTask(0)
            .map_err(|e| format!("创建计划任务失败（0x{:08X}）", e.code().0))?;
        let root = svc
            .GetFolder(&BSTR::from("\\"))
            .map_err(|e| format!("打开计划任务根目录失败（0x{:08X}）", e.code().0))?;

        let actions = task
            .Actions()
            .map_err(|e| format!("读取任务动作失败（0x{:08X}）", e.code().0))?;
        let action = actions
            .Create(TASK_ACTION_EXEC)
            .map_err(|e| format!("创建任务动作失败（0x{:08X}）", e.code().0))?;
        let exec: IExecAction = action
            .cast()
            .map_err(|e| format!("转换任务动作失败（0x{:08X}）", e.code().0))?;
        let args = format!("apply --plan \"{plan}\"");
        exec.SetPath(&BSTR::from(exe))
            .map_err(|e| format!("设置任务程序失败（0x{:08X}）", e.code().0))?;
        exec.SetArguments(&BSTR::from(args.as_str()))
            .map_err(|e| format!("设置任务参数失败（0x{:08X}）", e.code().0))?;

        let triggers = task
            .Triggers()
            .map_err(|e| format!("读取任务触发器失败（0x{:08X}）", e.code().0))?;
        let trigger = triggers
            .Create(TASK_TRIGGER_BOOT)
            .map_err(|e| format!("创建开机触发器失败（0x{:08X}）", e.code().0))?;
        let boot: IBootTrigger = trigger
            .cast()
            .map_err(|e| format!("转换开机触发器失败（0x{:08X}）", e.code().0))?;
        boot.SetDelay(&BSTR::from("PT30S"))
            .map_err(|e| format!("设置开机延迟失败（0x{:08X}）", e.code().0))?;

        let principal = task
            .Principal()
            .map_err(|e| format!("读取任务身份失败（0x{:08X}）", e.code().0))?;
        principal
            .SetUserId(&BSTR::from("SYSTEM"))
            .map_err(|e| format!("设置 SYSTEM 身份失败（0x{:08X}）", e.code().0))?;
        principal
            .SetLogonType(TASK_LOGON_SERVICE_ACCOUNT)
            .map_err(|e| format!("设置服务账户登录失败（0x{:08X}）", e.code().0))?;
        principal
            .SetRunLevel(TASK_RUNLEVEL_HIGHEST)
            .map_err(|e| format!("设置最高权限失败（0x{:08X}）", e.code().0))?;

        let settings = task
            .Settings()
            .map_err(|e| format!("读取任务设置失败（0x{:08X}）", e.code().0))?;
        let _ = settings.SetDisallowStartIfOnBatteries(VARIANT_FALSE);
        let _ = settings.SetStopIfGoingOnBatteries(VARIANT_FALSE);
        let _ = settings.SetStartWhenAvailable(VARIANT_TRUE);
        let _ = settings.SetExecutionTimeLimit(&BSTR::from("PT5M"));
        let _ = settings.SetMultipleInstances(TASK_INSTANCES_IGNORE_NEW);

        root.RegisterTaskDefinition(
            &BSTR::from(TASK_NAME),
            &task,
            TASK_CREATE_OR_UPDATE.0,
            &VARIANT::default(),
            &VARIANT::default(),
            TASK_LOGON_SERVICE_ACCOUNT,
            &VARIANT::default(),
        )
        .map_err(|e| format!("注册计划任务失败（0x{:08X}）", e.code().0))?;
    }
    Ok(())
}

pub fn delete() -> Result<(), String> {
    let root = root()?;
    unsafe {
        match root.DeleteTask(&BSTR::from(TASK_NAME), 0) {
            Ok(()) => Ok(()),
            Err(e) if e.code().0 as u32 == 0x8007_0002 => Ok(()), // 文件/任务不存在
            Err(e) => Err(format!("删除计划任务失败（0x{:08X}）", e.code().0)),
        }
    }
}

fn get() -> Result<IRegisteredTask, String> {
    let root = root()?;
    unsafe {
        root.GetTask(&BSTR::from(TASK_NAME))
            .map_err(|_| "计划任务尚未注册".to_string())
    }
}

/// 立即运行任务，返回运行前的 LastRunTime，供 wait_started 判断任务确实已启动。
pub fn run_now() -> Result<f64, String> {
    let task = get()?;
    let before = unsafe { task.LastRunTime().unwrap_or(0.0) };
    unsafe {
        match task.Run(&VARIANT::default()) {
            Ok(_) => Ok(before),
            // 任务已在运行：直接等待即可
            Err(e) if matches!(e.code().0 as u32, 0x8004_1309 | 0x8004_1300) => Ok(before),
            Err(e) => Err(format!("启动计划任务失败（0x{:08X}）", e.code().0)),
        }
    }
}

/// 等待任务真正进入运行状态，避免 Run 返回后立刻读取到上一次的结果。
pub fn wait_started(before: f64, timeout: std::time::Duration) -> Result<(), String> {
    let task = get()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let state = unsafe {
            task.State()
                .map_err(|e| format!("查询计划任务状态失败（0x{:08X}）", e.code().0))?
        };
        let last = unsafe { task.LastRunTime().ok() };
        if state == TASK_STATE_RUNNING
            || state == TASK_STATE_QUEUED
            || last.is_some_and(|t| t > before)
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err("计划任务未能在 10 秒内启动".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

pub fn wait_idle(timeout: std::time::Duration) -> Result<(), String> {
    let task = get()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let state = unsafe {
            task.State()
                .map_err(|e| format!("查询计划任务状态失败（0x{:08X}）", e.code().0))?
        };
        if state != TASK_STATE_RUNNING && state != TASK_STATE_QUEUED {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err("等待计划任务结束超时".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

pub fn last_result() -> Option<i32> {
    get().ok().and_then(|t| unsafe { t.LastTaskResult().ok() })
}

pub fn state_text() -> &'static str {
    match exists() {
        Ok(false) => "未注册",
        Ok(true) => match get() {
            Ok(task) => {
                match unsafe { task.Enabled() } {
                    Ok(v) if !v.as_bool() => return "已禁用",
                    Err(_) => return "状态未知",
                    _ => {}
                }
                match unsafe { task.State() } {
                    Ok(s) if s == TASK_STATE_RUNNING => "运行中",
                    Ok(_) => "已注册",
                    Err(_) => "状态未知",
                }
            }
            Err(_) => "状态未知",
        },
        Err(_) => "状态未知",
    }
}
