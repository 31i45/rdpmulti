//! 部署：复制 exe 与 plan 到 Program Files、收紧 ACL、注册 SYSTEM 开机任务；卸载时完整移除。

use std::path::{Path, PathBuf};

use super::{install_dir, installed_exe, installed_plan, sys, task, TASK_NAME};

pub fn staging_dir() -> PathBuf {
    super::program_data().join("staging")
}

pub fn staging_plan() -> PathBuf {
    staging_dir().join("plan.json")
}

/// 只收紧 ProgramData\rdpmulti\staging 的 ACL，避免改动 ProgramData 根目录的继承权限。
pub fn prepare_staging_dir() -> Result<(), String> {
    let root = super::program_data();
    std::fs::create_dir_all(&root).map_err(|e| format!("创建 {} 失败：{e}", root.display()))?;
    sys::acl_restrict(&root)?;
    let dir = staging_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建 {} 失败：{e}", dir.display()))?;
    sys::acl_restrict(&dir)
}

pub fn plan_source_for_gui() -> PathBuf {
    // 已安装时直接维护安装目录里的 plan；未安装时先写入受保护的暂存目录，再随安装复制。
    if installed_exe().is_file() {
        installed_plan()
    } else {
        staging_plan()
    }
}

pub fn install(progress: &dyn Fn(&str)) -> Result<PathBuf, String> {
    let current = std::env::current_exe().map_err(|e| format!("定位当前程序失败：{e}"))?;
    let source_plan = plan_source_for_gui();
    if !source_plan.is_file() {
        return Err(format!(
            "缺少计划文件 {}，请先定位补丁点",
            source_plan.display()
        ));
    }

    let dir = install_dir();
    progress("创建安装目录");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建 {} 失败：{e}", dir.display()))?;

    let had_task = task::exists();
    let mut copied_exe = false;
    let mut copied_plan = false;

    let target_exe = installed_exe();
    let exe_existed = target_exe.is_file();
    if current != target_exe {
        progress("复制程序到 Program Files");
        if let Err(e) = std::fs::copy(&current, &target_exe) {
            rollback_install(had_task, copied_exe && !exe_existed, copied_plan);
            return Err(format!("复制程序到 {} 失败：{e}", target_exe.display()));
        }
        copied_exe = true;
    }

    let target_plan = installed_plan();
    let plan_existed = target_plan.is_file();
    if source_plan != target_plan {
        progress("复制补丁计划");
        if let Err(e) = std::fs::copy(&source_plan, &target_plan) {
            rollback_install(
                had_task,
                copied_exe && !exe_existed,
                copied_plan && !plan_existed,
            );
            return Err(format!("复制计划到 {} 失败：{e}", target_plan.display()));
        }
        copied_plan = true;
    }
    let remove_exe = copied_exe && !exe_existed;
    let remove_plan = copied_plan && !plan_existed;

    progress("收紧目录权限");
    if let Err(e) = sys::acl_restrict(&dir) {
        rollback_install(had_task, remove_exe, remove_plan);
        return Err(e);
    }

    progress("注册 SYSTEM 开机任务");
    if let Err(e) = task::register(
        &target_exe.to_string_lossy(),
        &target_plan.to_string_lossy(),
    ) {
        rollback_install(had_task, remove_exe, remove_plan);
        return Err(e);
    }

    if !target_exe.is_file() || !target_plan.is_file() || !task::exists() {
        rollback_install(had_task, remove_exe, remove_plan);
        return Err("安装后校验失败：程序、计划或开机任务缺失".into());
    }
    if source_plan == staging_plan() && source_plan != target_plan {
        let _ = std::fs::remove_file(&source_plan);
        let _ = std::fs::remove_dir(staging_dir());
    }
    Ok(dir)
}

/// 安装中途失败时尽量回到安装前的状态；已有任务时保留旧任务与文件，避免把可用安装删坏。
fn rollback_install(had_task: bool, copied_exe: bool, copied_plan: bool) {
    if !had_task {
        let _ = task::delete();
    }
    if copied_plan {
        let _ = std::fs::remove_file(installed_plan());
    }
    if copied_exe {
        let _ = std::fs::remove_file(installed_exe());
    }
}

pub fn uninstall(progress: &dyn Fn(&str)) -> Result<String, String> {
    progress("删除开机任务");
    task::delete()?;

    let dir = install_dir();
    if !dir.exists() {
        return Ok("已删除开机任务；安装目录本来就不存在。".into());
    }

    progress("删除安装文件");
    let current = std::env::current_exe().unwrap_or_default();
    let running_inside = current.parent() == Some(dir.as_path());
    if running_inside {
        // 正在运行的程序文件无法删除：先清掉同目录其它文件，再把自身登记为重启后删除。
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path != current {
                    if path.is_dir() {
                        let _ = std::fs::remove_dir_all(&path);
                    } else {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
        let _ = schedule_delete_on_reboot(&current);
        Ok("已删除开机任务与其它文件；当前正在运行的程序文件将在下次重启时自动删除。".into())
    } else {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("删除 {} 失败：{e}", dir.display()))?;
        Ok("已删除开机任务与安装目录。".into())
    }
}

fn schedule_delete_on_reboot(path: &Path) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
    let mut w: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
    w.push(0);
    let ok = unsafe { MoveFileExW(w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if ok == 0 {
        return Err(format!(
            "登记重启删除失败：{}",
            sys::last_error("MoveFileExW")
        ));
    }
    Ok(())
}

pub fn task_command_text() -> String {
    format!(
        r#""{}" apply --plan "{}""#,
        installed_exe().display(),
        installed_plan().display()
    )
}

pub fn details_text() -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "程序：{}\n",
        std::env::current_exe().unwrap_or_default().display()
    ));
    out.push_str(&format!("安装目录：{}\n", install_dir().display()));
    out.push_str(&format!(
        "开机任务：{} · {}\n",
        TASK_NAME,
        task::state_text()
    ));
    out.push_str(&format!("任务命令：{}\n\n", task_command_text()));

    let plan_path = plan_source_for_gui();
    match crate::plan::Plan::load(&plan_path) {
        Ok(plan) => {
            out.push_str(&format!("计划：{}\n", plan_path.display()));
            out.push_str(&format!("构建：{} · {}\n", plan.build, plan.arch));
            out.push_str(&format!("定位：{}\n", plan.locator));
            out.push_str(&format!("SHA-256：{}\n", plan.sha256));
            out.push_str(&format!("补丁点：{} 项\n", plan.ops.len()));
            for (i, op) in plan.ops.iter().enumerate() {
                let target = op
                    .target()
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str(&format!(
                    "  {}. {}  RVA 0x{:X}  → {}\n",
                    i + 1,
                    op.kind_name(),
                    op.rva(),
                    target
                ));
            }
        }
        Err(e) => {
            out.push_str(&format!(
                "计划：{}（{}）\n",
                plan_path.display(),
                e.message()
            ));
        }
    }

    out.push_str("\n网络：只有“定位补丁点”会访问微软符号服务器 msdl.microsoft.com；\n");
    out.push_str("      执行补丁（apply）完全离线。程序没有自动更新通道。\n");
    out.push_str(
        "内存：只修改 TermService 进程中 termsrv.dll 的运行期字节，不修改文件与注册表。\n",
    );
    out
}
