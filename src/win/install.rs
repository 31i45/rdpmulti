//! 部署：复制 exe 与 plan 到 Program Files、收紧 ACL、注册 SYSTEM 开机任务；卸载时完整移除。

use std::path::{Path, PathBuf};

use super::{install_dir, installed_exe, installed_plan, sys, task, TASK_NAME};

pub fn staging_dir() -> PathBuf {
    super::data_dir().join("staging")
}

pub fn staging_plan() -> PathBuf {
    staging_dir().join("plan.json")
}

/// 只收紧 ProgramData\rdpmulti 与 staging 的 ACL，绝不动 ProgramData 根目录。
pub fn prepare_staging_dir() -> Result<(), String> {
    // 复用数据目录的属主检查与清理：避免预置的根目录被 ACL 递归“洗白”。
    super::env::ensure_data_dir()?;
    let dir = staging_dir();
    // 暂存目录是一次性的：上一次或他人留下的 plan 一律不作为信任输入。
    if dir.exists() {
        std::fs::remove_dir_all(&dir)
            .map_err(|e| format!("清空暂存目录 {} 失败：{e}", dir.display()))?;
    }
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
    // 先拒绝重解析点并收紧 ACL，再备份/复制；否则旧目录的宽松 ACL 可让备份或临时文件被链接劫持。
    sys::acl_restrict(&dir)?;

    let had_task = task::exists()?;
    let target_exe = installed_exe();
    let target_plan = installed_plan();
    // 升级前先备份旧 exe/plan；任一步失败都恢复成一组互相匹配的旧文件。
    let exe_backup = backup_file(&target_exe)?;
    let plan_backup = backup_file(&target_plan)?;
    let rollback = |exe_backup: Option<&Path>, plan_backup: Option<&Path>| {
        rollback_install(had_task, &target_exe, &target_plan, exe_backup, plan_backup);
    };

    if !same_path(&current, &target_exe) {
        progress("复制程序到 Program Files");
        if let Err(e) = copy_replace(&current, &target_exe) {
            rollback(exe_backup.as_deref(), plan_backup.as_deref());
            return Err(format!("复制程序到 {} 失败：{e}", target_exe.display()));
        }
    }

    if !same_path(&source_plan, &target_plan) {
        progress("复制补丁计划");
        if let Err(e) = copy_replace(&source_plan, &target_plan) {
            rollback(exe_backup.as_deref(), plan_backup.as_deref());
            return Err(format!("复制计划到 {} 失败：{e}", target_plan.display()));
        }
    }

    progress("收紧目录权限");
    if let Err(e) = sys::acl_restrict(&dir) {
        rollback(exe_backup.as_deref(), plan_backup.as_deref());
        return Err(e);
    }

    progress("注册 SYSTEM 开机任务");
    if let Err(e) = task::register(
        &target_exe.to_string_lossy(),
        &target_plan.to_string_lossy(),
    ) {
        rollback(exe_backup.as_deref(), plan_backup.as_deref());
        return Err(e);
    }

    let task_ok = match task::exists() {
        Ok(v) => v,
        Err(e) => {
            rollback(exe_backup.as_deref(), plan_backup.as_deref());
            return Err(e);
        }
    };
    if !target_exe.is_file() || !target_plan.is_file() || !task_ok {
        rollback(exe_backup.as_deref(), plan_backup.as_deref());
        return Err("安装后校验失败：程序、计划或开机任务缺失".into());
    }
    for backup in [&exe_backup, &plan_backup].into_iter().flatten() {
        let _ = std::fs::remove_file(backup);
    }
    if same_path(&source_plan, &staging_plan()) && !same_path(&source_plan, &target_plan) {
        let _ = std::fs::remove_file(&source_plan);
        let _ = std::fs::remove_dir(staging_dir());
    }
    Ok(dir)
}

/// 先写临时文件再原子替换，避免升级途中失败把已安装文件截断。
fn copy_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    let tmp = dst.with_extension("rdpmulti-new");
    if let Err(e) = std::fs::copy(src, &tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn backup_file(target: &Path) -> Result<Option<PathBuf>, String> {
    if !target.is_file() {
        return Ok(None);
    }
    let backup = target.with_extension("rdpmulti-bak");
    let _ = std::fs::remove_file(&backup);
    if let Err(e) = std::fs::copy(target, &backup) {
        let _ = std::fs::remove_file(&backup);
        return Err(format!("备份 {} 失败：{e}", target.display()));
    }
    Ok(Some(backup))
}

/// 安装中途失败时恢复到安装前的一组匹配文件；没有旧文件则删除新文件。
fn rollback_install(
    had_task: bool,
    target_exe: &Path,
    target_plan: &Path,
    exe_backup: Option<&Path>,
    plan_backup: Option<&Path>,
) {
    if !had_task {
        let _ = task::delete();
    }
    for (backup, target) in [(exe_backup, target_exe), (plan_backup, target_plan)] {
        match backup {
            Some(backup) => {
                let _ = std::fs::copy(backup, target);
            }
            None => {
                let _ = std::fs::remove_file(target);
            }
        }
    }
}

pub fn uninstall(progress: &dyn Fn(&str)) -> Result<String, String> {
    // 先清理不可信根目录/子项；属主不可信的旧状态不应阻塞卸载，也不应参与还原决策。
    super::env::ensure_data_dir()?;
    if super::env::load_state()?.is_some() {
        return Err("检测到尚未还原的 RDP/防火墙/账户记录，请先执行「清理环境」再卸载。".into());
    }
    super::env::clear_apply_error();
    progress("删除开机任务");
    task::delete()?;

    let dir = install_dir();
    let mut message = if !dir.exists() {
        "已删除开机任务；安装目录本来就不存在".to_string()
    } else {
        progress("删除安装文件");
        let current = std::env::current_exe().unwrap_or_default();
        let running_inside = current
            .parent()
            .is_some_and(|parent| same_path(parent, &dir));
        let exe = installed_exe();
        let plan = installed_plan();
        // 升级中断可能留下临时文件；它们会阻止空目录删除。
        for stale in [
            exe.with_extension("rdpmulti-new"),
            plan.with_extension("rdpmulti-new"),
            exe.with_extension("rdpmulti-bak"),
            plan.with_extension("rdpmulti-bak"),
        ] {
            if stale.exists() {
                let _ = std::fs::remove_file(stale);
            }
        }
        if running_inside {
            // 正在运行的程序文件无法删除：清掉计划文件，登记 exe 与目录在重启后删除。
            if plan.exists() {
                std::fs::remove_file(&plan)
                    .map_err(|e| format!("删除 {} 失败：{e}", plan.display()))?;
            }
            schedule_delete_on_reboot(&current)?;
            let _ = schedule_delete_on_reboot(&dir);
            "已删除开机任务与计划；当前正在运行的程序文件将在下次重启时自动删除".to_string()
        } else {
            for path in [&exe, &plan] {
                if path.exists() {
                    std::fs::remove_file(path)
                        .map_err(|e| format!("删除 {} 失败：{e}", path.display()))?;
                }
            }
            match std::fs::remove_dir(&dir) {
                Ok(()) => "已删除开机任务、安装文件与空目录".to_string(),
                Err(e) if e.raw_os_error() == Some(145) => {
                    "已删除开机任务、程序与计划；安装目录内还有其它文件，已保留".to_string()
                }
                Err(e) => return Err(format!("删除 {} 失败：{e}", dir.display())),
            }
        }
    };

    // 数据目录包含符号缓存、暂存 plan 与上一次 apply 错误；卸载必须一并清除。
    let data = super::data_dir();
    if data.exists() {
        if super::env::load_state()?.is_some() {
            return Err(
                "卸载过程中检测到新的状态记录，已停止删除缓存；请先执行「清理环境」。".into(),
            );
        }
        progress("删除缓存与暂存数据");
        if let Err(e) = sys::remove_dir_force(&data, None) {
            return Err(format!(
                "{message}；但删除缓存目录 {} 失败：{e}",
                data.display()
            ));
        }
        message.push_str("、缓存与暂存数据");
    }
    message.push('。');
    Ok(message)
}

fn same_path(a: &Path, b: &Path) -> bool {
    let ca = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ca.to_string_lossy()
        .eq_ignore_ascii_case(&cb.to_string_lossy())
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

#[cfg(test)]
mod tests {
    #[test]
    fn staging_stays_below_data_dir() {
        assert!(super::staging_dir().starts_with(super::super::data_dir()));
    }
}
