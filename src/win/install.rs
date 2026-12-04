//! 部署：复制 exe 与 plan 到 Program Files、收紧 ACL、注册 SYSTEM 开机任务；卸载时完整移除。

use std::path::{Path, PathBuf};

use super::{install_dir, installed_exe, installed_plan, sys, task, TASK_NAME};

pub fn plan_source_for_gui() -> PathBuf {
    // 已安装时直接维护安装目录里的 plan；未安装时放在当前 exe 同目录，随后随安装一起复制。
    if installed_exe().is_file() {
        installed_plan()
    } else {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("plan.json")))
            .unwrap_or_else(|| PathBuf::from("plan.json"))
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

    let target_exe = installed_exe();
    if current != target_exe {
        progress("复制程序到 Program Files");
        std::fs::copy(&current, &target_exe)
            .map_err(|e| format!("复制程序到 {} 失败：{e}", target_exe.display()))?;
    }

    let target_plan = installed_plan();
    if source_plan != target_plan {
        progress("复制补丁计划");
        std::fs::copy(&source_plan, &target_plan)
            .map_err(|e| format!("复制计划到 {} 失败：{e}", target_plan.display()))?;
    }

    progress("收紧目录权限");
    sys::acl_restrict(&dir)?;

    progress("注册 SYSTEM 开机任务");
    task::register(
        &target_exe.to_string_lossy(),
        &target_plan.to_string_lossy(),
    )?;

    if !target_exe.is_file() || !target_plan.is_file() || !task::exists() {
        return Err("安装后校验失败：程序、计划或开机任务缺失".into());
    }
    Ok(dir)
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
