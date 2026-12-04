#![windows_subsystem = "windows"]

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.first().is_some_and(|a| a == "--gui") {
        rdpmulti::gui::run()
    } else {
        // 计划任务或命令行调用：有父控制台就接回，没有就写入 NUL。
        rdpmulti::console::attach_or_null();
        rdpmulti::run()
    }
}
