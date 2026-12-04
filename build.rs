use std::env;

fn main() {
    println!("cargo:rerun-if-changed=assets/rdpmulti.rc");
    println!("cargo:rerun-if-changed=assets/logo/rdpmulti.ico");
    println!("cargo:rerun-if-changed=build.rs");

    // 资源只对 Windows 目标有意义；非 Windows 交叉检查时跳过。
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut res = winresource::WindowsResource::new();
    // 用自带 .rc 而非 set_icon，避免顺带写入 VERSIONINFO 等其他资源。
    res.set_resource_file("assets/rdpmulti.rc");
    // 只嵌入 rdpmulti 主程序，辅助 bin 保持原样。
    if let Err(e) = res.compile_for("rdpmulti") {
        panic!("图标资源编译失败：{e}");
    }
}
