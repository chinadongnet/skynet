//! 把 C 头文件编进一个小探针库，让 `tests/layout.rs` 能拿到 C 编译器眼里的
//! 结构体大小、字段偏移、IOCTL 码和哈希结果，与 Rust 侧的定义逐项比对。
//!
//! 探针只在 Windows + MSVC 上编译；其他平台上没有 `windows.h`，测试会自动跳过。

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=probe/layout_probe.c");
    println!("cargo:rerun-if-changed=../../driver/include/skynet_proto.h");
    println!("cargo:rustc-check-cfg=cfg(skynet_layout_probe)");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    cc::Build::new()
        .file("probe/layout_probe.c")
        .include("../../driver/include")
        .flag("/utf-8")
        .warnings(true)
        .compile("skynet_layout_probe");

    println!("cargo:rustc-cfg=skynet_layout_probe");
}
