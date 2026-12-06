//! 构建脚本：除了 Tauri 的常规步骤，还决定可执行文件的权限清单。
//!
//! 服务的命名管道默认只允许 SYSTEM 和 Administrators 连接，所以发布版界面必须提升权限
//! 运行（`requireAdministrator`，启动时弹 UAC）。调试版保持 `asInvoker`，这样 `tauri dev`
//! 可以在普通终端里跑，去连以开发模式启动的服务。
//!
//! 需要临时改变这个默认行为时设置环境变量 `SKYNET_APP_ELEVATE`：
//! `1` 强制要求管理员，`0` 强制不要求。

fn main() {
    println!("cargo:rerun-if-env-changed=SKYNET_APP_ELEVATE");

    let release = std::env::var("PROFILE").is_ok_and(|profile| profile == "release");
    let elevate = match std::env::var("SKYNET_APP_ELEVATE").ok().as_deref() {
        Some("1") => true,
        Some("0") => false,
        _ => release,
    };
    let level = if elevate {
        "requireAdministrator"
    } else {
        "asInvoker"
    };

    let windows = tauri_build::WindowsAttributes::new().app_manifest(app_manifest(level));
    let attributes = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attributes).expect("tauri-build 失败");
}

/// 应用程序清单。Common-Controls v6 的依赖是 Tauri（对话框等）需要的，
/// 自己提供清单时必须保留，否则程序启动时就会因为找不到入口点而失败。
fn app_manifest(level: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{level}" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 10 / 11 -->
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}" />
    </application>
  </compatibility>
</assembly>
"#
    )
}
