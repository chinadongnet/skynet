//! 设置的规范化与持久化。

use std::path::Path;

use anyhow::{Context, Result};
use skynet_ipc::Settings;
use skynet_proto::{MAX_REDIRECT_APPS, MAX_REDIRECT_PORTS};

/// 把设置里的各个值收到合法范围内。界面提交什么都不会让服务进入奇怪的状态。
pub fn normalize(mut settings: Settings) -> Settings {
    settings.pend_timeout_secs = settings.pend_timeout_secs.clamp(1, 300);

    let tls = &mut settings.tls;
    tls.ports.retain(|&port| port != 0);
    tls.ports.sort_unstable();
    tls.ports.dedup();

    // 即使从旧文件载入，也不能把无效的排除项归一化成“解密全部”。
    let has_blank = tls.apps.iter().any(|path| path.trim().is_empty());
    tls.apps = dedup_trimmed(std::mem::take(&mut tls.apps), true);
    if has_blank {
        tls.apps.push(String::new());
    }
    tls.bypass_hosts = dedup_trimmed(std::mem::take(&mut tls.bypass_hosts), true)
        .into_iter()
        .map(|host| host.to_ascii_lowercase())
        .collect();
    tls.body_limit_bytes = tls.body_limit_bytes.clamp(4 * 1024, 16 * 1024 * 1024);

    let retention = &mut settings.retention;
    retention.flow_hot_days = retention.flow_hot_days.clamp(1, 3650);
    retention.flow_archive_days = retention.flow_archive_days.min(36500);
    retention.plaintext_days = retention.plaintext_days.clamp(1, 3650);
    retention.plaintext_max_mb = retention.plaintext_max_mb.clamp(16, 1024 * 1024);

    settings
}

/// 绝不截掉名单的尾部，尤其是“所有程序，列表里的除外”。
pub(crate) fn validate_scope(settings: &Settings) -> Result<()> {
    let tls = &settings.tls;
    anyhow::ensure!(
        !tls.apps.iter().any(|path| path.trim().is_empty()),
        "解密程序列表中存在空路径"
    );
    anyhow::ensure!(
        tls.ports.len() <= MAX_REDIRECT_PORTS,
        "解密端口最多 {MAX_REDIRECT_PORTS} 个"
    );
    anyhow::ensure!(
        tls.apps.len() <= MAX_REDIRECT_APPS,
        "解密程序列表最多 {MAX_REDIRECT_APPS} 项"
    );
    anyhow::ensure!(!tls.enabled || !tls.ports.is_empty(), "开启解密至少需要一个有效端口");
    Ok(())
}

/// 去掉首尾空白、空项和重复项（可选地不区分大小写），保持原来的顺序。
fn dedup_trimmed(items: Vec<String>, ignore_case: bool) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    items
        .into_iter()
        .map(|item| item.trim().to_owned())
        .filter(|item| !item.is_empty())
        .filter(|item| {
            seen.insert(if ignore_case {
                item.to_lowercase()
            } else {
                item.clone()
            })
        })
        .collect()
}

/// 读取设置。文件不存在时用默认值；文件损坏时报错而不是悄悄换成默认值——
/// 否则"断网保护"之类的设置会在用户不知情的情况下被重置。
pub fn load(path: &Path) -> Result<Settings> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let settings: Settings = serde_json::from_slice(&bytes)
                .with_context(|| format!("设置文件 {} 格式不对", path.display()))?;
            Ok(normalize(settings))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(error) => Err(error).with_context(|| format!("读取 {} 失败", path.display())),
    }
}

pub fn save(path: &Path, settings: &Settings) -> Result<()> {
    crate::util::write_json_atomic(path, settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skynet_ipc::Mode;

    #[test]
    fn out_of_range_values_are_clamped() {
        let mut settings = Settings::default();
        settings.pend_timeout_secs = 0;
        settings.tls.ports = vec![443, 0, 8443, 443];
        settings.tls.ports.extend(1000..1100);
        settings.tls.apps = vec![" C:\\a.exe ".into(), "c:\\A.EXE".into(), String::new()];
        settings.tls.bypass_hosts = vec!["*.Bank.example".into(), "*.bank.example".into()];
        settings.tls.body_limit_bytes = 1;
        settings.retention.flow_hot_days = 0;
        settings.retention.plaintext_days = 0;
        settings.retention.plaintext_max_mb = 0;

        let normalized = normalize(settings);
        assert_eq!(normalized.pend_timeout_secs, 1);
        assert_eq!(normalized.tls.ports.len(), 102);
        assert!(validate_scope(&normalized).is_err());
        assert_eq!(&normalized.tls.ports[..3], &[443, 1000, 1001]);
        assert_eq!(normalized.tls.apps, ["C:\\a.exe", ""]);
        assert_eq!(normalized.tls.bypass_hosts, ["*.bank.example"]);
        assert_eq!(normalized.tls.body_limit_bytes, 4096);
        assert_eq!(normalized.retention.flow_hot_days, 1);
        assert_eq!(normalized.retention.plaintext_days, 1);
        assert_eq!(normalized.retention.plaintext_max_mb, 16);

        assert_eq!(normalize(Settings::default()), Settings::default(), "默认值本身就是规范的");
    }

    #[test]
    fn load_and_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        assert_eq!(load(&path).unwrap(), Settings::default());

        let mut settings = Settings::default();
        settings.mode = Mode::Block;
        settings.tls.enabled = true;
        save(&path, &settings).unwrap();
        assert_eq!(load(&path).unwrap(), settings);

        std::fs::write(&path, b"{ not json").unwrap();
        assert!(load(&path).is_err(), "损坏的设置文件要报错");
    }
}
