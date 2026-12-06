use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Serialize;

pub const MS_PER_DAY: i64 = 86_400_000;

/// 时间戳所在的 UTC 日序号（1970-01-01 为 0）。
pub fn day_index(ts_ms: i64) -> i64 {
    ts_ms.div_euclid(MS_PER_DAY)
}

/// 日序号对应的 `YYYY-MM-DD`。
pub fn day_name(day: i64) -> String {
    // Howard Hinnant 的 civil_from_days 算法。
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DD` 对应的日序号。
pub fn parse_day_name(name: &str) -> Option<i64> {
    let mut parts = name.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// 目录下所有文件的总大小。读不到的条目按 0 计。
pub fn dir_size(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => dir_size(&entry.path()),
            Ok(meta) => meta.len(),
            Err(_) => 0,
        })
        .sum()
}

/// 把路径写进 SQL 字符串字面量：统一用正斜杠，并转义单引号。
pub fn sql_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").replace('\'', "''")
}

/// 枚举在库里按它的 JSON 名字（snake_case）保存。
pub fn enum_to_str<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        _ => String::new(),
    }
}

/// 库里的名字还原成枚举；认不出来的（例如新版本写的值）退回默认值。
pub fn enum_from_str<T: DeserializeOwned + Default>(text: &str) -> T {
    serde_json::from_value(serde_json::Value::String(text.to_owned())).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_names_round_trip() {
        assert_eq!(day_name(0), "1970-01-01");
        assert_eq!(day_name(day_index(951_782_400_000)), "2000-02-29");
        assert_eq!(day_name(day_index(1_796_428_800_000)), "2026-12-05");
        assert_eq!(day_name(-1), "1969-12-31");

        for day in [-100_000, -1, 0, 1, 59, 60, 365, 11_016, 20_792, 60_000] {
            assert_eq!(parse_day_name(&day_name(day)), Some(day), "day {day}");
        }
        assert_eq!(parse_day_name("2026-13-01"), None);
        assert_eq!(parse_day_name("garbage"), None);
    }

    #[test]
    fn day_index_handles_boundaries() {
        assert_eq!(day_index(0), 0);
        assert_eq!(day_index(MS_PER_DAY - 1), 0);
        assert_eq!(day_index(MS_PER_DAY), 1);
        assert_eq!(day_index(-1), -1);
    }

    #[test]
    fn enums_use_their_json_names() {
        use skynet_ipc::{FlowAction, Protocol};
        assert_eq!(enum_to_str(&FlowAction::Blocked), "blocked");
        assert_eq!(enum_from_str::<Protocol>("udp"), Protocol::Udp);
        assert_eq!(enum_from_str::<Protocol>("???"), Protocol::Tcp);
    }
}
