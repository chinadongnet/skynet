//! 启动时通过 Windows 的 MSFT_DNSClientCache 读取本机缓存。
//! 直接取已解析的地址，避免枚举后再次查询时返回空记录。此处不发网络请求。
use std::net::IpAddr;
use std::time::Duration;

use windows::core::{w, BSTR, PCWSTR};
use windows::Win32::System::{
    Com::{
        CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
    },
    Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
    Variant::VARIANT,
    Wmi::{
        IWbemClassObject, IWbemLocator, WbemLocator, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
        WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
    },
};

use crate::names::DnsAnswer;

const MAX_RECORDS: usize = 4096;
const MAX_NAME_CHARS: usize = 253;

fn clean_name(raw: &[u16]) -> Option<String> {
    let name = String::from_utf16(raw).ok()?;
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let acceptable = !name.is_empty()
        && name.len() <= MAX_NAME_CHARS
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    acceptable.then_some(name)
}

fn answer(entry: &[u16], data: &str, kind: u32, ttl: u32) -> Option<DnsAnswer> {
    let name = clean_name(entry)?;
    let ip: IpAddr = data.parse().ok()?;
    if ttl == 0 || !matches!((kind, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))) {
        return None;
    }
    Some(DnsAnswer {
        name,
        addresses: vec![ip],
    })
}

fn parse_row(row: &IWbemClassObject) -> Option<DnsAnswer> {
    let field = |key: PCWSTR| {
        let mut value = VARIANT::default();
        // SAFETY: 字段名为静态宽字符串，VARIANT 独占且在离开作用域时释放。
        unsafe { row.Get(key, 0, &mut value, None, None).ok()? };
        Some(value)
    };
    let entry = BSTR::try_from(&field(w!("Entry"))?).ok()?;
    let data = BSTR::try_from(&field(w!("Data"))?).ok()?;
    let kind = u32::try_from(&field(w!("Type"))?).ok()?;
    let ttl = u32::try_from(&field(w!("TimeToLive"))?).ok()?;
    answer(&entry, &data.to_string(), kind, ttl)
}

fn query_cache() -> windows::core::Result<Vec<DnsAnswer>> {
    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            // SAFETY: 仅在本线程成功初始化之后创建，晚于所有 COM 对象释放。
            unsafe { CoUninitialize() };
        }
    }
    // SAFETY: COM 接口、枚举器和结果全部限制在这个线程。只查本机固定命名空间。
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let _guard = ComGuard;
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
        let empty = BSTR::new();
        let service = locator.ConnectServer(
            &BSTR::from(r"ROOT\StandardCimv2"),
            &empty,
            &empty,
            &empty,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
            &empty,
            None,
        )?;
        CoSetProxyBlanket(
            &service,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )?;
        let rows = service.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from("SELECT Entry, Data, Type, TimeToLive FROM MSFT_DNSClientCache WHERE Status=0 AND Section=1 AND (Type=1 OR Type=28)"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None,
        )?;
        let mut answers = Vec::new();
        for _ in 0..MAX_RECORDS {
            let mut row = [None];
            let mut count = 0;
            rows.Next(1000, &mut row, &mut count).ok()?;
            let Some(obj) = row[0].as_ref() else { break };
            if let Some(entry) = parse_row(obj) {
                answers.push(entry);
            }
        }
        Ok(answers)
    }
}

/// 只导入一次。系统管理服务不可用或过慢时照常启动，继续从驱动学习域名。
pub fn read_system_cache() -> Vec<DnsAnswer> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::Builder::new()
        .name("skynet-dnsseed".into())
        .spawn(move || {
            let _ = tx.send(query_cache());
        });
    if let Err(error) = worker {
        tracing::warn!(%error, "无法创建 DNS 缓存读取线程");
        return Vec::new();
    }
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(answers)) => return answers,
        Ok(Err(error)) => tracing::warn!(%error, "系统 DNS 缓存读取失败"),
        Err(error) => tracing::warn!(%error, "未及时取得系统 DNS 缓存"),
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_only_live_address_records() {
        let name: Vec<_> = "Alpha.E.Test.".encode_utf16().collect();
        assert_eq!(
            answer(&name, "192.0.2.10", 1, 60).unwrap().name,
            "alpha.e.test"
        );
        assert!(answer(&name, "fd41:ec::10", 28, 1).is_some());
        assert!(answer(&name, "fd41:ec::10", 1, 1).is_none());
        assert!(answer(&name, "192.0.2.10", 1, 0).is_none());
        assert!(answer(&name, "192.0.2.10", 5, 60).is_none());
        assert!(answer(&name, "not an IP", 1, 60).is_none());
    }

    #[test]
    fn names_are_normalised_like_dns_answers() {
        let utf16 = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(
            clean_name(&utf16("WWW.Example.COM.")).as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            clean_name(&utf16("_srv.host-1.local")).as_deref(),
            Some("_srv.host-1.local")
        );
        assert_eq!(clean_name(&utf16("")), None);
        assert_eq!(clean_name(&utf16("bad name")), None);
        assert_eq!(clean_name(&utf16("exa\u{4e2d}mple.com")), None);
    }

    /// 只读地走一遍真实的系统缓存：不管里面有什么，都不能出错，结果要像样。
    #[test]
    fn reading_the_system_cache_is_harmless() {
        for answer in read_system_cache() {
            assert!(!answer.name.is_empty());
            assert!(!answer.addresses.is_empty());
        }
    }
}
