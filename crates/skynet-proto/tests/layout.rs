//! 用 C 编译器实际编译 `driver/include/skynet_proto.h` 得到的布局，与 Rust 侧的
//! 定义逐项比对：结构体大小、字段偏移、常量值、程序哈希。
//!
//! 两边的条目集合必须完全相同。给协议加结构体、字段或常量时，
//! `probe/layout_probe.c` 和这里都要补上对应的一行。

#![cfg(skynet_layout_probe)]

use std::collections::BTreeMap;
use std::ffi::{c_char, CStr};
use std::mem::offset_of;

use skynet_proto::*;

#[repr(C)]
struct ProbeEntry {
    name: *const c_char,
    value: u64,
}

extern "C" {
    fn skynet_probe_entries(count: *mut u32) -> *const ProbeEntry;
    fn skynet_probe_hash(path: *const u16, byte_length: usize) -> u64;
}

fn c_entries() -> BTreeMap<String, u64> {
    let mut count = 0u32;
    // SAFETY: 探针返回一个静态数组和它的长度，name 都是静态的 C 字符串。
    unsafe {
        let entries = skynet_probe_entries(&mut count);
        std::slice::from_raw_parts(entries, count as usize)
            .iter()
            .map(|entry| {
                (
                    CStr::from_ptr(entry.name).to_str().unwrap().to_owned(),
                    entry.value,
                )
            })
            .collect()
    }
}

macro_rules! size {
    ($c:literal, $t:ty) => {
        (concat!("sizeof ", $c).to_owned(), size_of::<$t>() as u64)
    };
}

macro_rules! off {
    ($c:literal, $t:ty, $f:ident) => {
        (
            concat!($c, ".", stringify!($f)).to_owned(),
            offset_of!($t, $f) as u64,
        )
    };
    // Rust 里的字段名和 C 不同（例如 r#type）时显式给出 C 的名字。
    ($c:literal, $t:ty, $f:ident, $name:literal) => {
        (concat!($c, ".", $name).to_owned(), offset_of!($t, $f) as u64)
    };
}

macro_rules! val {
    ($c:literal, $v:expr) => {
        ($c.to_owned(), $v as u64)
    };
}

fn rust_entries() -> BTreeMap<String, u64> {
    [
        size!("SKYNET_ENDPOINTS", Endpoints),
        off!("SKYNET_ENDPOINTS", Endpoints, local_addr),
        off!("SKYNET_ENDPOINTS", Endpoints, remote_addr),
        off!("SKYNET_ENDPOINTS", Endpoints, local_port),
        off!("SKYNET_ENDPOINTS", Endpoints, remote_port),
        off!("SKYNET_ENDPOINTS", Endpoints, family),
        off!("SKYNET_ENDPOINTS", Endpoints, protocol),
        off!("SKYNET_ENDPOINTS", Endpoints, direction),
        size!("SKYNET_EVENT_HEADER", EventHeader),
        off!("SKYNET_EVENT_HEADER", EventHeader, size),
        off!("SKYNET_EVENT_HEADER", EventHeader, r#type, "type"),
        off!("SKYNET_EVENT_HEADER", EventHeader, flags),
        off!("SKYNET_EVENT_HEADER", EventHeader, timestamp),
        size!("SKYNET_EVENT_CONNECT", EventConnect),
        off!("SKYNET_EVENT_CONNECT", EventConnect, request_id),
        off!("SKYNET_EVENT_CONNECT", EventConnect, process_id),
        off!("SKYNET_EVENT_CONNECT", EventConnect, app_hash),
        off!("SKYNET_EVENT_CONNECT", EventConnect, endpoints),
        off!("SKYNET_EVENT_CONNECT", EventConnect, orig_remote_addr),
        off!("SKYNET_EVENT_CONNECT", EventConnect, orig_remote_port),
        off!("SKYNET_EVENT_CONNECT", EventConnect, action),
        off!("SKYNET_EVENT_CONNECT", EventConnect, app_path_bytes),
        size!("SKYNET_EVENT_FLOW", EventFlow),
        off!("SKYNET_EVENT_FLOW", EventFlow, flow_id),
        off!("SKYNET_EVENT_FLOW", EventFlow, process_id),
        off!("SKYNET_EVENT_FLOW", EventFlow, app_hash),
        off!("SKYNET_EVENT_FLOW", EventFlow, endpoints),
        off!("SKYNET_EVENT_FLOW", EventFlow, app_path_bytes),
        size!("SKYNET_EVENT_FLOW_STATS", EventFlowStats),
        off!("SKYNET_EVENT_FLOW_STATS", EventFlowStats, flow_id),
        off!("SKYNET_EVENT_FLOW_STATS", EventFlowStats, bytes_out),
        off!("SKYNET_EVENT_FLOW_STATS", EventFlowStats, bytes_in),
        off!("SKYNET_EVENT_FLOW_STATS", EventFlowStats, packets_out),
        off!("SKYNET_EVENT_FLOW_STATS", EventFlowStats, packets_in),
        size!("SKYNET_EVENT_FLOW_DATA", EventFlowData),
        off!("SKYNET_EVENT_FLOW_DATA", EventFlowData, flow_id),
        off!("SKYNET_EVENT_FLOW_DATA", EventFlowData, offset),
        off!("SKYNET_EVENT_FLOW_DATA", EventFlowData, data_bytes),
        off!("SKYNET_EVENT_FLOW_DATA", EventFlowData, direction),
        off!("SKYNET_EVENT_FLOW_DATA", EventFlowData, kind),
        size!("SKYNET_EVENT_PEND_RESOLVED", EventPendResolved),
        off!("SKYNET_EVENT_PEND_RESOLVED", EventPendResolved, request_id),
        off!("SKYNET_EVENT_PEND_RESOLVED", EventPendResolved, verdict),
        off!("SKYNET_EVENT_PEND_RESOLVED", EventPendResolved, reason),
        size!("SKYNET_EVENT_LOST", EventLost),
        off!("SKYNET_EVENT_LOST", EventLost, lost_count),
        size!("SKYNET_VERSION_INFO", VersionInfo),
        off!("SKYNET_VERSION_INFO", VersionInfo, protocol_version),
        off!("SKYNET_VERSION_INFO", VersionInfo, driver_version),
        size!("SKYNET_CONFIG", Config),
        off!("SKYNET_CONFIG", Config, size),
        off!("SKYNET_CONFIG", Config, mode),
        off!("SKYNET_CONFIG", Config, pend_timeout_ms),
        off!("SKYNET_CONFIG", Config, offline_policy),
        off!("SKYNET_CONFIG", Config, flags),
        off!("SKYNET_CONFIG", Config, stream_head_bytes),
        off!("SKYNET_CONFIG", Config, stats_interval_ms),
        size!("SKYNET_VERDICT", Verdict),
        off!("SKYNET_VERDICT", Verdict, request_id),
        off!("SKYNET_VERDICT", Verdict, verdict),
        off!("SKYNET_VERDICT", Verdict, cache_scope),
        off!("SKYNET_VERDICT", Verdict, cache_ttl_ms),
        size!("SKYNET_STATS", Stats),
        off!("SKYNET_STATS", Stats, events_queued),
        off!("SKYNET_STATS", Stats, events_dropped),
        off!("SKYNET_STATS", Stats, connects_seen),
        off!("SKYNET_STATS", Stats, pends_started),
        off!("SKYNET_STATS", Stats, pends_timed_out),
        off!("SKYNET_STATS", Stats, pends_failed),
        off!("SKYNET_STATS", Stats, cache_hits),
        off!("SKYNET_STATS", Stats, flows_total),
        off!("SKYNET_STATS", Stats, flows_active),
        off!("SKYNET_STATS", Stats, redirects),
        off!("SKYNET_STATS", Stats, pending_now),
        size!("SKYNET_REDIRECT_CONFIG", RedirectConfig),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, size),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, enabled),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, proxy_pid),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, proxy_port_v4),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, proxy_port_v6),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, scope),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, port_count),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, app_count),
        off!("SKYNET_REDIRECT_CONFIG", RedirectConfig, ports),
        size!("SKYNET_REDIRECT_QUERY", RedirectQuery),
        off!("SKYNET_REDIRECT_QUERY", RedirectQuery, family),
        off!("SKYNET_REDIRECT_QUERY", RedirectQuery, local_port),
        size!("SKYNET_REDIRECT_CONTEXT", RedirectContext),
        off!("SKYNET_REDIRECT_CONTEXT", RedirectContext, magic),
        off!("SKYNET_REDIRECT_CONTEXT", RedirectContext, family),
        off!("SKYNET_REDIRECT_CONTEXT", RedirectContext, remote_port),
        off!("SKYNET_REDIRECT_CONTEXT", RedirectContext, remote_addr),
        off!("SKYNET_REDIRECT_CONTEXT", RedirectContext, process_id),
        off!("SKYNET_REDIRECT_CONTEXT", RedirectContext, scope_id),
        val!("SKYNET_PROTOCOL_VERSION", PROTOCOL_VERSION),
        val!("SKYNET_DRIVER_VERSION", DRIVER_VERSION),
        val!("SKYNET_DEVICE_TYPE", DEVICE_TYPE),
        val!("IOCTL_SKYNET_GET_VERSION", IOCTL_GET_VERSION),
        val!("IOCTL_SKYNET_SET_CONFIG", IOCTL_SET_CONFIG),
        val!("IOCTL_SKYNET_GET_EVENTS", IOCTL_GET_EVENTS),
        val!("IOCTL_SKYNET_SET_VERDICT", IOCTL_SET_VERDICT),
        val!("IOCTL_SKYNET_GET_STATS", IOCTL_GET_STATS),
        val!("IOCTL_SKYNET_FLUSH_CACHE", IOCTL_FLUSH_CACHE),
        val!("IOCTL_SKYNET_SET_REDIRECT", IOCTL_SET_REDIRECT),
        val!("IOCTL_SKYNET_QUERY_REDIRECT", IOCTL_QUERY_REDIRECT),
        val!("SKYNET_MAX_EVENT_SIZE", MAX_EVENT_SIZE),
        val!("SKYNET_MIN_EVENT_BUFFER", MIN_EVENT_BUFFER),
        val!("SKYNET_MAX_DATA_CHUNK", MAX_DATA_CHUNK),
        val!("SKYNET_MAX_APP_PATH_BYTES", MAX_APP_PATH_BYTES),
        val!("SKYNET_MAX_REDIRECT_PORTS", MAX_REDIRECT_PORTS),
        val!("SKYNET_MAX_REDIRECT_APPS", MAX_REDIRECT_APPS),
        val!("SKYNET_MODE_MONITOR", MODE_MONITOR),
        val!("SKYNET_MODE_BLOCK", MODE_BLOCK),
        val!("SKYNET_OFFLINE_ALLOW", OFFLINE_ALLOW),
        val!("SKYNET_OFFLINE_DENY", OFFLINE_DENY),
        val!("SKYNET_CFG_REPORT_LOOPBACK", CFG_REPORT_LOOPBACK),
        val!("SKYNET_CFG_CAPTURE_DNS", CFG_CAPTURE_DNS),
        val!("SKYNET_CFG_BLOCK_QUIC", CFG_BLOCK_QUIC),
        val!("SKYNET_DIR_OUT", DIR_OUT),
        val!("SKYNET_DIR_IN", DIR_IN),
        val!("SKYNET_FAMILY_V4", FAMILY_V4),
        val!("SKYNET_FAMILY_V6", FAMILY_V6),
        val!("SKYNET_VERDICT_ALLOW", VERDICT_ALLOW),
        val!("SKYNET_VERDICT_BLOCK", VERDICT_BLOCK),
        val!("SKYNET_CACHE_NONE", CACHE_NONE),
        val!("SKYNET_CACHE_EXACT", CACHE_EXACT),
        val!("SKYNET_CACHE_APP_ADDR", CACHE_APP_ADDR),
        val!("SKYNET_CACHE_APP", CACHE_APP),
        val!("SKYNET_ACTION_OBSERVED", ACTION_OBSERVED),
        val!("SKYNET_ACTION_PENDING", ACTION_PENDING),
        val!("SKYNET_ACTION_ALLOWED_CACHE", ACTION_ALLOWED_CACHE),
        val!("SKYNET_ACTION_BLOCKED_CACHE", ACTION_BLOCKED_CACHE),
        val!("SKYNET_ACTION_ALLOWED_FALLBACK", ACTION_ALLOWED_FALLBACK),
        val!("SKYNET_ACTION_BLOCKED_FALLBACK", ACTION_BLOCKED_FALLBACK),
        val!("SKYNET_ACTION_BLOCKED_QUIC", ACTION_BLOCKED_QUIC),
        val!("SKYNET_RESOLVE_TIMEOUT", RESOLVE_TIMEOUT),
        val!("SKYNET_RESOLVE_DISCONNECT", RESOLVE_DISCONNECT),
        val!("SKYNET_RESOLVE_MODE", RESOLVE_MODE),
        val!("SKYNET_REDIRECT_ALL_EXCEPT", REDIRECT_ALL_EXCEPT),
        val!("SKYNET_REDIRECT_ONLY", REDIRECT_ONLY),
        val!("SKYNET_EVT_CONNECT", EVT_CONNECT),
        val!("SKYNET_EVT_FLOW_ESTABLISHED", EVT_FLOW_ESTABLISHED),
        val!("SKYNET_EVT_FLOW_STATS", EVT_FLOW_STATS),
        val!("SKYNET_EVT_FLOW_CLOSED", EVT_FLOW_CLOSED),
        val!("SKYNET_EVT_FLOW_DATA", EVT_FLOW_DATA),
        val!("SKYNET_EVT_PEND_RESOLVED", EVT_PEND_RESOLVED),
        val!("SKYNET_EVT_LOST", EVT_LOST),
        val!("SKYNET_EVF_REDIRECTED", EVF_REDIRECTED),
        val!("SKYNET_EVF_ORIG_DEST_VALID", EVF_ORIG_DEST_VALID),
        val!("SKYNET_EVF_LOOPBACK", EVF_LOOPBACK),
        val!("SKYNET_DATA_STREAM_HEAD", DATA_STREAM_HEAD),
        val!("SKYNET_DATA_DNS_RESPONSE", DATA_DNS_RESPONSE),
        val!("SKYNET_REDIRECT_MAGIC", REDIRECT_MAGIC),
    ]
    .into_iter()
    .collect()
}

#[test]
fn rust_definitions_match_the_c_header() {
    let c = c_entries();
    let rust = rust_entries();

    let mut problems = Vec::new();

    for (name, c_value) in &c {
        match rust.get(name) {
            None => problems.push(format!("C 侧有、Rust 测试里没有: {name}")),
            Some(rust_value) if rust_value != c_value => {
                problems.push(format!("{name}: C = {c_value:#x}, Rust = {rust_value:#x}"))
            }
            Some(_) => {}
        }
    }
    for name in rust.keys() {
        if !c.contains_key(name) {
            problems.push(format!("Rust 测试里有、C 探针里没有: {name}"));
        }
    }

    assert!(
        problems.is_empty(),
        "协议定义不一致:\n{}",
        problems.join("\n")
    );
    // 防止两边同时漏掉大量条目而测试照样通过。
    assert!(c.len() > 120, "探针条目数异常: {}", c.len());
}

#[test]
fn app_hash_matches_the_c_implementation() {
    let samples = [
        "",
        "a",
        r"\device\harddiskvolume3\windows\system32\svchost.exe",
        r"\Device\HarddiskVolume3\Program Files\Google\Chrome\Application\chrome.exe",
        r"\device\harddiskvolume5\用户\文档\程序.exe",
        "System",
        "MiXeD CaSe with spaces and ÀÉÎ",
        "emoji \u{1F600} surrogate pair",
    ];

    for sample in samples {
        let units: Vec<u16> = sample.encode_utf16().collect();
        // SAFETY: 指针和长度来自同一个 Vec。
        let c_hash = unsafe { skynet_probe_hash(units.as_ptr(), units.len() * 2) };
        assert_eq!(
            hash_app_id_utf16(&units),
            c_hash,
            "哈希不一致: {sample:?}"
        );
    }

    // 带结尾 0 和 0 之后的内容：两边都应当在 0 处停止。
    let with_nul: Vec<u16> = "abc\0tail".encode_utf16().collect();
    let c_hash = unsafe { skynet_probe_hash(with_nul.as_ptr(), with_nul.len() * 2) };
    assert_eq!(hash_app_id_utf16(&with_nul), c_hash);
    assert_eq!(c_hash, hash_app_id("abc"));
}
