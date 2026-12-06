//! Skynet 驱动与用户态服务之间的协议。
//!
//! 这里的每个 `#[repr(C)]` 结构体、每个常量都与 `driver/include/skynet_proto.h`
//! 一一对应。`tests/layout.rs` 用 C 编译器实际编译那份头文件，逐项比对大小、
//! 字段偏移、常量值和哈希结果；改协议时两边必须一起改。
//!
//! 约定：
//! - IP 地址是 16 字节数组，网络字节序，IPv4 只占前 4 字节
//! - 端口是主机字节序
//! - 时间戳是 FILETIME（自 1601-01-01 起的 100ns 计数，UTC）

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub mod events;

pub use events::{parse_events, ConnectEvent, DataEvent, Event, EventIter, FlowEvent, ParseError};

pub const PROTOCOL_VERSION: u32 = 2;
pub const DRIVER_VERSION: u32 = 0x0001_0000;

/// 用户态打开驱动设备用的路径。
pub const WIN32_DEVICE_PATH: &str = r"\\.\Skynet";

// ---------------------------------------------------------------------------
// IOCTL
// ---------------------------------------------------------------------------

pub const DEVICE_TYPE: u32 = 0x8A51;

const METHOD_BUFFERED: u32 = 0;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;

const fn ctl_code(function: u32) -> u32 {
    (DEVICE_TYPE << 16)
        | ((FILE_READ_DATA | FILE_WRITE_DATA) << 14)
        | ((0x800 + function) << 2)
        | METHOD_BUFFERED
}

/// 输出 [`VersionInfo`]。
pub const IOCTL_GET_VERSION: u32 = ctl_code(0);
/// 输入 [`Config`]。
pub const IOCTL_SET_CONFIG: u32 = ctl_code(1);
/// 反向调用：预先投递，驱动有事件时写入输出缓冲并完成。
pub const IOCTL_GET_EVENTS: u32 = ctl_code(2);
/// 输入 [`Verdict`]。
pub const IOCTL_SET_VERDICT: u32 = ctl_code(3);
/// 输出 [`Stats`]。
pub const IOCTL_GET_STATS: u32 = ctl_code(4);
/// 清空驱动内的决定缓存。
pub const IOCTL_FLUSH_CACHE: u32 = ctl_code(5);
/// 输入 [`RedirectConfig`]，后面紧跟升序排列的程序哈希。
pub const IOCTL_SET_REDIRECT: u32 = ctl_code(6);
/// 输入 [`RedirectQuery`]，输出 [`RedirectContext`]：一条被重定向的连接原本要去哪里。
/// 每条记录只能取一次；查不到时驱动返回"找不到"。
pub const IOCTL_QUERY_REDIRECT: u32 = ctl_code(7);

pub const MAX_EVENT_SIZE: usize = 8192;
pub const MIN_EVENT_BUFFER: usize = MAX_EVENT_SIZE;
pub const MAX_DATA_CHUNK: usize = 4096;
pub const MAX_APP_PATH_BYTES: usize = 2040;
pub const MAX_REDIRECT_PORTS: usize = 16;
pub const MAX_REDIRECT_APPS: usize = 1024;

// ---------------------------------------------------------------------------
// 枚举值
// ---------------------------------------------------------------------------

pub const MODE_MONITOR: u32 = 0;
pub const MODE_BLOCK: u32 = 1;

pub const OFFLINE_ALLOW: u32 = 0;
pub const OFFLINE_DENY: u32 = 1;

pub const CFG_REPORT_LOOPBACK: u32 = 0x0000_0001;
pub const CFG_CAPTURE_DNS: u32 = 0x0000_0002;
pub const CFG_BLOCK_QUIC: u32 = 0x0000_0004;

pub const DIR_OUT: u8 = 0;
pub const DIR_IN: u8 = 1;

pub const FAMILY_V4: u8 = 4;
pub const FAMILY_V6: u8 = 6;

pub const VERDICT_ALLOW: u8 = 1;
pub const VERDICT_BLOCK: u8 = 2;

pub const CACHE_NONE: u8 = 0;
pub const CACHE_EXACT: u8 = 1;
pub const CACHE_APP_ADDR: u8 = 2;
pub const CACHE_APP: u8 = 3;

pub const ACTION_OBSERVED: u8 = 0;
pub const ACTION_PENDING: u8 = 1;
pub const ACTION_ALLOWED_CACHE: u8 = 2;
pub const ACTION_BLOCKED_CACHE: u8 = 3;
pub const ACTION_ALLOWED_FALLBACK: u8 = 4;
pub const ACTION_BLOCKED_FALLBACK: u8 = 5;
pub const ACTION_BLOCKED_QUIC: u8 = 6;

pub const RESOLVE_TIMEOUT: u8 = 1;
pub const RESOLVE_DISCONNECT: u8 = 2;
pub const RESOLVE_MODE: u8 = 3;

pub const REDIRECT_ALL_EXCEPT: u32 = 0;
pub const REDIRECT_ONLY: u32 = 1;

pub const EVT_CONNECT: u16 = 1;
pub const EVT_FLOW_ESTABLISHED: u16 = 2;
pub const EVT_FLOW_STATS: u16 = 3;
pub const EVT_FLOW_CLOSED: u16 = 4;
pub const EVT_FLOW_DATA: u16 = 5;
pub const EVT_PEND_RESOLVED: u16 = 6;
pub const EVT_LOST: u16 = 7;

pub const EVF_REDIRECTED: u16 = 0x0001;
pub const EVF_ORIG_DEST_VALID: u16 = 0x0002;
pub const EVF_LOOPBACK: u16 = 0x0004;

pub const DATA_STREAM_HEAD: u8 = 1;
pub const DATA_DNS_RESPONSE: u8 = 2;

pub const REDIRECT_MAGIC: u32 = 0x4352_4B53;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

// ---------------------------------------------------------------------------
// 结构体
// ---------------------------------------------------------------------------

/// 可以按字节原样读写的结构体。
///
/// # Safety
///
/// 实现者必须是 `#[repr(C)]`、只含整数和整数数组字段、没有隐式填充，
/// 因而任何字节序列都是它的合法取值。
pub unsafe trait Pod: Copy + 'static {}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Endpoints {
    pub local_addr: [u8; 16],
    pub remote_addr: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub family: u8,
    pub protocol: u8,
    pub direction: u8,
    pub reserved: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventHeader {
    pub size: u32,
    pub r#type: u16,
    pub flags: u16,
    pub timestamp: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventConnect {
    pub header: EventHeader,
    pub request_id: u64,
    pub process_id: u64,
    pub app_hash: u64,
    pub endpoints: Endpoints,
    pub orig_remote_addr: [u8; 16],
    pub orig_remote_port: u16,
    pub action: u8,
    pub reserved: u8,
    pub app_path_bytes: u16,
    pub reserved2: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventFlow {
    pub header: EventHeader,
    pub flow_id: u64,
    pub process_id: u64,
    pub app_hash: u64,
    pub endpoints: Endpoints,
    pub app_path_bytes: u16,
    pub reserved: [u16; 3],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventFlowStats {
    pub header: EventHeader,
    pub flow_id: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub packets_in: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventFlowData {
    pub header: EventHeader,
    pub flow_id: u64,
    pub offset: u32,
    pub data_bytes: u16,
    pub direction: u8,
    pub kind: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventPendResolved {
    pub header: EventHeader,
    pub request_id: u64,
    pub verdict: u8,
    pub reason: u8,
    pub reserved: [u8; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventLost {
    pub header: EventHeader,
    pub lost_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VersionInfo {
    pub protocol_version: u32,
    pub driver_version: u32,
    pub reserved: [u32; 2],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Config {
    pub size: u32,
    pub mode: u32,
    pub pend_timeout_ms: u32,
    pub offline_policy: u32,
    pub flags: u32,
    pub stream_head_bytes: u32,
    pub stats_interval_ms: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Verdict {
    pub request_id: u64,
    pub verdict: u8,
    pub cache_scope: u8,
    pub reserved: u16,
    pub cache_ttl_ms: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub events_queued: u64,
    pub events_dropped: u64,
    pub connects_seen: u64,
    pub pends_started: u64,
    pub pends_timed_out: u64,
    pub pends_failed: u64,
    pub cache_hits: u64,
    pub flows_total: u64,
    pub flows_active: u64,
    pub redirects: u64,
    pub pending_now: u64,
    pub reserved: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RedirectConfig {
    pub size: u32,
    pub enabled: u32,
    pub proxy_pid: u32,
    pub proxy_port_v4: u16,
    pub proxy_port_v6: u16,
    pub scope: u32,
    pub port_count: u16,
    pub app_count: u16,
    pub ports: [u16; MAX_REDIRECT_PORTS],
}

/// [`IOCTL_QUERY_REDIRECT`] 的输入。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RedirectQuery {
    /// 代理是在 127.0.0.1（[`FAMILY_V4`]）还是 ::1（[`FAMILY_V6`]）上接到的连接。
    pub family: u8,
    pub reserved: u8,
    /// 连接在客户端一侧的端口，也就是代理看到的对端端口。
    pub local_port: u16,
    pub reserved2: u32,
}

/// 一条被重定向的连接的来历，[`IOCTL_QUERY_REDIRECT`] 的输出。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RedirectContext {
    pub magic: u32,
    pub family: u8,
    pub reserved: u8,
    pub remote_port: u16,
    pub remote_addr: [u8; 16],
    pub process_id: u64,
    pub scope_id: u32,
    pub reserved2: u32,
}

unsafe impl Pod for Endpoints {}
unsafe impl Pod for EventHeader {}
unsafe impl Pod for EventConnect {}
unsafe impl Pod for EventFlow {}
unsafe impl Pod for EventFlowStats {}
unsafe impl Pod for EventFlowData {}
unsafe impl Pod for EventPendResolved {}
unsafe impl Pod for EventLost {}
unsafe impl Pod for VersionInfo {}
unsafe impl Pod for Config {}
unsafe impl Pod for Verdict {}
unsafe impl Pod for Stats {}
unsafe impl Pod for RedirectConfig {}
unsafe impl Pod for RedirectQuery {}
unsafe impl Pod for RedirectContext {}

// 与 C 头文件里的 C_ASSERT 相同的数值。
const _: () = {
    assert!(size_of::<Endpoints>() == 40);
    assert!(size_of::<EventHeader>() == 16);
    assert!(size_of::<EventConnect>() == 104);
    assert!(size_of::<EventFlow>() == 88);
    assert!(size_of::<EventFlowStats>() == 56);
    assert!(size_of::<EventFlowData>() == 32);
    assert!(size_of::<EventPendResolved>() == 32);
    assert!(size_of::<EventLost>() == 24);
    assert!(size_of::<VersionInfo>() == 16);
    assert!(size_of::<Config>() == 32);
    assert!(size_of::<Verdict>() == 16);
    assert!(size_of::<Stats>() == 96);
    assert!(size_of::<RedirectConfig>() == 56);
    assert!(size_of::<RedirectQuery>() == 8);
    assert!(size_of::<RedirectContext>() == 40);
};

/// 从字节序列开头读出一个结构体；长度不够时返回 `None`。
pub fn read_pod<T: Pod>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: 长度已检查；T: Pod 保证任何字节序列都是合法取值；
    // read_unaligned 不要求对齐。
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

/// 把结构体当作字节序列看待，用于作为 IOCTL 的输入。
pub fn pod_bytes<T: Pod>(value: &T) -> &[u8] {
    // SAFETY: T: Pod 保证没有填充字节，整个对象都是已初始化的内存。
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

/// 把 [`RedirectConfig`] 和程序哈希列表拼成 `IOCTL_SET_REDIRECT` 的输入。
///
/// 哈希会被排序并去重（驱动要求严格升序），`size` 和 `app_count` 由这里填写。
pub fn encode_redirect_config(mut config: RedirectConfig, app_hashes: &[u64]) -> Vec<u8> {
    let mut hashes = app_hashes.to_vec();
    hashes.sort_unstable();
    hashes.dedup();
    hashes.truncate(MAX_REDIRECT_APPS);

    config.app_count = hashes.len() as u16;
    config.size = (size_of::<RedirectConfig>() + hashes.len() * size_of::<u64>()) as u32;

    let mut out = Vec::with_capacity(config.size as usize);
    out.extend_from_slice(pod_bytes(&config));
    for hash in hashes {
        out.extend_from_slice(&hash.to_ne_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// 地址与哈希
// ---------------------------------------------------------------------------

/// 把协议里的 16 字节地址转成 [`IpAddr`]。
pub fn ip_from_bytes(family: u8, bytes: &[u8; 16]) -> IpAddr {
    if family == FAMILY_V6 {
        IpAddr::V6(Ipv6Addr::from(*bytes))
    } else {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    }
}

/// 把 [`IpAddr`] 转成协议里的地址族和 16 字节地址。
pub fn ip_to_bytes(ip: IpAddr) -> (u8, [u8; 16]) {
    match ip {
        IpAddr::V4(v4) => {
            let mut bytes = [0u8; 16];
            bytes[..4].copy_from_slice(&v4.octets());
            (FAMILY_V4, bytes)
        }
        IpAddr::V6(v6) => (FAMILY_V6, v6.octets()),
    }
}

impl Endpoints {
    pub fn local(&self) -> SocketAddr {
        SocketAddr::new(ip_from_bytes(self.family, &self.local_addr), self.local_port)
    }

    pub fn remote(&self) -> SocketAddr {
        SocketAddr::new(ip_from_bytes(self.family, &self.remote_addr), self.remote_port)
    }
}

impl RedirectContext {
    /// 重定向之前的原始目的地址。
    pub fn original_destination(&self) -> Option<SocketAddr> {
        if self.magic != REDIRECT_MAGIC {
            return None;
        }
        match self.family {
            FAMILY_V4 => Some(SocketAddr::new(
                ip_from_bytes(FAMILY_V4, &self.remote_addr),
                self.remote_port,
            )),
            FAMILY_V6 => Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                Ipv6Addr::from(self.remote_addr),
                self.remote_port,
                0,
                self.scope_id,
            ))),
            _ => None,
        }
    }
}

/// 对程序路径（UTF-16 码元）做 FNV-1a 64 位哈希，算法与头文件里的
/// `SkynetHashAppId` 完全相同：ASCII 大写折叠成小写，每个码元先低字节后高字节，
/// 遇到 0 结束。
pub fn hash_app_id_utf16(path: &[u16]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = OFFSET;
    for &unit in path {
        if unit == 0 {
            break;
        }
        let unit = if (b'A' as u16..=b'Z' as u16).contains(&unit) {
            unit + (b'a' - b'A') as u16
        } else {
            unit
        };
        hash ^= (unit & 0xFF) as u64;
        hash = hash.wrapping_mul(PRIME);
        hash ^= (unit >> 8) as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// [`hash_app_id_utf16`] 的字符串版本。
pub fn hash_app_id(path: &str) -> u64 {
    let units: Vec<u16> = path.encode_utf16().collect();
    hash_app_id_utf16(&units)
}

/// FILETIME 转成 Unix 纪元以来的微秒数。
pub fn filetime_to_unix_micros(filetime: u64) -> i64 {
    const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;
    (filetime as i64 - EPOCH_DIFF_100NS) / 10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_codes_follow_ctl_code_layout() {
        // CTL_CODE(0x8A51, 0x800, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
        assert_eq!(IOCTL_GET_VERSION, 0x8A51_E000);
        assert_eq!(IOCTL_SET_REDIRECT, 0x8A51_E018);
        assert_eq!(IOCTL_QUERY_REDIRECT, 0x8A51_E01C);
    }

    #[test]
    fn hash_is_case_insensitive_for_ascii_only() {
        let lower = hash_app_id(r"\device\harddiskvolume3\windows\system32\svchost.exe");
        let mixed = hash_app_id(r"\Device\HarddiskVolume3\Windows\System32\svchost.exe");
        assert_eq!(lower, mixed);
        assert_ne!(lower, hash_app_id(r"\device\harddiskvolume3\windows\system32\svchost2.exe"));
        // 非 ASCII 字符不折叠
        assert_ne!(hash_app_id("É"), hash_app_id("é"));
    }

    #[test]
    fn hash_stops_at_nul() {
        let with_tail: Vec<u16> = "abc\0def".encode_utf16().collect();
        assert_eq!(hash_app_id_utf16(&with_tail), hash_app_id("abc"));
        assert_eq!(hash_app_id(""), 0xcbf2_9ce4_8422_2325);
    }

    #[test]
    fn ip_round_trip() {
        let v4: IpAddr = "93.184.216.34".parse().unwrap();
        let (family, bytes) = ip_to_bytes(v4);
        assert_eq!(family, FAMILY_V4);
        assert_eq!(&bytes[..4], &[93, 184, 216, 34]);
        assert_eq!(ip_from_bytes(family, &bytes), v4);

        let v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let (family, bytes) = ip_to_bytes(v6);
        assert_eq!(family, FAMILY_V6);
        assert_eq!(ip_from_bytes(family, &bytes), v6);
    }

    #[test]
    fn redirect_config_encoding_sorts_and_dedups() {
        let config = RedirectConfig {
            enabled: 1,
            proxy_pid: 1234,
            proxy_port_v4: 8443,
            port_count: 1,
            ports: {
                let mut ports = [0u16; MAX_REDIRECT_PORTS];
                ports[0] = 443;
                ports
            },
            ..Default::default()
        };
        let bytes = encode_redirect_config(config, &[30, 10, 20, 10]);

        let decoded: RedirectConfig = read_pod(&bytes).unwrap();
        assert_eq!(decoded.app_count, 3);
        assert_eq!(decoded.size as usize, bytes.len());
        assert_eq!(bytes.len(), size_of::<RedirectConfig>() + 3 * 8);

        let hashes: Vec<u64> = bytes[size_of::<RedirectConfig>()..]
            .chunks_exact(8)
            .map(|chunk| u64::from_ne_bytes(chunk.try_into().unwrap()))
            .collect();
        assert_eq!(hashes, vec![10, 20, 30]);
    }

    #[test]
    fn redirect_context_original_destination() {
        let mut context = RedirectContext {
            magic: REDIRECT_MAGIC,
            family: FAMILY_V4,
            remote_port: 443,
            ..Default::default()
        };
        context.remote_addr[..4].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            context.original_destination(),
            Some("1.2.3.4:443".parse().unwrap())
        );

        context.magic = 0;
        assert_eq!(context.original_destination(), None);
    }

    #[test]
    fn filetime_conversion() {
        // 1970-01-01T00:00:00Z
        assert_eq!(filetime_to_unix_micros(116_444_736_000_000_000), 0);
        // 一秒之后
        assert_eq!(filetime_to_unix_micros(116_444_736_010_000_000), 1_000_000);
    }
}
