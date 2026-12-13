//! 服务、存储和界面共用的数据模型。
//!
//! 约定：
//! - 时间戳是 Unix 毫秒（UTC）
//! - 程序路径是 DOS 路径（`C:\Program Files\...`），拿不到时退回 NT 设备路径
//! - 枚举在 JSON 里是 snake_case 字符串

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// 基本枚举
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// 只记录，不干预任何连接。
    #[default]
    Monitor,
    /// 没有规则的连接先挂起，询问用户。
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OfflinePolicy {
    /// 服务不在线或无法挂起时放行（并在恢复后记录）。
    #[default]
    Allow,
    /// 服务不在线或无法挂起时全部拒绝。
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    #[default]
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
    Icmp,
    /// 其他 IP 协议，协议号在 [`FlowInfo::protocol_number`] 里。
    Other,
}

impl Protocol {
    pub fn from_number(number: u8) -> Self {
        match number {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            1 | 58 => Protocol::Icmp,
            _ => Protocol::Other,
        }
    }
}

/// 一条连接最终是怎么处理的。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FlowAction {
    /// 监控模式下未干预。
    #[default]
    Observed,
    /// 阻止模式下被放行。
    Allowed,
    /// 被拒绝。
    Blocked,
    /// 正在等待用户决定。
    Pending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    #[default]
    Active,
    Closed,
    /// 已失去跟踪，结束时间表示最后一次观测。
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    /// 签名有效，`publisher` 是签名者。
    Valid,
    /// 没有签名。
    Unsigned,
    /// 有签名但校验失败。
    Invalid,
    /// 没有检查（例如文件读不到）。
    #[default]
    Unknown,
}

// ---------------------------------------------------------------------------
// 状态与设置
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Status {
    pub service_version: String,
    /// 数据来源：`driver`（内核驱动）、`iphlp`（无驱动的开发模式，只能轮询 TCP 连接表）。
    pub backend: String,
    /// 驱动是否已连接。`backend` 不是 `driver` 时恒为 false。
    pub driver_connected: bool,
    /// 驱动版本，形如 `1.0`。
    pub driver_version: Option<String>,
    pub driver_stats: Option<DriverStats>,
    /// 某一步没有得到驱动确认。旧客户端仍可读取其余字段。
    #[serde(default)]
    pub apply_error: Option<String>,
    #[serde(default)]
    pub cache_pending: bool,
    #[serde(default)]
    pub rules_revision: u64,
    /// 最近一次成功清空驱动缓存时的服务内版本。切换后端后重新确认。
    #[serde(default)]
    pub flushed_revision: Option<u64>,
    /// 当前驱动最近一次确认的重定向配置摘要，关闭失败时保留上次回执。
    #[serde(default)]
    pub redirect_receipt: Option<RedirectReceipt>,
    /// 当前实际生效的模式。没有驱动时无法拦截，恒为 `monitor`。
    pub mode: Mode,
    pub tls: TlsStatus,
    pub active_flows: u64,
    pub pending_prompts: u64,
    pub uptime_secs: u64,
    pub store: StoreStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RedirectReceipt {
    pub confirmed_at: i64,
    pub scope: Option<TlsScope>,
    pub app_count: u32,
    pub port_count: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DriverStats {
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StoreStatus {
    /// 库内（未归档）的连接记录数。
    pub flow_rows: u64,
    /// 已归档为 Parquet 的天数。
    pub archived_days: u64,
    pub http_rows: u64,
    pub database_bytes: u64,
    pub archive_bytes: u64,
    pub blob_bytes: u64,
    pub index_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TlsStatus {
    /// 关闭重定向未获确认。即使 active 为 false，旧配置仍可能生效。
    #[serde(default)]
    pub redirect_uncertain: bool,
    /// 解密是否正在生效（设置里开启、根证书已安装、代理在运行、驱动已连接）。
    pub active: bool,
    /// 本机是否已经生成了根证书。
    pub ca_generated: bool,
    /// 根证书是否在系统受信任根存储里。
    pub ca_installed: bool,
    /// 根证书的 SHA-256 指纹（十六进制）。
    pub ca_fingerprint: Option<String>,
    pub ca_not_after: Option<i64>,
    /// 代理监听的端口；没有运行时为 `None`。
    pub proxy_port: Option<u16>,
    /// 被自动加入免解密名单的域名：程序不接受代理的证书（多半是证书固定）、
    /// 服务器的证书没通过校验，或服务器要求客户端证书。
    pub auto_bypassed: Vec<String>,
    /// 解密没有生效时的原因说明。
    pub inactive_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub mode: Mode,
    /// 询问的等待时间，超时按拒绝处理。范围 1..=300。
    pub pend_timeout_secs: u32,
    pub offline_policy: OfflinePolicy,
    /// 是否记录本机回环连接。
    pub report_loopback: bool,
    pub tls: TlsSettings,
    pub retention: RetentionSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            mode: Mode::Monitor,
            pend_timeout_secs: 30,
            offline_policy: OfflinePolicy::Allow,
            report_loopback: false,
            tls: TlsSettings::default(),
            retention: RetentionSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsScope {
    /// 所有程序都解密，`apps` 里列出的除外。
    #[default]
    AllExcept,
    /// 只解密 `apps` 里列出的程序。
    Only,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsSettings {
    pub enabled: bool,
    /// 需要解密的远端端口。
    pub ports: Vec<u16>,
    pub scope: TlsScope,
    /// 程序路径列表，含义取决于 `scope`。
    pub apps: Vec<String>,
    /// 封锁解密范围内程序的 UDP 443，迫使 QUIC/HTTP3 回退到 TCP。
    pub block_quic: bool,
    /// 用户指定的免解密域名，支持 `*.example.com`。
    pub bypass_hosts: Vec<String>,
    /// 每个请求体/响应体最多保存多少字节。
    pub body_limit_bytes: u32,
    /// 保存前把 Authorization、Cookie 等头的值替换掉。
    pub redact_headers: bool,
}

impl Default for TlsSettings {
    fn default() -> Self {
        TlsSettings {
            enabled: false,
            ports: vec![443],
            scope: TlsScope::AllExcept,
            apps: Vec::new(),
            block_quic: true,
            bypass_hosts: Vec::new(),
            body_limit_bytes: 1024 * 1024,
            redact_headers: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RetentionSettings {
    /// 连接记录在库内保留的天数，更早的按天导出为 Parquet（仍可查询）。
    pub flow_hot_days: u32,
    /// 归档的连接记录保留的天数，0 表示不删除。
    pub flow_archive_days: u32,
    /// 明文记录保留的天数。
    pub plaintext_days: u32,
    /// 明文记录占用磁盘的上限（MB），超过时从最旧的开始删除。
    pub plaintext_max_mb: u64,
}

impl Default for RetentionSettings {
    fn default() -> Self {
        RetentionSettings {
            flow_hot_days: 7,
            flow_archive_days: 0,
            plaintext_days: 7,
            plaintext_max_mb: 2048,
        }
    }
}

// ---------------------------------------------------------------------------
// 程序与流
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppInfo {
    pub path: String,
    /// 文件名，例如 `chrome.exe`。
    pub name: String,
    pub signature: SignatureState,
    /// 签名者（证书主题的显示名）。
    pub publisher: Option<String>,
    /// 文件的 SHA-256（十六进制）。大文件首次计算需要时间，可能暂时为空。
    pub sha256: Option<String>,
    /// 进程是 svchost 等服务宿主时，它承载的服务名。
    pub services: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcessRef {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FlowInfo {
    /// 服务分配的编号，在服务运行期间唯一，也是历史记录的主键。
    pub id: u64,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub pid: u32,
    pub app: AppInfo,
    pub direction: Direction,
    pub protocol: Protocol,
    pub protocol_number: u8,
    pub local_ip: String,
    pub local_port: u16,
    /// 远端地址。被重定向到解密代理的连接这里是原始目的地址。
    pub remote_ip: String,
    pub remote_port: u16,
    /// 远端域名，来自 DNS 应答或 TLS SNI；不知道时为空。
    pub remote_host: Option<String>,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub packets_in: u64,
    pub state: FlowState,
    pub action: FlowAction,
    /// 做出决定的规则；没有规则参与时为空。
    pub rule_id: Option<u64>,
    /// 这条连接经过了解密代理。
    pub decrypted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FlowUpdate {
    pub id: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub packets_in: u64,
    pub remote_host: Option<String>,
    pub action: FlowAction,
    /// 这条连接经过了解密代理。
    #[serde(default)]
    pub decrypted: bool,
}

// ---------------------------------------------------------------------------
// 询问与规则
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PromptMember {
    pub pid: u32,
    pub local_port: u16,
    pub remote_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptInfo {
    pub prompt_id: u64,
    /// 组内成员变化时递增，初始为 0。
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub request_count: u32,
    /// 有界预览，避免一个繁忙进程撑爆管道消息。
    #[serde(default)]
    pub members: Vec<PromptMember>,
    #[serde(default)]
    pub awaiting_driver: bool,
    pub created_at: i64,
    /// 根据驱动事件时间估计的截止时间，最终裁决以驱动为准。
    pub expires_at: i64,
    pub pid: u32,
    pub app: AppInfo,
    /// 父进程链，从直接父进程开始。
    pub parents: Vec<ProcessRef>,
    pub direction: Direction,
    pub protocol: Protocol,
    pub protocol_number: u8,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub remote_host: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RememberDuration {
    /// 仅本次，不生成规则。
    #[default]
    Once,
    /// 生成一条 15 分钟后过期的规则。
    Minutes15,
    /// 生成一条 1 小时后过期的规则。
    Hour1,
    /// 生成一条到服务重启为止有效的规则。
    Session,
    /// 生成一条永久规则。
    Forever,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RememberScope {
    /// 这个程序到这个目的地（域名已知时按域名，否则按 IP）的这个端口。
    #[default]
    Destination,
    /// 这个程序到这个域名（或 IP）的任意端口。
    Host,
    /// 这个程序的所有连接（同一方向）。
    App,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptAnswer {
    pub prompt_id: u64,
    #[serde(default)]
    pub revision: u64,
    pub allow: bool,
    #[serde(default)]
    pub duration: RememberDuration,
    #[serde(default)]
    pub scope: RememberScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptOutcome {
    /// 用户回答。
    Answered,
    /// 另一条刚生成的规则顺带解决了它。
    Rule,
    /// 超时，按拒绝处理。
    Timeout,
    /// 服务与驱动断开，按离线策略处理。
    Disconnected,
    /// 切回了监控模式，还在等的连接全部放行。
    ModeChanged,
    /// 未获得判定依据，allowed 仅作旧协议占位。
    Unknown,
    /// 同组内存在不同决定。
    Mixed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptResolved {
    pub prompt_id: u64,
    pub allowed: bool,
    pub reason: PromptOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Allow,
    Block,
    /// 总是询问（用来给更宽的规则开例外）。
    Ask,
}

/// 一条规则。所有匹配条件都是可选的，留空表示不限；多个条件同时满足才算匹配。
///
/// 匹配顺序：`priority` 大的优先；相同时条件更具体的优先；再相同时拒绝优先于放行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Rule {
    /// 0 表示尚未保存。
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub priority: i32,

    /// 程序路径，不区分大小写，`*` 匹配任意一段字符。
    pub app_path: Option<String>,
    /// 由询问生成的规则必须始终限定程序。
    pub from_prompt: bool,
    /// 签名者。只匹配签名有效的程序。
    pub publisher: Option<String>,
    /// 文件 SHA-256（十六进制）。
    pub sha256: Option<String>,
    pub direction: Option<Direction>,
    pub protocol: Option<Protocol>,
    /// 远端域名，不区分大小写；`*.example.com` 匹配所有子域名（不含 example.com 本身）。
    pub remote_host: Option<String>,
    /// 远端 IP 或 CIDR，例如 `10.0.0.0/8`、`2001:db8::/32`。
    pub remote_ip: Option<String>,
    /// 远端端口，例如 `443`、`80,443`、`8000-8100`。
    pub remote_ports: Option<String>,

    /// 过期时间；`None` 表示永久。
    pub expires_at: Option<i64>,
    /// 只在本次服务运行期间有效，不写入磁盘。
    pub session_only: bool,
    /// 内置规则，不可删除，只能停用。
    pub builtin: bool,
    pub created_at: i64,
    pub hits: u64,
    pub last_hit_at: Option<i64>,
}

// ---------------------------------------------------------------------------
// 历史查询
// ---------------------------------------------------------------------------

fn default_limit() -> u32 {
    200
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowQuery {
    /// 来自统计行的精确分组键，空串也有意义。
    #[serde(default)]
    pub group: Option<FlowGroup>,
    #[serde(default)]
    pub from: Option<i64>,
    #[serde(default)]
    pub to: Option<i64>,
    /// 程序路径或文件名的子串，不区分大小写。
    #[serde(default)]
    pub app: Option<String>,
    /// 远端域名的子串，不区分大小写。
    #[serde(default)]
    pub host: Option<String>,
    /// 远端 IP，前缀匹配。
    #[serde(default)]
    pub remote_ip: Option<String>,
    #[serde(default)]
    pub remote_port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    #[serde(default)]
    pub direction: Option<Direction>,
    #[serde(default)]
    pub action: Option<FlowAction>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

impl Default for FlowQuery {
    fn default() -> Self {
        FlowQuery {
            group: None,
            from: None,
            to: None,
            app: None,
            host: None,
            remote_ip: None,
            remote_port: None,
            protocol: None,
            direction: None,
            action: None,
            pid: None,
            limit: default_limit(),
            offset: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FlowPage {
    /// 满足条件的总行数（不受 limit 影响）。
    pub total: u64,
    pub rows: Vec<FlowInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StatsGroup {
    #[default]
    App,
    Host,
    RemoteIp,
    RemotePort,
    Publisher,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowGroup {
    pub group_by: StatsGroup,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsQuery {
    #[serde(default)]
    pub from: Option<i64>,
    #[serde(default)]
    pub to: Option<i64>,
    #[serde(default)]
    pub group_by: StatsGroup,
    /// 只统计这个程序（路径子串）。
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default = "default_stats_limit")]
    pub limit: u32,
}

fn default_stats_limit() -> u32 {
    50
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StatRow {
    pub key: String,
    pub flows: u64,
    pub blocked: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineQuery {
    pub from: i64,
    pub to: i64,
    /// 每个桶的宽度（秒）。服务会把桶数限制在 2000 以内。
    pub bucket_secs: u32,
    #[serde(default)]
    pub app: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TimeBucket {
    /// 桶的起始时间。
    pub ts: i64,
    pub flows: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

// ---------------------------------------------------------------------------
// 明文记录
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpQuery {
    #[serde(default)]
    pub from: Option<i64>,
    #[serde(default)]
    pub to: Option<i64>,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    /// 全文检索：在 URL、头和正文里查找。多个词之间是"与"的关系，
    /// 用双引号括起来表示短语。
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

impl Default for HttpQuery {
    fn default() -> Self {
        HttpQuery {
            from: None,
            to: None,
            app: None,
            host: None,
            method: None,
            status: None,
            text: None,
            limit: default_limit(),
            offset: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HttpSummary {
    pub id: u64,
    pub ts: i64,
    pub pid: u32,
    pub app_path: String,
    pub app_name: String,
    /// `http/1.1`、`h2`，或者 `raw`（不是 HTTP 的明文字节流）。
    pub protocol: String,
    pub method: String,
    pub host: String,
    /// 路径和查询串。
    pub path: String,
    /// 响应状态码；没有收到响应时为 0。
    pub status: u16,
    pub content_type: Option<String>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub duration_ms: u32,
    pub remote_ip: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HttpPage {
    pub total: u64,
    pub rows: Vec<HttpSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HttpBody {
    /// 正文的实际总长度（解压前，线路上的字节数）。
    pub size: u64,
    /// 保存下来的字节数（解压后）。
    pub stored: u64,
    /// 因超过 `body_limit_bytes` 被截断。
    pub truncated: bool,
    /// 正文是文本时的内容。
    pub text: Option<String>,
    /// 正文不是文本时的 Base64。
    pub base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HttpDetail {
    pub summary: HttpSummary,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<HttpBody>,
    pub response_body: Option<HttpBody>,
}
