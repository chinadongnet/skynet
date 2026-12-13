/**
 * skynet-ipc 的数据模型在界面一侧的镜像。
 *
 * 以 `crates/skynet-ipc/src/model.rs` 和 `lib.rs` 为准，逐个手工对应：
 * 字段名就是 JSON 里的 snake_case 名字，u64 是普通的 number，
 * `Option<T>` 是 `T | null`，时间戳是 Unix 毫秒。
 * 改了那个包之后要同步改这里。
 */

// ---------------------------------------------------------------------------
// 基本枚举
// ---------------------------------------------------------------------------

export type Mode = 'monitor' | 'block';
export type OfflinePolicy = 'allow' | 'deny';
export type Direction = 'outbound' | 'inbound';
export type Protocol = 'tcp' | 'udp' | 'icmp' | 'other';
export type FlowAction = 'observed' | 'allowed' | 'blocked' | 'pending';
export type FlowState = 'active' | 'closed' | 'interrupted';
export type SignatureState = 'valid' | 'unsigned' | 'invalid' | 'unknown';

// ---------------------------------------------------------------------------
// 状态与设置
// ---------------------------------------------------------------------------

export interface Status {
  apply_error?: string | null;
  cache_pending?: boolean;
  rules_revision?: number;
  flushed_revision?: number | null;
  redirect_receipt?: { confirmed_at: number; scope: TlsScope | null; app_count: number; port_count: number } | null;
  service_version: string;
  /** `driver`（内核驱动）或 `iphlp`（无驱动的开发模式，只能轮询 TCP 连接表）。 */
  backend: string;
  /** `backend` 不是 `driver` 时恒为 false。 */
  driver_connected: boolean;
  driver_version: string | null;
  driver_stats: DriverStats | null;
  /** 当前实际生效的模式。没有驱动时恒为 `monitor`。 */
  mode: Mode;
  tls: TlsStatus;
  active_flows: number;
  pending_prompts: number;
  uptime_secs: number;
  store: StoreStatus;
}

export interface DriverStats {
  events_queued: number;
  events_dropped: number;
  connects_seen: number;
  pends_started: number;
  pends_timed_out: number;
  pends_failed: number;
  cache_hits: number;
  flows_total: number;
  flows_active: number;
  redirects: number;
  pending_now: number;
}

export interface StoreStatus {
  /** 库内（未归档）的连接记录数。 */
  flow_rows: number;
  /** 已归档为 Parquet 的天数。 */
  archived_days: number;
  http_rows: number;
  database_bytes: number;
  archive_bytes: number;
  blob_bytes: number;
  index_bytes: number;
}

export interface TlsStatus {
  redirect_uncertain?: boolean;
  /** 解密是否正在生效（设置里开启、根证书已安装、代理在运行、驱动已连接）。 */
  active: boolean;
  ca_generated: boolean;
  ca_installed: boolean;
  /** 根证书的 SHA-256 指纹（十六进制）。 */
  ca_fingerprint: string | null;
  ca_not_after: number | null;
  proxy_port: number | null;
  /**
   * 被自动加入免解密名单的域名：程序不接受代理的证书（多半是证书固定）、
   * 服务器的证书没通过校验，或服务器要求客户端证书。
   */
  auto_bypassed: string[];
  inactive_reason: string | null;
}

export interface Settings {
  mode: Mode;
  /** 询问的等待时间（秒），超时按拒绝处理。范围 1..=300。 */
  pend_timeout_secs: number;
  offline_policy: OfflinePolicy;
  report_loopback: boolean;
  tls: TlsSettings;
  retention: RetentionSettings;
}

export type TlsScope = 'all_except' | 'only';

export interface TlsSettings {
  enabled: boolean;
  ports: number[];
  scope: TlsScope;
  /** 程序路径列表，含义取决于 `scope`。 */
  apps: string[];
  block_quic: boolean;
  /** 用户指定的免解密域名，支持 `*.example.com`。 */
  bypass_hosts: string[];
  body_limit_bytes: number;
  redact_headers: boolean;
}

export interface RetentionSettings {
  flow_hot_days: number;
  /** 0 表示不删除。 */
  flow_archive_days: number;
  plaintext_days: number;
  plaintext_max_mb: number;
}

// ---------------------------------------------------------------------------
// 程序与流
// ---------------------------------------------------------------------------

export interface AppInfo {
  path: string;
  name: string;
  signature: SignatureState;
  publisher: string | null;
  sha256: string | null;
  services: string[];
}

export interface ProcessRef {
  pid: number;
  name: string;
  path: string | null;
}

export interface FlowInfo {
  id: number;
  started_at: number;
  ended_at: number | null;
  pid: number;
  app: AppInfo;
  direction: Direction;
  protocol: Protocol;
  protocol_number: number;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  remote_host: string | null;
  bytes_out: number;
  bytes_in: number;
  packets_out: number;
  packets_in: number;
  state: FlowState;
  action: FlowAction;
  rule_id: number | null;
  decrypted: boolean;
}

export interface FlowUpdate {
  id: number;
  bytes_out: number;
  bytes_in: number;
  packets_out: number;
  packets_in: number;
  remote_host: string | null;
  action: FlowAction;
  /** 这条连接经过了解密代理。 */
  decrypted: boolean;
}

// ---------------------------------------------------------------------------
// 询问与规则
// ---------------------------------------------------------------------------

export interface PromptInfo {
  revision?: number;
  request_count?: number;
  members?: { pid: number; local_port: number; remote_ip: string }[];
  awaiting_driver?: boolean;
  prompt_id: number;
  created_at: number;
  /** 到这个时间还没有回答就按拒绝处理。 */
  expires_at: number;
  pid: number;
  app: AppInfo;
  /** 父进程链，从直接父进程开始。 */
  parents: ProcessRef[];
  direction: Direction;
  protocol: Protocol;
  protocol_number: number;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  remote_host: string | null;
}

export type RememberDuration = 'once' | 'minutes15' | 'hour1' | 'session' | 'forever';
export type RememberScope = 'destination' | 'host' | 'app';

export interface PromptAnswer {
  revision?: number;
  prompt_id: number;
  allow: boolean;
  duration?: RememberDuration;
  scope?: RememberScope;
}

export type PromptOutcome = 'answered' | 'rule' | 'timeout' | 'disconnected' | 'mode_changed' | 'unknown' | 'mixed';

export interface PromptResolved {
  prompt_id: number;
  allowed: boolean;
  reason: PromptOutcome;
}

export type RuleAction = 'allow' | 'block' | 'ask';

export interface Rule {
  from_prompt?: boolean;
  /** 0 表示尚未保存。 */
  id: number;
  name: string;
  enabled: boolean;
  action: RuleAction;
  priority: number;
  app_path: string | null;
  publisher: string | null;
  sha256: string | null;
  direction: Direction | null;
  protocol: Protocol | null;
  remote_host: string | null;
  remote_ip: string | null;
  remote_ports: string | null;
  expires_at: number | null;
  session_only: boolean;
  builtin: boolean;
  created_at: number;
  hits: number;
  last_hit_at: number | null;
}

// ---------------------------------------------------------------------------
// 历史查询
// ---------------------------------------------------------------------------

export interface FlowQuery {
  group?: { group_by: StatsGroup; key: string } | null;
  from?: number | null;
  to?: number | null;
  app?: string | null;
  host?: string | null;
  remote_ip?: string | null;
  remote_port?: number | null;
  protocol?: Protocol | null;
  direction?: Direction | null;
  action?: FlowAction | null;
  pid?: number | null;
  /** 默认 200。 */
  limit?: number;
  offset?: number;
}

export interface FlowPage {
  total: number;
  rows: FlowInfo[];
}

export type StatsGroup = 'app' | 'host' | 'remote_ip' | 'remote_port' | 'publisher';

export interface StatsQuery {
  from?: number | null;
  to?: number | null;
  group_by?: StatsGroup;
  app?: string | null;
  /** 默认 50。 */
  limit?: number;
}

export interface StatRow {
  key: string;
  flows: number;
  blocked: number;
  bytes_out: number;
  bytes_in: number;
}

export interface TimelineQuery {
  from: number;
  to: number;
  /** 每个桶的宽度（秒）。服务会把桶数限制在 2000 以内。 */
  bucket_secs: number;
  app?: string | null;
}

export interface TimeBucket {
  ts: number;
  flows: number;
  bytes_out: number;
  bytes_in: number;
}

// ---------------------------------------------------------------------------
// 明文记录
// ---------------------------------------------------------------------------

export interface HttpQuery {
  from?: number | null;
  to?: number | null;
  app?: string | null;
  host?: string | null;
  method?: string | null;
  status?: number | null;
  /** 全文检索：多个词之间是“与”，双引号括起来表示短语。 */
  text?: string | null;
  limit?: number;
  offset?: number;
}

export interface HttpSummary {
  id: number;
  ts: number;
  pid: number;
  app_path: string;
  app_name: string;
  /** `http/1.1`、`h2`，或者 `raw`（不是 HTTP 的明文字节流）。 */
  protocol: string;
  method: string;
  host: string;
  path: string;
  /** 没有收到响应时为 0。 */
  status: number;
  content_type: string | null;
  request_bytes: number;
  response_bytes: number;
  duration_ms: number;
  remote_ip: string;
  remote_port: number;
}

export interface HttpPage {
  total: number;
  rows: HttpSummary[];
}

export interface HttpBody {
  /** 正文的实际总长度（解压前，线路上的字节数）。 */
  size: number;
  /** 保存下来的字节数（解压后）。 */
  stored: number;
  truncated: boolean;
  text: string | null;
  base64: string | null;
}

export type HeaderPair = [name: string, value: string];

export interface HttpDetail {
  summary: HttpSummary;
  request_headers: HeaderPair[];
  response_headers: HeaderPair[];
  request_body: HttpBody | null;
  response_body: HttpBody | null;
}

// ---------------------------------------------------------------------------
// 消息
// ---------------------------------------------------------------------------

export interface IpcErrorBody {
  /** `bad_request`、`not_found`、`unavailable`、`internal`、`remember_failed`；中继额外会给出 `timeout`。 */
  code: string;
  message: string;
}

/** 服务主动推送的事件，形状就是线路上的 `{event, data}`。 */
export type Push =
  | { event: 'flow_opened'; data: FlowInfo }
  | { event: 'flow_updated'; data: FlowUpdate }
  | { event: 'flow_closed'; data: FlowInfo }
  | { event: 'prompt'; data: PromptInfo }
  | { event: 'prompt_resolved'; data: PromptResolved }
  | { event: 'http_captured'; data: HttpSummary }
  | { event: 'status_changed'; data: Status }
  | { event: 'events_lost'; data: { count: number } };

/** 每个方法的参数和结果类型。 */
export interface Methods {
  get_status: { params: void; result: Status };
  get_settings: { params: void; result: Settings };
  set_settings: { params: Settings; result: Settings };
  subscribe: { params: void; result: null };
  list_active_flows: { params: void; result: FlowInfo[] };
  list_prompts: { params: void; result: PromptInfo[] };
  resolve_prompt: { params: PromptAnswer; result: null };
  list_rules: { params: void; result: Rule[] };
  save_rule: { params: Rule; result: Rule };
  delete_rule: { params: { id: number }; result: null };
  query_flows: { params: FlowQuery; result: FlowPage };
  query_stats: { params: StatsQuery; result: StatRow[] };
  query_timeline: { params: TimelineQuery; result: TimeBucket[] };
  query_http: { params: HttpQuery; result: HttpPage };
  get_http: { params: { id: number }; result: HttpDetail };
  get_tls_status: { params: void; result: TlsStatus };
  install_ca: { params: void; result: TlsStatus };
  uninstall_ca: { params: void; result: TlsStatus };
  export_ca: { params: void; result: string };
  /** `host` 为空（或不给）表示清空整个自动免解密名单。 */
  clear_auto_bypass: { params: { host?: string | null }; result: TlsStatus };
  run_retention: { params: void; result: StoreStatus };
}

export type MethodName = keyof Methods;
