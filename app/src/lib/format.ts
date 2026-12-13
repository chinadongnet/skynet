import type {
  Direction,
  FlowAction,
  Protocol,
  PromptOutcome,
  RememberDuration,
  RememberScope,
  RuleAction,
  SignatureState,
  StatsGroup,
} from '../api/types';

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const digits = unit === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${BYTE_UNITS[unit]}`;
}

export function formatRate(bytesPerSecond: number): string {
  return `${formatBytes(bytesPerSecond)}/s`;
}

const integer = new Intl.NumberFormat('zh-CN');

export function formatCount(value: number): string {
  return integer.format(value);
}

/** 大数的简写：12.3 万、4.5 亿。 */
export function formatCompact(value: number): string {
  if (value >= 1e8) return `${(value / 1e8).toFixed(value >= 1e9 ? 1 : 2)} 亿`;
  if (value >= 1e4) return `${(value / 1e4).toFixed(value >= 1e5 ? 1 : 2)} 万`;
  return integer.format(value);
}

const pad = (value: number, width = 2) => String(value).padStart(width, '0');

export function formatClock(ts: number, withMillis = false): string {
  const date = new Date(ts);
  const base = `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  return withMillis ? `${base}.${pad(date.getMilliseconds(), 3)}` : base;
}

export function formatDateTime(ts: number): string {
  const date = new Date(ts);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${formatClock(ts)}`;
}

/** 今天的只显示时间，其他日子带上月和日。 */
export function formatSmartTime(ts: number, now = Date.now()): string {
  const date = new Date(ts);
  const today = new Date(now);
  if (date.toDateString() === today.toDateString()) return formatClock(ts);
  const prefix = date.getFullYear() === today.getFullYear() ? '' : `${date.getFullYear()}-`;
  return `${prefix}${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${formatClock(ts)}`;
}

export function formatDuration(ms: number): string {
  if (ms < 0) ms = 0;
  if (ms < 1000) return `${Math.round(ms)} 毫秒`;
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} 分 ${seconds % 60} 秒`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} 小时 ${minutes % 60} 分`;
  return `${Math.floor(hours / 24)} 天 ${hours % 24} 小时`;
}

/** 还剩多久，粗略到够用：45 秒、37 分钟、2 小时 14 分、3 天。 */
export function formatRemaining(ms: number): string {
  const seconds = Math.max(0, Math.ceil(ms / 1000));
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} 分钟`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return minutes % 60 === 0 ? `${hours} 小时` : `${hours} 小时 ${minutes % 60} 分`;
  return `${Math.floor(hours / 24)} 天`;
}

/** 表格里用的紧凑时长：12s、3m05s、2h14m。 */
export function formatAge(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m${pad(seconds % 60)}s`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h${pad(minutes % 60)}m`;
  return `${Math.floor(hours / 24)}d${pad(hours % 24)}h`;
}

export function formatRelative(ts: number, now = Date.now()): string {
  // `now` 可能是几秒前取的，比 ts 还早一点；那也算“刚刚”。
  const delta = now - ts;
  if (delta < 5000) return '刚刚';
  if (delta < 60_000) return `${Math.floor(delta / 1000)} 秒前`;
  if (delta < 3_600_000) return `${Math.floor(delta / 60_000)} 分钟前`;
  if (delta < 86_400_000) return `${Math.floor(delta / 3_600_000)} 小时前`;
  return `${Math.floor(delta / 86_400_000)} 天前`;
}

/** `<input type="datetime-local">` 的值和时间戳互转（本地时区）。 */
export function toDateTimeLocal(ts: number): string {
  const date = new Date(ts);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function fromDateTimeLocal(value: string): number | null {
  if (!value) return null;
  const ts = new Date(value).getTime();
  return Number.isNaN(ts) ? null : ts;
}

/** IPv6 地址和端口放在一起时加方括号。 */
export function formatEndpoint(ip: string, port: number): string {
  if (!port) return ip;
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

export function baseName(path: string): string {
  const index = Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/'));
  return index >= 0 ? path.slice(index + 1) : path;
}

export const ACTION_LABEL: Record<FlowAction, string> = {
  observed: '仅记录',
  allowed: '已放行',
  blocked: '已阻止',
  pending: '等待决定',
};

export const DIRECTION_LABEL: Record<Direction, string> = { outbound: '出站', inbound: '入站' };

export const PROTOCOL_LABEL: Record<Protocol, string> = { tcp: 'TCP', udp: 'UDP', icmp: 'ICMP', other: '其他' };

export function protocolText(protocol: Protocol, number: number): string {
  return protocol === 'other' ? `协议 ${number}` : PROTOCOL_LABEL[protocol];
}

export const SIGNATURE_LABEL: Record<SignatureState, string> = {
  valid: '签名有效',
  unsigned: '没有签名',
  invalid: '签名校验失败',
  unknown: '未检查签名',
};

export const RULE_ACTION_LABEL: Record<RuleAction, string> = { allow: '放行', block: '阻止', ask: '询问' };

export const DURATION_LABEL: Record<RememberDuration, string> = {
  once: '仅本次',
  minutes15: '15 分钟',
  hour1: '1 小时',
  session: '到服务重启',
  forever: '永久',
};

export const SCOPE_LABEL: Record<RememberScope, string> = {
  destination: '这个目的地的这个端口',
  host: '这个目的地的任意端口',
  app: '这个程序的所有连接',
};

export const OUTCOME_LABEL: Record<PromptOutcome, string> = {
  answered: '用户回答',
  unknown: '没有收到驱动确认',
  mixed: '组内请求结果不同',
  rule: '由新规则顺带决定',
  timeout: '超时未回答',
  disconnected: '驱动断开，按离线策略处理',
  mode_changed: '已切回监控模式，直接放行',
};

export const STATS_GROUP_LABEL: Record<StatsGroup, string> = {
  app: '程序',
  host: '域名',
  remote_ip: '远端 IP',
  remote_port: '远端端口',
  publisher: '发布者',
};

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}
