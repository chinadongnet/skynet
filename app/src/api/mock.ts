/**
 * 模拟后端：在内存里假装是 Skynet 服务。
 *
 * 不在 Tauri 里运行或者设置了 VITE_MOCK=1 时，界面的所有调用都落到这里。
 * 它实现 skynet-ipc 的每一个方法，并持续产生推送（流的打开、更新、关闭，
 * 阻止模式下偶尔出现的询问，解密得到的 HTTP 记录）。
 *
 * 这里的一切数据都是编造的，行为也只是对契约的一种合理猜测，
 * 不代表真实服务的行为。除了 `client.ts` 按需加载之外，界面的其他部分不依赖这个文件。
 */

import {
  ApiError,
  type ConnectionState,
  type MockControl,
  type MockLoad,
  type MockOptions,
  type Transport,
} from './transport';
import type {
  AppInfo,
  Direction,
  FlowAction,
  FlowInfo,
  FlowPage,
  FlowQuery,
  HeaderPair,
  HttpBody,
  HttpDetail,
  HttpPage,
  HttpQuery,
  HttpSummary,
  ProcessRef,
  PromptAnswer,
  PromptInfo,
  PromptOutcome,
  Protocol,
  Push,
  Rule,
  Settings,
  StatRow,
  StatsQuery,
  Status,
  StoreStatus,
  TimeBucket,
  TimelineQuery,
  TlsStatus,
} from './types';

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

const rand = Math.random;
const randInt = (min: number, max: number) => min + Math.floor(rand() * (max - min + 1));
const pick = <T>(items: readonly T[]): T => items[Math.floor(rand() * items.length)]!;
const chance = (probability: number) => rand() < probability;

function weightedPick<T>(items: readonly T[], weight: (item: T) => number): T {
  let total = 0;
  for (const item of items) total += weight(item);
  let cursor = rand() * total;
  for (const item of items) {
    cursor -= weight(item);
    if (cursor <= 0) return item;
  }
  return items[items.length - 1]!;
}

/** 可重复的伪随机数，用来让同一条 HTTP 记录每次生成出同样的内容。 */
function seeded(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hashString(text: string): number {
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function hex(length: number, random: () => number = rand): string {
  let out = '';
  while (out.length < length) out += Math.floor(random() * 16).toString(16);
  return out;
}

const clone = <T>(value: T): T => (value === undefined ? value : structuredClone(value));
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------
// 编造的程序和目的地
// ---------------------------------------------------------------------------

interface Dest {
  host: string | null;
  ip?: string;
  port: number;
  protocol: Protocol;
  direction?: Direction;
  weight?: number;
}

interface MockApp {
  info: AppInfo;
  pids: number[];
  parents: ProcessRef[];
  weight: number;
  dests: Dest[];
  userAgent: string;
}

const PUBLIC_PREFIXES = [13, 20, 23, 34, 52, 104, 142, 151, 185, 203, 220];
const ipCache = new Map<string, string>();

function ipForHost(host: string): string {
  let ip = ipCache.get(host);
  if (!ip) {
    const hash = hashString(host);
    if (hash % 7 === 0) {
      ip = `2606:4700:${(hash & 0xffff).toString(16)}::${((hash >>> 16) & 0xffff).toString(16)}`;
    } else {
      const a = PUBLIC_PREFIXES[hash % PUBLIC_PREFIXES.length];
      ip = `${a}.${(hash >>> 8) & 0xff}.${(hash >>> 16) & 0xff}.${((hash >>> 24) & 0xfd) + 1}`;
    }
    ipCache.set(host, ip);
  }
  return ip;
}

const tcp443 = (host: string, weight = 1): Dest => ({ host, port: 443, protocol: 'tcp', weight });

function app(
  path: string,
  signature: AppInfo['signature'],
  publisher: string | null,
  options: {
    pids: number[];
    weight: number;
    dests: Dest[];
    services?: string[];
    parents?: ProcessRef[];
    userAgent?: string;
  },
): MockApp {
  const name = path.split('\\').pop()!;
  return {
    info: {
      path,
      name,
      signature,
      publisher,
      sha256: signature === 'unknown' ? null : hex(64, seeded(hashString(path))),
      services: options.services ?? [],
    },
    pids: options.pids,
    parents: options.parents ?? [
      { pid: 6120, name: 'explorer.exe', path: 'C:\\Windows\\explorer.exe' },
      { pid: 1044, name: 'userinit.exe', path: null },
    ],
    weight: options.weight,
    dests: options.dests,
    userAgent: options.userAgent ?? `${name.replace(/\.exe$/i, '')}/1.0`,
  };
}

const SERVICES_PARENT: ProcessRef[] = [
  { pid: 828, name: 'services.exe', path: 'C:\\Windows\\System32\\services.exe' },
  { pid: 676, name: 'wininit.exe', path: 'C:\\Windows\\System32\\wininit.exe' },
];
const TERMINAL_PARENTS: ProcessRef[] = [
  { pid: 15320, name: 'pwsh.exe', path: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe' },
  {
    pid: 9984,
    name: 'WindowsTerminal.exe',
    path: 'C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal_1.21\\WindowsTerminal.exe',
  },
  { pid: 6120, name: 'explorer.exe', path: 'C:\\Windows\\explorer.exe' },
];

const APPS: MockApp[] = [
  app('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 'valid', 'Google LLC', {
    pids: [11204, 11260, 11312],
    weight: 30,
    userAgent:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
    dests: [
      tcp443('www.google.com', 4),
      tcp443('www.youtube.com', 3),
      tcp443('github.com', 4),
      tcp443('api.github.com', 3),
      tcp443('fonts.gstatic.com', 2),
      tcp443('stackoverflow.com', 2),
      tcp443('cdn.jsdelivr.net', 2),
      tcp443('www.bilibili.com', 3),
      tcp443('api.bilibili.com', 3),
      tcp443('docs.rs', 2),
      tcp443('ad.doubleclick.net', 1),
      { host: 'www.youtube.com', port: 443, protocol: 'udp', weight: 2 },
      { host: 'example.org', port: 80, protocol: 'tcp', weight: 1 },
    ],
  }),
  app('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'valid', 'Microsoft Corporation', {
    pids: [8420, 8468],
    weight: 14,
    userAgent:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0',
    dests: [
      tcp443('www.bing.com', 3),
      tcp443('edge.microsoft.com', 2),
      tcp443('login.live.com'),
      tcp443('www.baidu.com', 2),
      tcp443('www.zhihu.com', 2),
      tcp443('learn.microsoft.com', 2),
    ],
  }),
  app('C:\\Program Files\\Mozilla Firefox\\firefox.exe', 'valid', 'Mozilla Corporation', {
    pids: [13876],
    weight: 8,
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0',
    dests: [
      tcp443('developer.mozilla.org', 3),
      tcp443('zh.wikipedia.org', 2),
      tcp443('news.ycombinator.com', 2),
      tcp443('push.services.mozilla.com'),
    ],
  }),
  app('C:\\Users\\dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', 'valid', 'Microsoft Corporation', {
    pids: [17340, 17512],
    weight: 10,
    userAgent: 'VSCode/1.106.0 (Windows_NT x64)',
    dests: [
      tcp443('marketplace.visualstudio.com', 2),
      tcp443('update.code.visualstudio.com'),
      tcp443('api.github.com', 2),
      tcp443('copilot-proxy.githubusercontent.com', 4),
    ],
  }),
  app('C:\\Windows\\System32\\svchost.exe', 'valid', 'Microsoft Windows', {
    pids: [1820],
    weight: 12,
    services: ['Dnscache'],
    parents: SERVICES_PARENT,
    dests: [
      { host: null, ip: '223.5.5.5', port: 53, protocol: 'udp', weight: 5 },
      { host: null, ip: '8.8.8.8', port: 53, protocol: 'udp', weight: 2 },
      { host: null, ip: '2400:3200::1', port: 53, protocol: 'udp', weight: 1 },
    ],
  }),
  app('C:\\Windows\\System32\\svchost.exe', 'valid', 'Microsoft Windows', {
    pids: [3376],
    weight: 4,
    services: ['wuauserv', 'BITS', 'W32Time'],
    parents: SERVICES_PARENT,
    userAgent: 'Windows-Update-Agent/1223.2511.3012.0 Client-Protocol/2.80',
    dests: [
      tcp443('fe3cr.delivery.mp.microsoft.com', 2),
      { host: 'ctldl.windowsupdate.com', port: 80, protocol: 'tcp', weight: 2 },
      { host: 'time.windows.com', port: 123, protocol: 'udp', weight: 1 },
    ],
  }),
  app('C:\\Program Files\\Windows Defender\\MsMpEng.exe', 'valid', 'Microsoft Windows', {
    pids: [4412],
    weight: 2,
    parents: SERVICES_PARENT,
    dests: [tcp443('wdcp.microsoft.com'), tcp443('definitionupdates.microsoft.com')],
  }),
  app('C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe', 'valid', 'Microsoft Corporation', {
    pids: [9052],
    weight: 3,
    userAgent: 'Microsoft SkyDriveSync 25.201.1012.0005 ship; Windows NT 10.0 (26200)',
    dests: [tcp443('onedrive.live.com'), tcp443('skyapi.onedrive.live.com', 2)],
  }),
  app('C:\\Program Files\\Git\\mingw64\\bin\\git.exe', 'valid', 'Johannes Schindelin', {
    pids: [21044],
    weight: 3,
    parents: TERMINAL_PARENTS,
    userAgent: 'git/2.52.0.windows.1',
    dests: [tcp443('github.com', 3), { host: 'github.com', port: 22, protocol: 'tcp', weight: 1 }],
  }),
  app('C:\\Windows\\System32\\curl.exe', 'valid', 'Microsoft Corporation', {
    pids: [22316],
    weight: 2,
    parents: TERMINAL_PARENTS,
    userAgent: 'curl/8.16.0',
    dests: [tcp443('httpbin.org', 2), tcp443('ifconfig.me'), tcp443('example.com')],
  }),
  app('C:\\Program Files\\nodejs\\node.exe', 'valid', 'OpenJS Foundation', {
    pids: [19632, 19708],
    weight: 6,
    parents: [
      { pid: 17512, name: 'Code.exe', path: 'C:\\Users\\dev\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe' },
      ...TERMINAL_PARENTS.slice(2),
    ],
    userAgent: 'node',
    dests: [
      tcp443('registry.npmjs.org', 4),
      tcp443('api.anthropic.com', 2),
      tcp443('raw.githubusercontent.com', 1),
      { host: null, ip: '127.0.0.1', port: 5432, protocol: 'tcp', weight: 1 },
    ],
  }),
  app('D:\\work\\crawler\\.venv\\Scripts\\python.exe', 'unsigned', null, {
    pids: [23840],
    weight: 5,
    parents: TERMINAL_PARENTS,
    userAgent: 'python-requests/2.32.5',
    dests: [
      tcp443('pypi.org', 2),
      tcp443('files.pythonhosted.org', 2),
      tcp443('api.openai.com', 2),
      tcp443('httpbin.org', 1),
      { host: 'mirrors.tuna.tsinghua.edu.cn', port: 443, protocol: 'tcp', weight: 1 },
    ],
  }),
  app('C:\\Users\\dev\\.cargo\\bin\\cargo.exe', 'unsigned', null, {
    pids: [24612],
    weight: 3,
    parents: TERMINAL_PARENTS,
    userAgent: 'cargo/1.96.0 (30a34c682 2026-05-25)',
    dests: [tcp443('index.crates.io', 3), tcp443('static.crates.io', 2)],
  }),
  app('C:\\Program Files\\Tencent\\WeChat\\WeChat.exe', 'valid', 'Tencent Technology (Shenzhen) Company Limited', {
    pids: [14208],
    weight: 5,
    userAgent: 'MicroMessenger Client',
    dests: [
      tcp443('short.weixin.qq.com', 2),
      { host: 'szminorshort.weixin.qq.com', port: 8080, protocol: 'tcp', weight: 2 },
      { host: null, ip: '183.47.101.98', port: 8000, protocol: 'tcp', weight: 1 },
      tcp443('mp.weixin.qq.com', 2),
    ],
  }),
  app('C:\\Program Files (x86)\\Steam\\steam.exe', 'valid', 'Valve Corp.', {
    pids: [16088],
    weight: 3,
    userAgent: 'Valve/Steam HTTP Client 1.0',
    dests: [
      tcp443('store.steampowered.com', 2),
      tcp443('api.steampowered.com', 1),
      { host: null, ip: '162.254.197.40', port: 27017, protocol: 'udp', weight: 2 },
    ],
  }),
  app('C:\\Users\\dev\\AppData\\Local\\Temp\\7zS4F2A.tmp\\updater.exe', 'invalid', null, {
    pids: [25996],
    weight: 1,
    parents: [
      { pid: 25710, name: 'setup.exe', path: 'C:\\Users\\dev\\Downloads\\setup.exe' },
      { pid: 6120, name: 'explorer.exe', path: 'C:\\Windows\\explorer.exe' },
    ],
    dests: [
      { host: null, ip: '45.133.216.74', port: 8443, protocol: 'tcp', weight: 2 },
      tcp443('cdn-update.softdl.example', 1),
    ],
  }),
  app('System', 'unknown', null, {
    pids: [4],
    weight: 2,
    parents: [],
    dests: [
      { host: null, ip: '192.168.1.42', port: 445, protocol: 'tcp', direction: 'inbound', weight: 2 },
      { host: null, ip: '192.168.1.1', port: 0, protocol: 'icmp', weight: 1 },
      { host: null, ip: '192.168.1.57', port: 3389, protocol: 'tcp', direction: 'inbound', weight: 1 },
    ],
  }),
];

const PROTOCOL_NUMBERS: Record<Protocol, number> = { tcp: 6, udp: 17, icmp: 1, other: 47 };
const LOCAL_V4 = '192.168.1.23';
const LOCAL_V6 = '240e:3b4:38c1:7d20::1f2';

// ---------------------------------------------------------------------------
// 规则匹配（按 Rule 上的文档实现）
// ---------------------------------------------------------------------------

function wildcardMatch(pattern: string, value: string): boolean {
  const source = pattern
    .toLowerCase()
    .split('*')
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${source}$`).test(value.toLowerCase());
}

function hostMatch(pattern: string, host: string | null): boolean {
  if (!host) return false;
  const wanted = pattern.toLowerCase();
  const actual = host.toLowerCase();
  if (wanted.startsWith('*.')) return actual.endsWith(wanted.slice(1));
  return actual === wanted;
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = value * 256 + octet;
  }
  return value;
}

function ipMatch(pattern: string, ip: string): boolean {
  const [network, bitsText] = pattern.split('/');
  if (bitsText === undefined) return network!.toLowerCase() === ip.toLowerCase();
  const base = ipv4ToInt(network!);
  const target = ipv4ToInt(ip);
  const bits = Number(bitsText);
  if (base === null || target === null) {
    // IPv6 的 CIDR 这里只做整 16 位组的前缀比较，够模拟用了。
    const groups = Math.floor(bits / 16);
    const prefix = network!.toLowerCase().split(':').slice(0, groups).join(':');
    return ip.toLowerCase().startsWith(prefix);
  }
  if (bits <= 0) return true;
  const size = 2 ** (32 - Math.min(bits, 32));
  return Math.floor(base / size) === Math.floor(target / size);
}

function portsMatch(spec: string, port: number): boolean {
  return spec.split(',').some((part) => {
    const [low, high] = part.trim().split('-').map(Number);
    if (low === undefined || Number.isNaN(low)) return false;
    return high === undefined ? port === low : port >= low && port <= high;
  });
}

interface Target {
  app: AppInfo;
  direction: Direction;
  protocol: Protocol;
  remote_host: string | null;
  remote_ip: string;
  remote_port: number;
}

function ruleMatches(rule: Rule, target: Target): boolean {
  if (rule.app_path && !wildcardMatch(rule.app_path, target.app.path)) return false;
  if (rule.publisher) {
    if (target.app.signature !== 'valid') return false;
    if ((target.app.publisher ?? '').toLowerCase() !== rule.publisher.toLowerCase()) return false;
  }
  if (rule.sha256 && rule.sha256.toLowerCase() !== (target.app.sha256 ?? '')) return false;
  if (rule.direction && rule.direction !== target.direction) return false;
  if (rule.protocol && rule.protocol !== target.protocol) return false;
  if (rule.remote_host && !hostMatch(rule.remote_host, target.remote_host)) return false;
  if (rule.remote_ip && !ipMatch(rule.remote_ip, target.remote_ip)) return false;
  if (rule.remote_ports && !portsMatch(rule.remote_ports, target.remote_port)) return false;
  return true;
}

function specificity(rule: Rule): number {
  return [
    rule.app_path,
    rule.publisher,
    rule.sha256,
    rule.direction,
    rule.protocol,
    rule.remote_host,
    rule.remote_ip,
    rule.remote_ports,
  ].filter((condition) => condition !== null && condition !== '').length;
}

const ACTION_RANK = { block: 2, ask: 1, allow: 0 } as const;

// ---------------------------------------------------------------------------
// HTTP 记录的内容
// ---------------------------------------------------------------------------

type BodyKind = 'json' | 'bigjson' | 'html' | 'js' | 'png' | 'binary' | 'empty' | 'pending' | 'raw';

interface HttpTemplate {
  method: string;
  path: string;
  kind: BodyKind;
  contentType: string | null;
  weight: number;
  requestJson?: boolean;
  status?: number;
}

const HTTP_TEMPLATES: HttpTemplate[] = [
  { method: 'GET', path: '/api/v1/users/{n}', kind: 'json', contentType: 'application/json; charset=utf-8', weight: 10 },
  { method: 'GET', path: '/api/v2/search?q=rust+wfp&page={n}', kind: 'json', contentType: 'application/json', weight: 6 },
  { method: 'POST', path: '/api/v1/events', kind: 'json', contentType: 'application/json', weight: 8, requestJson: true },
  { method: 'POST', path: '/v1/chat/completions', kind: 'json', contentType: 'application/json', weight: 4, requestJson: true },
  { method: 'GET', path: '/', kind: 'html', contentType: 'text/html; charset=utf-8', weight: 5 },
  { method: 'GET', path: '/static/js/app.{h}.js', kind: 'js', contentType: 'application/javascript', weight: 5 },
  { method: 'GET', path: '/static/img/banner-{n}.png', kind: 'png', contentType: 'image/png', weight: 4 },
  { method: 'GET', path: '/download/pkg-{n}.tar.gz', kind: 'binary', contentType: 'application/octet-stream', weight: 3 },
  { method: 'GET', path: '/api/v1/feed?cursor={h}&size=500', kind: 'bigjson', contentType: 'application/json', weight: 2 },
  { method: 'PUT', path: '/upload/{h}', kind: 'empty', contentType: null, weight: 2, requestJson: true, status: 204 },
  { method: 'DELETE', path: '/api/v1/sessions/{h}', kind: 'empty', contentType: null, weight: 1, status: 204 },
  { method: 'GET', path: '/events/stream?channel={n}', kind: 'pending', contentType: null, weight: 1, status: 0 },
  { method: '', path: '', kind: 'raw', contentType: null, weight: 1, status: 0 },
];

const STATUS_POOL = [200, 200, 200, 200, 200, 200, 200, 201, 301, 304, 304, 401, 403, 404, 404, 429, 500, 502];
const ZH_TITLES = ['连接已建立', '用户资料', '最近的提交', '下载队列', '同步完成', '需要重新登录', '推荐内容', '构建产物'];
const EN_WORDS = ['alpha', 'bravo', 'kernel', 'packet', 'filter', 'socket', 'shield', 'relay', 'vector', 'cipher'];
const REDACTED = '<redacted>';

interface MockHttp {
  summary: HttpSummary;
  kind: BodyKind;
  requestJson: boolean;
  redacted: boolean;
  userAgent: string;
}

let pngCache: string[] | null = null;

/** 用 canvas 现画几张小图，当作抓到的图片响应。 */
function samplePngs(): string[] {
  if (pngCache) return pngCache;
  pngCache = [];
  for (const hue of [226, 150, 28, 320]) {
    try {
      const canvas = document.createElement('canvas');
      canvas.width = 240;
      canvas.height = 96;
      const context = canvas.getContext('2d')!;
      const gradient = context.createLinearGradient(0, 0, 240, 96);
      gradient.addColorStop(0, `hsl(${hue} 70% 55%)`);
      gradient.addColorStop(1, `hsl(${(hue + 60) % 360} 70% 30%)`);
      context.fillStyle = gradient;
      context.fillRect(0, 0, 240, 96);
      context.fillStyle = 'rgba(255,255,255,.9)';
      context.font = '600 20px sans-serif';
      context.fillText('MOCK IMAGE', 18, 56);
      pngCache.push(canvas.toDataURL('image/png').split(',')[1]!);
    } catch {
      // 没有 canvas 的环境：退回一张 1x1 的 PNG。
      pngCache.push('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==');
    }
  }
  return pngCache;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function jsonResponseText(random: () => number, itemCount: number): string {
  const items = Array.from({ length: itemCount }, (_, index) => ({
    id: 1000 + Math.floor(random() * 90000),
    name: `${EN_WORDS[Math.floor(random() * EN_WORDS.length)]}-${index}`,
    title: ZH_TITLES[Math.floor(random() * ZH_TITLES.length)],
    tags: [EN_WORDS[Math.floor(random() * EN_WORDS.length)], EN_WORDS[Math.floor(random() * EN_WORDS.length)]],
    score: Math.round(random() * 10000) / 100,
    active: random() > 0.3,
    created_at: new Date(Date.UTC(2026, 10, 1 + Math.floor(random() * 30), Math.floor(random() * 24))).toISOString(),
    meta: { region: 'cn-east-1', trace: hex(16, random), retries: Math.floor(random() * 3), parent: null },
  }));
  return JSON.stringify({
    code: 0,
    message: 'ok',
    request_id: hex(24, random),
    data: { total: itemCount * 7, has_more: random() > 0.5, items },
  });
}

function jsonRequestText(random: () => number, path: string): string {
  if (path.includes('chat/completions')) {
    return JSON.stringify({
      model: 'mock-large-2',
      stream: false,
      temperature: 0.2,
      messages: [
        { role: 'system', content: '你是一个代码助手。' },
        { role: 'user', content: '解释一下 WFP 的 ALE 层是做什么的。' },
      ],
    });
  }
  return JSON.stringify({
    event: 'page_view',
    session: hex(12, random),
    ts: 1764950000000 + Math.floor(random() * 1e7),
    props: { path: '/dashboard', referrer: null, viewport: [1920, 1080], lang: 'zh-CN' },
  });
}

const utf8Length = (text: string) => new TextEncoder().encode(text).length;

function textBody(text: string, wireRatio = 1): HttpBody {
  const stored = utf8Length(text);
  return { size: Math.max(1, Math.round(stored * wireRatio)), stored, truncated: false, text, base64: null };
}

function buildHttpDetail(record: MockHttp): HttpDetail {
  const { summary, kind } = record;
  const random = seeded(summary.id * 2654435761);
  const secret = (value: string) => (record.redacted ? REDACTED : value);

  let requestBody: HttpBody | null = null;
  let responseBody: HttpBody | null = null;
  let responseEncoding: string | null = null;

  if (record.requestJson) requestBody = textBody(jsonRequestText(random, summary.path));

  // 304、301 这类响应没有正文。
  const bodyless = kind !== 'raw' && (summary.status === 304 || summary.status === 301);

  switch (bodyless ? 'empty' : kind) {
    case 'json':
      if (summary.status >= 400) {
        responseBody = textBody(
          JSON.stringify({ code: summary.status, message: summary.status === 401 ? '登录已过期' : 'request failed', request_id: hex(24, random) }),
        );
      } else {
        responseBody = textBody(jsonResponseText(random, 3 + Math.floor(random() * 6)), 0.34);
        responseEncoding = 'gzip';
      }
      break;
    case 'bigjson': {
      const full = jsonResponseText(random, 900);
      const text = full.slice(0, 120_000);
      responseBody = {
        size: Math.round(full.length * 14.5),
        stored: utf8Length(text),
        truncated: true,
        text,
        base64: null,
      };
      responseEncoding = 'br';
      break;
    }
    case 'html':
      responseBody = textBody(
        `<!doctype html>\n<html lang="zh-CN">\n<head>\n  <meta charset="utf-8">\n  <title>${summary.host}</title>\n  <link rel="stylesheet" href="/static/css/site.${hex(8, random)}.css">\n</head>\n<body>\n  <header><h1>欢迎访问 ${summary.host}</h1></header>\n  <main id="app" data-build="${hex(7, random)}"></main>\n  <script src="/static/js/app.${hex(8, random)}.js" defer></script>\n</body>\n</html>\n`,
        0.5,
      );
      responseEncoding = 'gzip';
      break;
    case 'js':
      responseBody = textBody(
        `!function(){"use strict";var e=${JSON.stringify({ build: hex(7, random), api: `https://${summary.host}/api` })};` +
          Array.from({ length: 40 }, (_, i) => `function f${i}(t){return t.${EN_WORDS[i % EN_WORDS.length]}?t.${EN_WORDS[i % EN_WORDS.length]}+${i}:null}`).join(';') +
          `;window.__APP__=e}();\n`,
        0.3,
      );
      responseEncoding = 'br';
      break;
    case 'png': {
      const pngs = samplePngs();
      const base64 = pngs[summary.id % pngs.length]!;
      const stored = Math.floor((base64.length * 3) / 4);
      responseBody = { size: stored, stored, truncated: false, text: null, base64 };
      break;
    }
    case 'binary': {
      const bytes = new Uint8Array(2048 + Math.floor(random() * 4096));
      for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(random() * 256);
      bytes.set([0x1f, 0x8b, 0x08, 0x00]);
      const truncated = summary.id % 2 === 0;
      responseBody = {
        size: truncated ? 18_734_112 + summary.id : bytes.length,
        stored: bytes.length,
        truncated,
        text: null,
        base64: bytesToBase64(bytes),
      };
      break;
    }
    case 'raw': {
      requestBody = textBody(`*3\r\n$3\r\nSET\r\n$7\r\nsession\r\n$12\r\n${hex(12, random)}\r\n`);
      responseBody = textBody('+OK\r\n');
      break;
    }
    case 'empty':
    case 'pending':
      break;
  }

  const requestHeaders: HeaderPair[] = [];
  const responseHeaders: HeaderPair[] = [];
  if (kind !== 'raw') {
    requestHeaders.push(
      [summary.protocol === 'h2' ? ':authority' : 'Host', summary.host],
      ['User-Agent', record.userAgent],
      ['Accept', kind === 'html' ? 'text/html,application/xhtml+xml,*/*;q=0.8' : '*/*'],
      ['Accept-Encoding', 'gzip, deflate, br, zstd'],
      ['Accept-Language', 'zh-CN,zh;q=0.9,en;q=0.8'],
    );
    if (summary.id % 3 !== 0) requestHeaders.push(['Authorization', secret(`Bearer mock_${hex(40, random)}`)]);
    if (summary.id % 2 === 0) requestHeaders.push(['Cookie', secret(`sid=${hex(32, random)}; theme=dark`)]);
    if (requestBody) {
      requestHeaders.push(['Content-Type', 'application/json'], ['Content-Length', String(requestBody.size)]);
    }
    if (kind !== 'pending') {
      responseHeaders.push(
        ['Date', new Date(summary.ts).toUTCString()],
        ['Server', pick(['nginx', 'cloudflare', 'envoy', 'gws'])],
      );
      if (summary.content_type) responseHeaders.push(['Content-Type', summary.content_type]);
      if (responseEncoding) responseHeaders.push(['Content-Encoding', responseEncoding], ['Vary', 'Accept-Encoding']);
      if (responseBody) responseHeaders.push(['Content-Length', String(responseBody.size)]);
      if (summary.status === 301) responseHeaders.push(['Location', `https://${summary.host}/home`]);
      if (summary.id % 4 === 0) responseHeaders.push(['Set-Cookie', secret(`sid=${hex(32, random)}; Path=/; HttpOnly; Secure`)]);
      responseHeaders.push(
        ['Cache-Control', kind === 'js' || kind === 'png' ? 'public, max-age=31536000, immutable' : 'no-store'],
        ['X-Request-Id', hex(24, random)],
      );
    }
  }

  return {
    summary: { ...summary },
    request_headers: requestHeaders,
    response_headers: responseHeaders,
    request_body: requestBody,
    response_body: responseBody,
  };
}

// ---------------------------------------------------------------------------
// 模拟服务
// ---------------------------------------------------------------------------

interface LoadProfile {
  target: number;
  opensPerTick: number;
  updatesPerTick: number;
}

const TICK_MS = 200;
const LOADS: Record<MockLoad, LoadProfile> = {
  light: { target: 60, opensPerTick: 0.3, updatesPerTick: 5 },
  normal: { target: 320, opensPerTick: 2, updatesPerTick: 30 },
  heavy: { target: 5000, opensPerTick: 8, updatesPerTick: 400 },
};
const HISTORY_CAP = 40_000;
const HTTP_CAP = 6_000;
const DAY = 86_400_000;

interface PendingPrompt {
  info: PromptInfo;
  flowId: number;
  timer: ReturnType<typeof setTimeout>;
}

class MockService implements Transport, MockControl {
  readonly kind = 'mock' as const;
  readonly mock: MockControl = this;

  private pushListeners = new Set<(push: Push) => void>();
  private connectionListeners = new Set<(state: ConnectionState) => void>();
  private optionListeners = new Set<() => void>();

  private options: MockOptions = { load: 'normal', backend: 'driver', driverConnected: true, serviceUp: true, autoPrompts: true };
  private startedAt = Date.now();

  private settings: Settings = {
    mode: 'block',
    pend_timeout_secs: 30,
    offline_policy: 'allow',
    report_loopback: false,
    tls: {
      enabled: true,
      ports: [443],
      scope: 'all_except',
      apps: ['C:\\Program Files\\Tencent\\WeChat\\WeChat.exe'],
      block_quic: true,
      bypass_hosts: ['*.apple.com', 'login.live.com'],
      body_limit_bytes: 1024 * 1024,
      redact_headers: true,
    },
    retention: { flow_hot_days: 7, flow_archive_days: 0, plaintext_days: 7, plaintext_max_mb: 2048 },
  };

  private ca = {
    generated: true,
    installed: true,
    fingerprint: hex(64),
    notAfter: Date.now() + 3650 * DAY,
  };
  private autoBypassed = ['short.weixin.qq.com', 'gateway.icloud.com', 'api.steampowered.com', 'push.services.mozilla.com'];
  private archivedDays = 23;

  private rules: Rule[] = [];
  private nextRuleId = 1;

  private nextFlowId = 1;
  private active = new Map<number, FlowInfo>();
  private activeIds: number[] = [];
  private activeIndex = new Map<number, number>();
  /** 已结束的流，按开始时间升序。 */
  private history: FlowInfo[] = [];

  private nextHttpId = 1;
  private http: MockHttp[] = [];
  private httpById = new Map<number, MockHttp>();
  private haystacks = new Map<number, string>();

  private nextPromptId = 1;
  private prompts = new Map<number, PendingPrompt>();
  private nextPromptAt = Date.now() + 6000;

  private openCarry = 0;
  private stats = {
    events_queued: 0,
    events_dropped: 0,
    connects_seen: 0,
    pends_started: 0,
    pends_timed_out: 0,
    pends_failed: 0,
    cache_hits: 0,
    flows_total: 0,
    redirects: 0,
  };

  constructor() {
    this.seedRules();
    this.seedHistory();
    this.seedHttp();
    this.fillActive();
    setInterval(() => this.tick(), TICK_MS);
  }

  // ---- Transport ----------------------------------------------------------

  async call(method: string, params?: unknown): Promise<unknown> {
    await sleep(15 + rand() * 60);
    if (!this.options.serviceUp) {
      throw new ApiError('unavailable', '服务未连接：Skynet 服务没有运行（模拟）');
    }
    return clone(this.dispatch(method, params));
  }

  onPush(listener: (push: Push) => void): () => void {
    this.pushListeners.add(listener);
    return () => this.pushListeners.delete(listener);
  }

  onConnection(listener: (state: ConnectionState) => void): () => void {
    this.connectionListeners.add(listener);
    return () => this.connectionListeners.delete(listener);
  }

  async connectionState(): Promise<ConnectionState> {
    return this.currentConnection();
  }

  private currentConnection(): ConnectionState {
    return this.options.serviceUp
      ? { connected: true, reason: null, message: null }
      : { connected: false, reason: 'not_running', message: 'Skynet 服务没有运行（模拟的断开）' };
  }

  private push(push: Push): void {
    if (!this.options.serviceUp) return;
    // 推送的数据和内部状态脱钩，免得界面改到模拟服务的对象。
    const copy = clone(push);
    for (const listener of this.pushListeners) listener(copy);
  }

  private dispatch(method: string, params: unknown): unknown {
    switch (method) {
      case 'get_status':
        return this.status();
      case 'get_settings':
        return this.settings;
      case 'set_settings':
        return this.setSettings(params as Settings);
      case 'subscribe':
        return null;
      case 'list_active_flows':
        return [...this.active.values()];
      case 'list_prompts':
        return [...this.prompts.values()].map((pending) => pending.info);
      case 'resolve_prompt':
        return this.resolvePrompt(params as PromptAnswer);
      case 'list_rules':
        this.dropExpiredRules();
        return this.rules;
      case 'save_rule':
        return this.saveRule(params as Rule);
      case 'delete_rule':
        return this.deleteRule((params as { id: number }).id);
      case 'query_flows':
        return this.queryFlows((params ?? {}) as FlowQuery);
      case 'query_stats':
        return this.queryStats((params ?? {}) as StatsQuery);
      case 'query_timeline':
        return this.queryTimeline(params as TimelineQuery);
      case 'query_http':
        return this.queryHttp((params ?? {}) as HttpQuery);
      case 'get_http': {
        const record = this.httpById.get((params as { id: number }).id);
        if (!record) throw new ApiError('not_found', '没有这条明文记录（可能已被清理）');
        return buildHttpDetail(record);
      }
      case 'get_tls_status':
        return this.tlsStatus();
      case 'install_ca':
        this.ca.generated = true;
        this.ca.installed = true;
        this.statusChanged();
        return this.tlsStatus();
      case 'uninstall_ca':
        this.ca.installed = false;
        this.settings.tls.enabled = false;
        this.statusChanged();
        return this.tlsStatus();
      case 'export_ca':
        if (!this.ca.generated) throw new ApiError('not_found', '还没有生成根证书');
        return [
          '-----BEGIN CERTIFICATE-----',
          'TU9DSy1DRVJUSUZJQ0FURS0tLVRoaXMtaXMtbm90LWEtcmVhbC1jZXJ0aWZpY2F0',
          'ZS4tSXQtaXMtcHJvZHVjZWQtYnktdGhlLVNreW5ldC1tb2NrLWJhY2tlbmQtZm9y',
          'LVVJLWRldmVsb3BtZW50LW9ubHkuLS0tTU9DSy1DRVJUSUZJQ0FURS0tLQ==',
          '-----END CERTIFICATE-----',
          '',
        ].join('\n');
      case 'clear_auto_bypass': {
        const host = (params as { host?: string | null } | undefined)?.host;
        this.autoBypassed = host ? this.autoBypassed.filter((item) => item !== host) : [];
        this.statusChanged();
        return this.tlsStatus();
      }
      case 'run_retention':
        return this.runRetention();
      default:
        throw new ApiError('bad_request', `未知的方法：${method}`);
    }
  }

  // ---- MockControl --------------------------------------------------------

  getOptions(): MockOptions {
    return this.options;
  }

  subscribe(listener: () => void): () => void {
    this.optionListeners.add(listener);
    return () => this.optionListeners.delete(listener);
  }

  private setOptions(patch: Partial<MockOptions>): void {
    this.options = { ...this.options, ...patch };
    for (const listener of this.optionListeners) listener();
  }

  setLoad(load: MockLoad): void {
    this.setOptions({ load });
  }

  setBackend(backend: 'driver' | 'iphlp'): void {
    if (backend === this.options.backend) return;
    this.cancelPrompts('disconnected');
    this.closeAllActive();
    this.setOptions({ backend, driverConnected: backend === 'driver' });
    this.statusChanged();
  }

  setDriverConnected(connected: boolean): void {
    if (this.options.backend !== 'driver' || connected === this.options.driverConnected) return;
    if (!connected) {
      this.cancelPrompts('disconnected');
      this.closeAllActive();
    }
    this.setOptions({ driverConnected: connected });
    this.statusChanged();
  }

  setServiceUp(up: boolean): void {
    if (up === this.options.serviceUp) return;
    if (!up) {
      for (const pending of this.prompts.values()) clearTimeout(pending.timer);
      this.prompts.clear();
      for (const flow of this.active.values()) this.archive({ ...flow, state: 'closed', ended_at: Date.now() });
      this.clearActive();
      this.setOptions({ serviceUp: false });
    } else {
      // 相当于服务重启：会话规则没了，运行时间归零。
      this.rules = this.rules.filter((rule) => !rule.session_only);
      this.startedAt = Date.now();
      this.setOptions({ serviceUp: true });
      this.fillActive();
    }
    const state = this.currentConnection();
    for (const listener of this.connectionListeners) listener(state);
  }

  setAutoPrompts(enabled: boolean): void {
    this.setOptions({ autoPrompts: enabled });
  }

  triggerPrompt(): boolean {
    if (!this.options.serviceUp || this.effectiveMode() !== 'block') return false;
    const candidates = APPS.flatMap((mockApp) => mockApp.dests.map((dest) => ({ mockApp, dest })))
      .filter(({ mockApp, dest }) => {
        const decision = this.decide(this.targetOf(mockApp, dest), false);
        return decision.action === 'ask' || decision.action === 'none';
      })
      .filter(({ mockApp }) => ![...this.prompts.values()].some((pending) => pending.info.app.path === mockApp.info.path));
    const chosen = candidates.length > 0 ? pick(candidates) : null;
    if (chosen) {
      this.startPrompt(chosen.mockApp, chosen.dest);
    } else {
      // 所有编造的程序都有规则或者已经在询问了：再编一个没见过的。
      const serial = this.nextPromptId;
      const stranger = app(`C:\\Users\\dev\\Downloads\\tool-${serial}.exe`, 'unsigned', null, {
        pids: [26000 + serial],
        weight: 0,
        dests: [tcp443(`c${serial}.unknown-host.example`)],
      });
      this.startPrompt(stranger, stranger.dests[0]!);
    }
    return true;
  }

  triggerEventsLost(): void {
    const count = randInt(40, 900);
    this.stats.events_dropped += count;
    this.push({ event: 'events_lost', data: { count } });
  }

  // ---- 状态与设置 ---------------------------------------------------------

  private driverOnline(): boolean {
    return this.options.backend === 'driver' && this.options.driverConnected;
  }

  private effectiveMode(): 'monitor' | 'block' {
    return this.settings.mode === 'block' && this.driverOnline() ? 'block' : 'monitor';
  }

  private tlsActive(): boolean {
    return this.settings.tls.enabled && this.ca.installed && this.driverOnline();
  }

  private tlsStatus(): TlsStatus {
    let reason: string | null = null;
    if (!this.settings.tls.enabled) reason = '设置里没有开启解密';
    else if (!this.ca.installed) reason = '根证书没有安装到系统受信任根存储';
    else if (this.options.backend !== 'driver') reason = '当前没有使用内核驱动，无法把连接重定向到解密代理';
    else if (!this.options.driverConnected) reason = '驱动未连接';
    return {
      active: reason === null,
      ca_generated: this.ca.generated,
      ca_installed: this.ca.installed,
      ca_fingerprint: this.ca.generated ? this.ca.fingerprint : null,
      ca_not_after: this.ca.generated ? this.ca.notAfter : null,
      proxy_port: reason === null ? 47811 : null,
      auto_bypassed: this.autoBypassed,
      inactive_reason: reason,
    };
  }

  private storeStatus(): StoreStatus {
    let blob = 0;
    for (const record of this.http) blob += record.summary.request_bytes + record.summary.response_bytes;
    return {
      flow_rows: this.history.length + this.active.size,
      archived_days: this.archivedDays,
      http_rows: this.http.length,
      database_bytes: (this.history.length + this.active.size) * 236 + 4 * 1024 * 1024,
      archive_bytes: this.archivedDays * 13_870_000,
      blob_bytes: blob,
      index_bytes: Math.round(blob * 0.18) + 1024 * 1024,
    };
  }

  private status(): Status {
    const online = this.driverOnline();
    return {
      service_version: '0.1.0-mock',
      backend: this.options.backend,
      driver_connected: online,
      driver_version: online ? '1.0' : null,
      driver_stats: online
        ? { ...this.stats, flows_active: this.active.size, pending_now: this.prompts.size }
        : null,
      mode: this.effectiveMode(),
      tls: this.tlsStatus(),
      active_flows: this.active.size,
      pending_prompts: this.prompts.size,
      uptime_secs: Math.floor((Date.now() - this.startedAt) / 1000),
      store: this.storeStatus(),
    };
  }

  private statusChanged(): void {
    this.push({ event: 'status_changed', data: this.status() });
  }

  private setSettings(next: Settings): Settings {
    if (!next || typeof next !== 'object' || !next.tls || !next.retention) {
      throw new ApiError('bad_request', '设置的格式不对');
    }
    const clampInt = (value: number, min: number, max: number) =>
      Math.min(max, Math.max(min, Math.round(Number(value) || 0)));
    const cleanList = (items: string[]) => [...new Set(items.map((item) => item.trim()).filter(Boolean))];
    const wasBlock = this.effectiveMode() === 'block';
    this.settings = {
      mode: next.mode === 'block' ? 'block' : 'monitor',
      pend_timeout_secs: clampInt(next.pend_timeout_secs, 1, 300),
      offline_policy: next.offline_policy === 'deny' ? 'deny' : 'allow',
      report_loopback: Boolean(next.report_loopback),
      tls: {
        enabled: Boolean(next.tls.enabled),
        ports: [...new Set(next.tls.ports.map((port) => clampInt(port, 1, 65535)))].sort((a, b) => a - b),
        scope: next.tls.scope === 'only' ? 'only' : 'all_except',
        apps: cleanList(next.tls.apps),
        block_quic: Boolean(next.tls.block_quic),
        bypass_hosts: cleanList(next.tls.bypass_hosts).map((host) => host.toLowerCase()),
        body_limit_bytes: clampInt(next.tls.body_limit_bytes, 1024, 64 * 1024 * 1024),
        redact_headers: Boolean(next.tls.redact_headers),
      },
      retention: {
        flow_hot_days: clampInt(next.retention.flow_hot_days, 1, 365),
        flow_archive_days: clampInt(next.retention.flow_archive_days, 0, 3650),
        plaintext_days: clampInt(next.retention.plaintext_days, 1, 365),
        plaintext_max_mb: clampInt(next.retention.plaintext_max_mb, 16, 1024 * 1024),
      },
    };
    if (wasBlock && this.effectiveMode() !== 'block') {
      // 切回监控模式：等待中的连接全部放行。
      for (const pending of [...this.prompts.values()]) this.finishPrompt(pending, true, 'mode_changed');
    }
    this.statusChanged();
    return this.settings;
  }

  private runRetention(): StoreStatus {
    const flowCutoff = Date.now() - this.settings.retention.flow_hot_days * DAY;
    const before = this.history.length;
    this.history = this.history.filter((flow) => flow.started_at >= flowCutoff);
    if (this.history.length < before) this.archivedDays += 1;
    const httpCutoff = Date.now() - this.settings.retention.plaintext_days * DAY;
    const kept = this.http.filter((record) => record.summary.ts >= httpCutoff);
    for (const record of this.http) {
      if (record.summary.ts < httpCutoff) {
        this.httpById.delete(record.summary.id);
        this.haystacks.delete(record.summary.id);
      }
    }
    this.http = kept;
    return this.storeStatus();
  }

  // ---- 规则 ---------------------------------------------------------------

  private makeRule(fields: Partial<Rule> & Pick<Rule, 'name' | 'action'>): Rule {
    return {
      id: this.nextRuleId++,
      enabled: true,
      priority: 0,
      app_path: null,
      publisher: null,
      sha256: null,
      direction: null,
      protocol: null,
      remote_host: null,
      remote_ip: null,
      remote_ports: null,
      expires_at: null,
      session_only: false,
      builtin: false,
      created_at: Date.now(),
      hits: 0,
      last_hit_at: null,
      ...fields,
    };
  }

  private seedRules(): void {
    const now = Date.now();
    const ago = (days: number) => now - days * DAY;
    const seed = (fields: Partial<Rule> & Pick<Rule, 'name' | 'action'>, hits = 0, createdDaysAgo = 20) => {
      this.rules.push(
        this.makeRule({
          created_at: ago(createdDaysAgo),
          hits,
          last_hit_at: hits > 0 ? now - randInt(2_000, 3_600_000) : null,
          ...fields,
        }),
      );
    };
    seed({ name: '核心网络：DNS 查询', action: 'allow', priority: 1000, builtin: true, protocol: 'udp', remote_ports: '53', app_path: 'C:\\Windows\\System32\\svchost.exe' }, 48213, 31);
    seed({ name: '核心网络：DHCP', action: 'allow', priority: 1000, builtin: true, protocol: 'udp', remote_ports: '67,68' }, 96, 31);
    seed({ name: '核心网络：时间同步', action: 'allow', priority: 1000, builtin: true, protocol: 'udp', remote_ports: '123' }, 412, 31);
    seed({ name: '允许 Microsoft Windows 组件', action: 'allow', publisher: 'Microsoft Windows', direction: 'outbound' }, 9321);
    seed({ name: '允许 Microsoft 签名的程序', action: 'allow', publisher: 'Microsoft Corporation', direction: 'outbound' }, 15877);
    seed({ name: '允许 Google 签名的程序', action: 'allow', publisher: 'Google LLC', direction: 'outbound' }, 31240);
    seed({ name: '允许 Firefox', action: 'allow', app_path: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe' }, 4410, 12);
    seed({ name: 'Git 访问 GitHub', action: 'allow', app_path: '*\\git.exe', remote_host: 'github.com', remote_ports: '22,443' }, 318, 9);
    seed({ name: '屏蔽 DoubleClick 广告', action: 'block', priority: 10, remote_host: '*.doubleclick.net' }, 2764, 15);
    seed({ name: '阻止局域网入站连接', action: 'block', direction: 'inbound', remote_ip: '192.168.1.0/24' }, 187, 15);
    seed({ name: 'curl 每次都询问', action: 'ask', priority: 20, app_path: 'C:\\Windows\\System32\\curl.exe' }, 22, 4);
    seed({ name: 'node.exe → registry.npmjs.org', action: 'allow', app_path: 'C:\\Program Files\\nodejs\\node.exe', remote_host: 'registry.npmjs.org', remote_ports: '443', session_only: true }, 64, 0);
    seed({ name: '临时允许 Steam', action: 'allow', app_path: 'C:\\Program Files (x86)\\Steam\\steam.exe', direction: 'outbound', expires_at: now + 38 * 60_000 }, 12, 0);
    seed({ name: '屏蔽 Windows 更新（已停用）', action: 'block', enabled: false, remote_host: '*.windowsupdate.com' }, 0, 3);
  }

  private dropExpiredRules(): void {
    const now = Date.now();
    this.rules = this.rules.filter((rule) => rule.expires_at === null || rule.expires_at > now);
  }

  /** 找出对这条连接起作用的规则。`count` 为 true 时记一次命中。 */
  private decide(target: Target, count: boolean): { action: 'allow' | 'block' | 'ask' | 'none'; rule: Rule | null } {
    const now = Date.now();
    let best: Rule | null = null;
    for (const rule of this.rules) {
      if (!rule.enabled) continue;
      if (rule.expires_at !== null && rule.expires_at <= now) continue;
      if (!ruleMatches(rule, target)) continue;
      if (
        !best ||
        rule.priority > best.priority ||
        (rule.priority === best.priority &&
          (specificity(rule) > specificity(best) ||
            (specificity(rule) === specificity(best) && ACTION_RANK[rule.action] > ACTION_RANK[best.action])))
      ) {
        best = rule;
      }
    }
    if (!best) return { action: 'none', rule: null };
    if (count) {
      best.hits += 1;
      best.last_hit_at = now;
    }
    return { action: best.action, rule: best };
  }

  private saveRule(input: Rule): Rule {
    if (!input || typeof input !== 'object') throw new ApiError('bad_request', '规则的格式不对');
    const blank = (value: string | null | undefined) => (value && value.trim() ? value.trim() : null);
    const conditions = {
      app_path: blank(input.app_path),
      publisher: blank(input.publisher),
      sha256: blank(input.sha256)?.toLowerCase() ?? null,
      direction: input.direction ?? null,
      protocol: input.protocol ?? null,
      remote_host: blank(input.remote_host)?.toLowerCase() ?? null,
      remote_ip: blank(input.remote_ip),
      remote_ports: blank(input.remote_ports),
    };
    if (conditions.remote_ports && !/^\d+(-\d+)?(\s*,\s*\d+(-\d+)?)*$/.test(conditions.remote_ports)) {
      throw new ApiError('bad_request', '端口的写法不对，例如 443、80,443、8000-8100');
    }
    if (conditions.sha256 && !/^[0-9a-f]{64}$/.test(conditions.sha256)) {
      throw new ApiError('bad_request', 'SHA-256 应当是 64 位十六进制');
    }
    let saved: Rule;
    if (!input.id) {
      saved = this.makeRule({
        name: blank(input.name) ?? '未命名规则',
        action: input.action,
        enabled: input.enabled !== false,
        priority: Math.round(input.priority) || 0,
        expires_at: input.expires_at ?? null,
        session_only: Boolean(input.session_only),
        ...conditions,
      });
      this.rules.push(saved);
    } else {
      const existing = this.rules.find((rule) => rule.id === input.id);
      if (!existing) throw new ApiError('not_found', '没有这条规则');
      if (existing.builtin) {
        // 内置规则只能启用或停用。
        existing.enabled = Boolean(input.enabled);
      } else {
        Object.assign(existing, conditions, {
          name: blank(input.name) ?? existing.name,
          action: input.action,
          enabled: Boolean(input.enabled),
          priority: Math.round(input.priority) || 0,
          expires_at: input.expires_at ?? null,
          session_only: Boolean(input.session_only),
        });
      }
      saved = existing;
    }
    this.applyRuleToPrompts(saved);
    return saved;
  }

  private deleteRule(id: number): null {
    const index = this.rules.findIndex((rule) => rule.id === id);
    if (index < 0) throw new ApiError('not_found', '没有这条规则');
    if (this.rules[index]!.builtin) throw new ApiError('bad_request', '内置规则不能删除，只能停用');
    this.rules.splice(index, 1);
    return null;
  }

  /** 新规则顺带解决掉它能匹配的、还在等待的询问。 */
  private applyRuleToPrompts(rule: Rule, except?: number): void {
    if (!rule.enabled || rule.action === 'ask') return;
    for (const pending of [...this.prompts.values()]) {
      if (pending.info.prompt_id === except) continue;
      const decision = this.decide(pending.info, false);
      if (decision.rule?.id === rule.id) {
        rule.hits += 1;
        rule.last_hit_at = Date.now();
        this.finishPrompt(pending, rule.action === 'allow', 'rule', rule.id);
      }
    }
  }

  // ---- 流 -----------------------------------------------------------------

  private targetOf(mockApp: MockApp, dest: Dest): Target {
    return {
      app: mockApp.info,
      direction: dest.direction ?? 'outbound',
      protocol: dest.protocol,
      remote_host: dest.host,
      remote_ip: dest.ip ?? ipForHost(dest.host!),
      remote_port: dest.port,
    };
  }

  private shouldDecrypt(target: Target): boolean {
    const tls = this.settings.tls;
    if (!this.tlsActive() || target.protocol !== 'tcp' || target.direction !== 'outbound') return false;
    if (!tls.ports.includes(target.remote_port)) return false;
    const listed = tls.apps.some((path) => path.toLowerCase() === target.app.path.toLowerCase());
    if (tls.scope === 'only' ? !listed : listed) return false;
    const host = target.remote_host;
    if (!host) return false;
    if (this.autoBypassed.includes(host)) return false;
    return !tls.bypass_hosts.some((pattern) => hostMatch(pattern, host) || pattern === host);
  }

  private makeFlow(mockApp: MockApp, dest: Dest, action: FlowAction, ruleId: number | null, startedAt: number): FlowInfo {
    const target = this.targetOf(mockApp, dest);
    const v6 = target.remote_ip.includes(':');
    const inbound = target.direction === 'inbound';
    return {
      id: this.nextFlowId++,
      started_at: startedAt,
      ended_at: null,
      pid: pick(mockApp.pids),
      app: mockApp.info,
      direction: target.direction,
      protocol: target.protocol,
      protocol_number: PROTOCOL_NUMBERS[target.protocol],
      local_ip: target.remote_ip === '127.0.0.1' ? '127.0.0.1' : v6 ? LOCAL_V6 : LOCAL_V4,
      local_port: target.protocol === 'icmp' ? 0 : inbound ? dest.port : randInt(49152, 65535),
      remote_ip: target.remote_ip,
      remote_port: inbound ? randInt(49152, 65535) : target.remote_port,
      remote_host: target.remote_host,
      bytes_out: 0,
      bytes_in: 0,
      packets_out: 0,
      packets_in: 0,
      state: 'active',
      action,
      rule_id: ruleId,
      decrypted: action !== 'blocked' && action !== 'pending' && this.shouldDecrypt(target),
    };
  }

  private pickAppAndDest(): { mockApp: MockApp; dest: Dest } {
    for (;;) {
      const mockApp = weightedPick(APPS, (candidate) => candidate.weight);
      const dest = weightedPick(mockApp.dests, (candidate) => candidate.weight ?? 1);
      // 没有驱动时只能看到 TCP 连接表。
      if (this.options.backend !== 'driver' && dest.protocol !== 'tcp') continue;
      if (!this.settings.report_loopback && dest.ip === '127.0.0.1') continue;
      return { mockApp, dest };
    }
  }

  private addActive(flow: FlowInfo): void {
    this.active.set(flow.id, flow);
    this.activeIndex.set(flow.id, this.activeIds.length);
    this.activeIds.push(flow.id);
  }

  private removeActive(id: number): FlowInfo | undefined {
    const flow = this.active.get(id);
    if (!flow) return undefined;
    this.active.delete(id);
    const index = this.activeIndex.get(id)!;
    const last = this.activeIds.pop()!;
    if (last !== id) {
      this.activeIds[index] = last;
      this.activeIndex.set(last, index);
    }
    this.activeIndex.delete(id);
    return flow;
  }

  private clearActive(): void {
    this.active.clear();
    this.activeIds = [];
    this.activeIndex.clear();
  }

  private archive(flow: FlowInfo): void {
    this.history.push(flow);
    if (this.history.length > HISTORY_CAP) this.history.splice(0, this.history.length - HISTORY_CAP);
  }

  /** 启动时直接摆上一批已经在跑的流（不发推送，界面通过 list_active_flows 拿到）。 */
  private fillActive(): void {
    if (this.options.backend === 'driver' && !this.options.driverConnected) return;
    const profile = LOADS[this.options.load];
    const block = this.effectiveMode() === 'block';
    let guard = profile.target * 20;
    while (this.active.size < profile.target && guard-- > 0) {
      const { mockApp, dest } = this.pickAppAndDest();
      let action: FlowAction = 'observed';
      let ruleId: number | null = null;
      if (block) {
        const decision = this.decide(this.targetOf(mockApp, dest), false);
        if (decision.action !== 'allow') continue;
        action = 'allowed';
        ruleId = decision.rule!.id;
      }
      const flow = this.makeFlow(mockApp, dest, action, ruleId, Date.now() - Math.floor(rand() ** 2 * 900_000));
      this.grow(flow, randInt(1, 30));
      this.addActive(flow);
    }
  }

  private grow(flow: FlowInfo, rounds = 1): void {
    for (let i = 0; i < rounds; i++) {
      const bulk = chance(0.06);
      const down = bulk ? randInt(40_000, 1_800_000) : randInt(60, 6_000);
      const up = flow.protocol === 'udp' ? randInt(40, 400) : bulk && chance(0.2) ? randInt(20_000, 400_000) : randInt(40, 1_800);
      flow.bytes_in += down;
      flow.bytes_out += up;
      flow.packets_in += Math.max(1, Math.round(down / 1300));
      flow.packets_out += Math.max(1, Math.round(up / 700));
    }
  }

  /** 新出现一条连接，按当前模式和规则决定它的去向。 */
  private openOne(): void {
    const { mockApp, dest } = this.pickAppAndDest();
    this.stats.connects_seen += 1;
    if (this.effectiveMode() !== 'block') {
      this.announce(this.makeFlow(mockApp, dest, 'observed', null, Date.now()));
      return;
    }
    const decision = this.decide(this.targetOf(mockApp, dest), true);
    if (decision.action === 'allow') {
      this.stats.cache_hits += 1;
      this.announce(this.makeFlow(mockApp, dest, 'allowed', decision.rule!.id, Date.now()));
    } else if (decision.action === 'block') {
      // 被拒绝的连接尝试：只有一条 flow_opened，状态直接是 closed。
      const flow = this.makeFlow(mockApp, dest, 'blocked', decision.rule!.id, Date.now());
      flow.state = 'closed';
      flow.ended_at = flow.started_at;
      this.stats.flows_total += 1;
      this.archive(flow);
      this.push({ event: 'flow_opened', data: flow });
    } else {
      const now = Date.now();
      const busy = [...this.prompts.values()].some((pending) => pending.info.app.path === mockApp.info.path);
      if (this.options.autoPrompts && !busy && this.prompts.size < 2 && now >= this.nextPromptAt) {
        this.startPrompt(mockApp, dest);
      }
      // 否则当作这次连接没发生，免得询问堆成山。
    }
  }

  private announce(flow: FlowInfo): void {
    // 一部分流一开始不知道域名，稍后通过 flow_updated 补上。
    let host: string | null = null;
    if (flow.remote_host && chance(0.2)) {
      host = flow.remote_host;
      flow.remote_host = null;
      this.lateHosts.set(flow.id, host);
    }
    if (flow.decrypted) this.stats.redirects += 1;
    this.stats.flows_total += 1;
    this.addActive(flow);
    this.push({ event: 'flow_opened', data: flow });
  }

  private lateHosts = new Map<number, string>();

  private updateOne(flow: FlowInfo): void {
    if (flow.action === 'pending') return;
    this.grow(flow);
    const late = this.lateHosts.get(flow.id);
    if (late) {
      flow.remote_host = late;
      this.lateHosts.delete(flow.id);
    }
    this.push({
      event: 'flow_updated',
      data: {
        id: flow.id,
        bytes_out: flow.bytes_out,
        bytes_in: flow.bytes_in,
        packets_out: flow.packets_out,
        packets_in: flow.packets_in,
        remote_host: flow.remote_host,
        action: flow.action,
        decrypted: flow.decrypted,
      },
    });
    if (flow.decrypted && flow.remote_host && chance(this.options.load === 'heavy' ? 0.001 : 0.012)) {
      const mockApp = APPS.find((candidate) => candidate.info === flow.app);
      const record = this.makeHttp(flow.app, mockApp?.userAgent ?? 'unknown', flow.pid, flow.remote_host, flow.remote_ip, flow.remote_port, Date.now());
      this.storeHttp(record);
      this.push({ event: 'http_captured', data: record.summary });
    }
  }

  private closeOne(id: number, action?: FlowAction): void {
    const flow = this.removeActive(id);
    if (!flow) return;
    this.lateHosts.delete(id);
    flow.state = 'closed';
    flow.ended_at = Date.now();
    if (action) flow.action = action;
    this.archive(flow);
    this.push({ event: 'flow_closed', data: flow });
  }

  private closeAllActive(): void {
    for (const id of [...this.activeIds]) this.closeOne(id);
  }

  private tick(): void {
    if (!this.options.serviceUp) return;
    if (this.options.backend === 'driver' && !this.options.driverConnected) return;
    const profile = LOADS[this.options.load];
    this.stats.events_queued = randInt(0, this.options.load === 'heavy' ? 180 : 12);

    // 新开：保持常规的流入，并在数量不足时快速补到目标值。
    this.openCarry += profile.opensPerTick;
    let opens = Math.floor(this.openCarry);
    this.openCarry -= opens;
    if (this.active.size < profile.target) opens += Math.min(250, profile.target - this.active.size);
    for (let i = 0; i < opens; i++) this.openOne();

    // 更新。
    const updates = Math.min(profile.updatesPerTick, this.activeIds.length);
    for (let i = 0; i < updates; i++) {
      const flow = this.active.get(pick(this.activeIds));
      if (flow) this.updateOne(flow);
    }

    // 关闭：超出目标的部分，加上和流入相当的自然结束。
    let closes = Math.max(0, this.active.size - profile.target);
    closes = Math.min(closes, 300) + (chance(profile.opensPerTick % 1 || 1) ? Math.ceil(profile.opensPerTick) : 0);
    for (let i = 0; i < closes && this.activeIds.length > 0; i++) {
      const id = pick(this.activeIds);
      if (this.active.get(id)?.action === 'pending') continue;
      this.closeOne(id);
    }
  }

  // ---- 询问 ---------------------------------------------------------------

  private startPrompt(mockApp: MockApp, dest: Dest): void {
    const now = Date.now();
    this.nextPromptAt = now + randInt(14_000, 32_000);
    const flow = this.makeFlow(mockApp, dest, 'pending', null, now);
    this.stats.flows_total += 1;
    this.stats.pends_started += 1;
    this.addActive(flow);
    this.push({ event: 'flow_opened', data: flow });

    const info: PromptInfo = {
      prompt_id: this.nextPromptId++,
      created_at: now,
      expires_at: now + this.settings.pend_timeout_secs * 1000,
      pid: flow.pid,
      app: mockApp.info,
      parents: mockApp.parents,
      direction: flow.direction,
      protocol: flow.protocol,
      protocol_number: flow.protocol_number,
      local_ip: flow.local_ip,
      local_port: flow.local_port,
      remote_ip: flow.remote_ip,
      remote_port: flow.remote_port,
      remote_host: flow.remote_host,
    };
    const pending: PendingPrompt = {
      info,
      flowId: flow.id,
      timer: setTimeout(() => {
        this.stats.pends_timed_out += 1;
        this.finishPrompt(pending, false, 'timeout');
      }, this.settings.pend_timeout_secs * 1000),
    };
    this.prompts.set(info.prompt_id, pending);
    this.push({ event: 'prompt', data: info });
  }

  private finishPrompt(pending: PendingPrompt, allowed: boolean, reason: PromptOutcome, ruleId: number | null = null): void {
    clearTimeout(pending.timer);
    if (!this.prompts.delete(pending.info.prompt_id)) return;
    // 一个询问了结之后隔一阵再来下一个，不然界面上会一个接一个地弹。
    this.nextPromptAt = Math.max(this.nextPromptAt, Date.now() + randInt(18_000, 40_000));
    this.push({ event: 'prompt_resolved', data: { prompt_id: pending.info.prompt_id, allowed, reason } });
    const flow = this.active.get(pending.flowId);
    if (!flow) return;
    flow.rule_id = ruleId;
    if (allowed) {
      flow.action = 'allowed';
      flow.decrypted = this.shouldDecrypt({
        app: flow.app,
        direction: flow.direction,
        protocol: flow.protocol,
        remote_host: flow.remote_host,
        remote_ip: flow.remote_ip,
        remote_port: flow.remote_port,
      });
      this.push({
        event: 'flow_updated',
        data: {
          id: flow.id,
          bytes_out: 0,
          bytes_in: 0,
          packets_out: 0,
          packets_in: 0,
          remote_host: flow.remote_host,
          action: 'allowed',
          decrypted: flow.decrypted,
        },
      });
    } else {
      this.closeOne(flow.id, 'blocked');
    }
  }

  private cancelPrompts(reason: PromptOutcome): void {
    const allowed = this.settings.offline_policy === 'allow';
    for (const pending of [...this.prompts.values()]) this.finishPrompt(pending, allowed, reason);
  }

  private resolvePrompt(answer: PromptAnswer): null {
    const pending = this.prompts.get(answer?.prompt_id);
    if (!pending) throw new ApiError('not_found', '这个询问已经不存在（可能已超时）');
    const duration = answer.duration ?? 'once';
    const scope = answer.scope ?? 'destination';
    const info = pending.info;
    let rule: Rule | null = null;
    if (duration !== 'once') {
      const where = info.remote_host ?? info.remote_ip;
      const conditions: Partial<Rule> = { app_path: info.app.path, direction: info.direction };
      if (scope !== 'app') {
        if (info.remote_host) conditions.remote_host = info.remote_host;
        else conditions.remote_ip = info.remote_ip;
        if (scope === 'destination') {
          conditions.remote_ports = String(info.remote_port);
          conditions.protocol = info.protocol;
        }
      }
      const verb = answer.allow ? '允许' : '阻止';
      const what = scope === 'app' ? '所有连接' : scope === 'host' ? where : `${where}:${info.remote_port}`;
      rule = this.makeRule({
        name: `${verb} ${info.app.name} → ${what}`,
        action: answer.allow ? 'allow' : 'block',
        expires_at: duration === 'minutes15' ? Date.now() + 15 * 60_000 : duration === 'hour1' ? Date.now() + 3_600_000 : null,
        session_only: duration === 'session',
        hits: 1,
        last_hit_at: Date.now(),
        ...conditions,
      });
      this.rules.push(rule);
    }
    this.finishPrompt(pending, answer.allow, 'answered', rule?.id ?? null);
    if (rule) this.applyRuleToPrompts(rule, info.prompt_id);
    return null;
  }

  // ---- 历史 ---------------------------------------------------------------

  private seedHistory(): void {
    const now = Date.now();
    const flows: FlowInfo[] = [];
    for (let i = 0; i < 9000; i++) {
      const { mockApp, dest } = this.pickAppAndDest();
      // 越近的时间越密，并且白天多、夜里少。
      let startedAt = now - Math.floor(rand() ** 1.6 * 7 * DAY) - 20_000;
      const hour = new Date(startedAt).getHours();
      if (hour < 7 && chance(0.75)) startedAt += randInt(8, 14) * 3_600_000;
      if (startedAt > now - 20_000) startedAt = now - randInt(20_000, 3_600_000);

      const target = this.targetOf(mockApp, dest);
      let action: FlowAction = 'observed';
      let ruleId: number | null = null;
      if (startedAt > now - 2 * DAY) {
        // 假装最近两天一直是阻止模式。
        const decision = this.decide(target, false);
        ruleId = decision.rule?.id ?? null;
        if (decision.action === 'allow') action = 'allowed';
        else if (decision.action === 'block') action = 'blocked';
        else action = chance(0.8) ? 'allowed' : 'blocked';
      }
      const flow = this.makeFlow(mockApp, dest, action, ruleId, startedAt);
      flow.state = 'closed';
      if (action === 'blocked') {
        flow.ended_at = startedAt;
        flow.decrypted = false;
      } else {
        flow.ended_at = Math.min(now - 1000, startedAt + randInt(200, 240_000));
        flow.decrypted = dest.protocol === 'tcp' && dest.port === 443 && startedAt > now - 3 * DAY && chance(0.7);
        this.grow(flow, randInt(1, 40));
      }
      flows.push(flow);
    }
    flows.sort((a, b) => a.started_at - b.started_at);
    flows.forEach((flow, index) => {
      flow.id = index + 1;
    });
    this.history = flows;
    this.nextFlowId = flows.length + 1;
    this.stats.flows_total = flows.length;
    this.stats.connects_seen = flows.length;
  }

  private queryFlows(query: FlowQuery): FlowPage {
    const appNeedle = query.app?.toLowerCase();
    const hostNeedle = query.host?.toLowerCase();
    const matches = (flow: FlowInfo) => {
      if (query.from != null && flow.started_at < query.from) return false;
      if (query.to != null && flow.started_at > query.to) return false;
      if (appNeedle && !flow.app.path.toLowerCase().includes(appNeedle)) return false;
      if (hostNeedle && !(flow.remote_host ?? '').toLowerCase().includes(hostNeedle)) return false;
      if (query.remote_ip && !flow.remote_ip.startsWith(query.remote_ip)) return false;
      if (query.remote_port != null && flow.remote_port !== query.remote_port) return false;
      if (query.protocol && flow.protocol !== query.protocol) return false;
      if (query.direction && flow.direction !== query.direction) return false;
      if (query.action && flow.action !== query.action) return false;
      if (query.pid != null && flow.pid !== query.pid) return false;
      return true;
    };
    const rows = [...this.active.values(), ...this.history].filter(matches);
    rows.sort((a, b) => b.started_at - a.started_at || b.id - a.id);
    const offset = Math.max(0, query.offset ?? 0);
    const limit = Math.max(1, Math.min(query.limit ?? 200, 5000));
    return { total: rows.length, rows: rows.slice(offset, offset + limit) };
  }

  private queryStats(query: StatsQuery): StatRow[] {
    const groupBy = query.group_by ?? 'app';
    const appNeedle = query.app?.toLowerCase();
    const groups = new Map<string, StatRow>();
    const visit = (flow: FlowInfo) => {
      if (query.from != null && flow.started_at < query.from) return;
      if (query.to != null && flow.started_at > query.to) return;
      if (appNeedle && !flow.app.path.toLowerCase().includes(appNeedle)) return;
      const key =
        groupBy === 'app'
          ? flow.app.path
          : groupBy === 'host'
            ? (flow.remote_host ?? '')
            : groupBy === 'remote_ip'
              ? flow.remote_ip
              : groupBy === 'remote_port'
                ? String(flow.remote_port)
                : (flow.app.publisher ?? '');
      let row = groups.get(key);
      if (!row) {
        row = { key, flows: 0, blocked: 0, bytes_out: 0, bytes_in: 0 };
        groups.set(key, row);
      }
      row.flows += 1;
      if (flow.action === 'blocked') row.blocked += 1;
      row.bytes_out += flow.bytes_out;
      row.bytes_in += flow.bytes_in;
    };
    this.history.forEach(visit);
    this.active.forEach(visit);
    return [...groups.values()]
      .sort((a, b) => b.bytes_out + b.bytes_in - (a.bytes_out + a.bytes_in) || b.flows - a.flows)
      .slice(0, Math.max(1, query.limit ?? 50));
  }

  private queryTimeline(query: TimelineQuery): TimeBucket[] {
    if (!query || typeof query.from !== 'number' || typeof query.to !== 'number' || !(query.bucket_secs > 0)) {
      throw new ApiError('bad_request', 'query_timeline 需要 from、to 和 bucket_secs');
    }
    if (query.to <= query.from) return [];
    let width = Math.round(query.bucket_secs) * 1000;
    while ((query.to - query.from) / width > 2000) width *= 2;
    const appNeedle = query.app?.toLowerCase();
    const buckets = new Map<number, TimeBucket>();
    const visit = (flow: FlowInfo) => {
      if (flow.started_at < query.from || flow.started_at >= query.to) return;
      if (appNeedle && !flow.app.path.toLowerCase().includes(appNeedle)) return;
      const ts = query.from + Math.floor((flow.started_at - query.from) / width) * width;
      let bucket = buckets.get(ts);
      if (!bucket) {
        bucket = { ts, flows: 0, bytes_out: 0, bytes_in: 0 };
        buckets.set(ts, bucket);
      }
      bucket.flows += 1;
      bucket.bytes_out += flow.bytes_out;
      bucket.bytes_in += flow.bytes_in;
    };
    this.history.forEach(visit);
    this.active.forEach(visit);
    // 只返回有数据的桶。
    return [...buckets.values()].sort((a, b) => a.ts - b.ts);
  }

  // ---- HTTP ---------------------------------------------------------------

  private makeHttp(appInfo: AppInfo, userAgent: string, pid: number, host: string, ip: string, port: number, ts: number): MockHttp {
    const template = weightedPick(HTTP_TEMPLATES, (candidate) => candidate.weight);
    const raw = template.kind === 'raw';
    const path = template.path.replace('{n}', String(randInt(1, 9999))).replace('{h}', hex(10));
    const status = template.status ?? (template.kind === 'json' ? pick(STATUS_POOL) : pick([200, 200, 200, 200, 304]));
    const noBody = status === 304 || status === 301 || status === 0 || template.kind === 'empty';
    const responseBytes =
      template.kind === 'raw'
        ? 5
        : noBody
          ? randInt(180, 420)
          : template.kind === 'bigjson'
            ? randInt(2_000_000, 6_000_000)
            : template.kind === 'binary'
              ? randInt(900_000, 30_000_000)
              : template.kind === 'png'
                ? randInt(3_000, 9_000)
                : randInt(400, 14_000);
    return {
      summary: {
        id: this.nextHttpId++,
        ts,
        pid,
        app_path: appInfo.path,
        app_name: appInfo.name,
        protocol: raw ? 'raw' : chance(0.7) ? 'h2' : 'http/1.1',
        method: template.method,
        host,
        path,
        status,
        content_type: noBody || status >= 400 ? (status >= 400 ? 'application/json' : null) : template.contentType,
        request_bytes: template.requestJson ? randInt(380, 1400) : randInt(210, 760),
        response_bytes: responseBytes,
        duration_ms: status === 0 && !raw ? 0 : Math.round(8 + rand() ** 3 * 2400),
        remote_ip: ip,
        remote_port: port,
      },
      kind: template.kind,
      requestJson: Boolean(template.requestJson),
      redacted: this.settings.tls.redact_headers,
      userAgent,
    };
  }

  private storeHttp(record: MockHttp): void {
    this.http.push(record);
    this.httpById.set(record.summary.id, record);
    if (this.http.length > HTTP_CAP) {
      for (const dropped of this.http.splice(0, this.http.length - HTTP_CAP)) {
        this.httpById.delete(dropped.summary.id);
        this.haystacks.delete(dropped.summary.id);
      }
    }
  }

  private seedHttp(): void {
    const candidates = APPS.flatMap((mockApp) =>
      mockApp.dests
        .filter((dest) => dest.protocol === 'tcp' && dest.port === 443 && dest.host !== null)
        .filter((dest) => this.shouldDecrypt(this.targetOf(mockApp, dest)))
        .filter((dest) => this.decide(this.targetOf(mockApp, dest), false).action !== 'block')
        .map((dest) => ({ mockApp, dest })),
    );
    if (candidates.length === 0) return;
    const now = Date.now();
    const times = Array.from({ length: 1500 }, () => now - Math.floor(rand() ** 2 * 2 * DAY) - 5000).sort((a, b) => a - b);
    for (const ts of times) {
      const { mockApp, dest } = weightedPick(candidates, (candidate) => candidate.mockApp.weight * (candidate.dest.weight ?? 1));
      this.storeHttp(this.makeHttp(mockApp.info, mockApp.userAgent, pick(mockApp.pids), dest.host!, ipForHost(dest.host!), 443, ts));
    }
  }

  private haystack(record: MockHttp): string {
    let text = this.haystacks.get(record.summary.id);
    if (text === undefined) {
      const detail = buildHttpDetail(record);
      text = [
        record.summary.method,
        record.summary.host,
        record.summary.path,
        ...detail.request_headers.flat(),
        ...detail.response_headers.flat(),
        detail.request_body?.text ?? '',
        (detail.response_body?.text ?? '').slice(0, 65_536),
      ]
        .join('\n')
        .toLowerCase();
      this.haystacks.set(record.summary.id, text);
    }
    return text;
  }

  private queryHttp(query: HttpQuery): HttpPage {
    const appNeedle = query.app?.toLowerCase();
    const hostNeedle = query.host?.toLowerCase();
    const method = query.method?.toUpperCase();
    // 多个词是“与”，双引号里是短语。
    const terms = [...(query.text ?? '').matchAll(/"([^"]+)"|(\S+)/g)]
      .map((match) => (match[1] ?? match[2] ?? '').toLowerCase())
      .filter(Boolean);
    const rows: HttpSummary[] = [];
    for (let i = this.http.length - 1; i >= 0; i--) {
      const record = this.http[i]!;
      const summary = record.summary;
      if (query.from != null && summary.ts < query.from) continue;
      if (query.to != null && summary.ts > query.to) continue;
      if (appNeedle && !summary.app_path.toLowerCase().includes(appNeedle)) continue;
      if (hostNeedle && !summary.host.toLowerCase().includes(hostNeedle)) continue;
      if (method && summary.method !== method) continue;
      if (query.status != null && summary.status !== query.status) continue;
      if (terms.length > 0) {
        const text = this.haystack(record);
        if (!terms.every((term) => text.includes(term))) continue;
      }
      rows.push(summary);
    }
    const offset = Math.max(0, query.offset ?? 0);
    const limit = Math.max(1, Math.min(query.limit ?? 200, 5000));
    return { total: rows.length, rows: rows.slice(offset, offset + limit) };
  }
}

export async function createMockTransport(): Promise<Transport> {
  return new MockService();
}
