import { CircleQuestionMark, Download, Radio, RefreshCw, Search, TriangleAlert, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';

import { api } from '../api/client';
import type { HeaderPair, HttpBody, HttpDetail, HttpQuery, HttpSummary } from '../api/types';
import { Badge, CopyButton, EmptyState, ErrorState, KV, Segmented, Spinner, cx, type Tone } from '../components/ui';
import { VirtualTable, type Column } from '../components/VirtualTable';
import { errorMessage, formatBytes, formatCount, formatDateTime, formatEndpoint, formatSmartTime } from '../lib/format';
import { useDebounced, useQuery } from '../lib/hooks';
import { useStore } from '../lib/store';
import { connectionStore, statusStore, subscribePush } from '../state/session';

const PAGE_SIZE = 200;
/** 实时追加之后列表最多留这么多行，再多就丢掉最旧的（它们仍然可以查到）。 */
const MAX_ROWS = 5000;

type RangeChoice = 'all' | '1h' | '24h' | '7d';
const RANGE_MS: Record<Exclude<RangeChoice, 'all'>, number> = { '1h': 3_600_000, '24h': 86_400_000, '7d': 7 * 86_400_000 };

interface Filters {
  text: string;
  host: string;
  app: string;
  method: string;
  status: string;
  range: RangeChoice;
}

function statusTone(status: number): Tone {
  if (status === 0) return 'neutral';
  if (status >= 500) return 'danger';
  if (status >= 400) return 'warn';
  if (status >= 300) return 'info';
  return 'ok';
}

function StatusBadge({ status }: { status: number }) {
  if (status === 0) {
    return (
      <span className="muted" title="没有收到响应">
        —
      </span>
    );
  }
  return <Badge tone={statusTone(status)}>{status}</Badge>;
}

function isRaw(summary: HttpSummary): boolean {
  return summary.protocol === 'raw';
}

const COLUMNS: Column<HttpSummary>[] = [
  { key: 'time', header: '时间', width: '112px', render: (row) => <span title={formatDateTime(row.ts)}>{formatSmartTime(row.ts)}</span> },
  {
    key: 'method',
    header: '方法',
    width: '70px',
    render: (row) => (isRaw(row) ? <span className="muted">原始</span> : <span className={`method method-${row.method.toLowerCase()}`}>{row.method}</span>),
  },
  { key: 'status', header: '状态', width: '58px', render: (row) => <StatusBadge status={row.status} /> },
  {
    key: 'url',
    header: '主机与路径',
    width: 'minmax(260px, 3fr)',
    render: (row) => (
      <span className="url-cell" title={`${row.host}${row.path}`}>
        <span className="url-host">{row.host}</span>
        <span className="url-path">{row.path}</span>
      </span>
    ),
  },
  { key: 'type', header: '类型', width: '128px', render: (row) => <span className="muted">{row.content_type?.split(';')[0] ?? '—'}</span> },
  { key: 'size', header: '响应', width: '78px', align: 'right', headerTitle: '响应的字节数', render: (row) => formatBytes(row.response_bytes) },
  { key: 'duration', header: '耗时', width: '70px', align: 'right', render: (row) => (row.duration_ms > 0 ? `${formatCount(row.duration_ms)} ms` : <span className="muted">—</span>) },
  { key: 'app', header: '程序', width: 'minmax(110px, 1fr)', render: (row) => <span title={row.app_path}>{row.app_name}</span> },
];

// ---------------------------------------------------------------------------
// 正文
// ---------------------------------------------------------------------------

/** 一次最多渲染这么多字符的正文，再多要用户自己点开，免得界面卡住。 */
const TEXT_PREVIEW_CHARS = 200_000;
/** 超过这个长度的 JSON 不做语法着色。 */
const HIGHLIGHT_LIMIT = 150_000;
const HEX_PAGE = 2048;

const JSON_TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

function highlightJson(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let last = 0;
  let key = 0;
  for (const match of text.matchAll(JSON_TOKEN)) {
    const index = match.index;
    if (index > last) nodes.push(text.slice(last, index));
    if (match[1] !== undefined) {
      nodes.push(
        <span key={key++} className={match[2] ? 'tok-key' : 'tok-string'}>
          {match[1]}
        </span>,
      );
      if (match[2]) nodes.push(match[2]);
    } else if (match[3] !== undefined) {
      nodes.push(
        <span key={key++} className="tok-literal">
          {match[3]}
        </span>,
      );
    } else {
      nodes.push(
        <span key={key++} className="tok-number">
          {match[0]}
        </span>,
      );
    }
    last = index + match[0].length;
  }
  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

function looksLikeJson(text: string, contentType: string | null): boolean {
  if (contentType && /json/i.test(contentType)) return true;
  const start = text.trimStart()[0];
  return start === '{' || start === '[';
}

function decodeBase64(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function hexDump(bytes: Uint8Array, limit: number): string {
  const lines: string[] = [];
  const end = Math.min(bytes.length, limit);
  for (let offset = 0; offset < end; offset += 16) {
    const chunk = bytes.subarray(offset, Math.min(offset + 16, end));
    let hexPart = '';
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      const value = chunk[i];
      if (value === undefined) {
        hexPart += '   ';
      } else {
        hexPart += `${value.toString(16).padStart(2, '0')} `;
        ascii += value >= 0x20 && value < 0x7f ? String.fromCharCode(value) : '.';
      }
      if (i === 7) hexPart += ' ';
    }
    lines.push(`${offset.toString(16).padStart(8, '0')}  ${hexPart} ${ascii}`);
  }
  return lines.join('\n');
}

function saveBlob(parts: BlobPart[], type: string, filename: string): void {
  const url = URL.createObjectURL(new Blob(parts, { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

const PREVIEWABLE_IMAGE = /^image\/(png|jpeg|gif|webp)\b/i;

function TextBody({ text, contentType }: { text: string; contentType: string | null }) {
  const [pretty, setPretty] = useState(true);
  const [showAll, setShowAll] = useState(false);

  const parsed = useMemo(() => {
    if (!looksLikeJson(text, contentType)) return { kind: 'text' as const };
    try {
      return { kind: 'json' as const, formatted: JSON.stringify(JSON.parse(text), null, 2) };
    } catch {
      return { kind: 'broken-json' as const };
    }
  }, [text, contentType]);

  const source = parsed.kind === 'json' && pretty ? parsed.formatted : text;
  const clipped = !showAll && source.length > TEXT_PREVIEW_CHARS;
  const shown = clipped ? source.slice(0, TEXT_PREVIEW_CHARS) : source;
  const content = useMemo(
    () => (parsed.kind === 'json' && pretty && shown.length <= HIGHLIGHT_LIMIT ? highlightJson(shown) : shown),
    [parsed.kind, pretty, shown],
  );

  return (
    <>
      <div className="body-tools">
        {parsed.kind === 'json' && (
          <Segmented
            size="sm"
            options={[
              { value: 'pretty', label: '格式化' },
              { value: 'raw', label: '原文' },
            ]}
            value={pretty ? 'pretty' : 'raw'}
            onChange={(value) => setPretty(value === 'pretty')}
          />
        )}
        {parsed.kind === 'broken-json' && <span className="muted">不是完整的 JSON（多半是被截断了），按原文显示</span>}
        <div className="toolbar-spacer" />
        <CopyButton text={source} label="复制正文" />
      </div>
      <pre className="body-text">{content}</pre>
      {clipped && (
        <button className="btn btn-sm body-more" onClick={() => setShowAll(true)}>
          只显示了前 {formatCount(TEXT_PREVIEW_CHARS)} 个字符，显示全部（共 {formatCount(source.length)} 个）
        </button>
      )}
    </>
  );
}

function BinaryBody({ base64, contentType, truncated, filename }: { base64: string; contentType: string | null; truncated: boolean; filename: string }) {
  const bytes = useMemo(() => decodeBase64(base64), [base64]);
  const [limit, setLimit] = useState(HEX_PAGE);
  const image = contentType !== null && PREVIEWABLE_IMAGE.test(contentType) && !truncated;
  const [view, setView] = useState<'image' | 'hex'>(image ? 'image' : 'hex');
  const mime = contentType?.split(';')[0]?.trim() || 'application/octet-stream';

  return (
    <>
      <div className="body-tools">
        {image && (
          <Segmented
            size="sm"
            options={[
              { value: 'image', label: '图片' },
              { value: 'hex', label: '十六进制' },
            ]}
            value={view}
            onChange={setView}
          />
        )}
        <span className="muted">二进制内容，{formatBytes(bytes.length)}</span>
        <div className="toolbar-spacer" />
        <button className="btn btn-sm" onClick={() => saveBlob([bytes as BlobPart], mime, filename)}>
          <Download size={13} />
          保存为文件
        </button>
      </div>
      {image && view === 'image' ? (
        <div className="body-image">
          <img src={`data:${mime};base64,${base64}`} alt="响应里的图片" />
        </div>
      ) : (
        <>
          <pre className="body-text body-hex">{hexDump(bytes, limit)}</pre>
          {bytes.length > limit && (
            <button className="btn btn-sm body-more" onClick={() => setLimit((value) => value * 4)}>
              只显示了前 {formatBytes(limit)}，显示更多（共 {formatBytes(bytes.length)}）
            </button>
          )}
        </>
      )}
    </>
  );
}

function BodyView({ body, contentType, filename }: { body: HttpBody | null; contentType: string | null; filename: string }) {
  if (!body) return <div className="body-empty">没有正文</div>;
  return (
    <div className="body">
      <div className="body-meta">
        <span>
          保存了 <b>{formatBytes(body.stored)}</b>
        </span>
        <span title="解压之前、线路上实际传输的字节数">
          线路上 <b>{formatBytes(body.size)}</b>
        </span>
        {contentType && <span className="mono">{contentType}</span>}
        {body.truncated && (
          <Badge tone="warn" title="正文超过了设置里的“每个正文最多保存多少”，后面的部分没有保存">
            <TriangleAlert size={12} />
            已截断，只保存了开头的 {formatBytes(body.stored)}
          </Badge>
        )}
      </div>
      {body.text !== null ? (
        <TextBody text={body.text} contentType={contentType} />
      ) : body.base64 !== null ? (
        <BinaryBody base64={body.base64} contentType={contentType} truncated={body.truncated} filename={filename} />
      ) : (
        <div className="body-empty">正文的内容没有保存下来</div>
      )}
    </div>
  );
}

function headerValue(headers: HeaderPair[], name: string): string | null {
  const wanted = name.toLowerCase();
  return headers.find(([key]) => key.toLowerCase() === wanted)?.[1] ?? null;
}

function HeaderTable({ headers }: { headers: HeaderPair[] }) {
  if (headers.length === 0) return <div className="body-empty">没有头</div>;
  return (
    <table className="header-table">
      <tbody>
        {headers.map(([name, value], index) => (
          <tr key={`${name}-${index}`}>
            <th>{name}</th>
            <td>{value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function DetailPane({ id, onClose }: { id: number; onClose: () => void }) {
  const detail = useQuery<HttpDetail>(() => api.getHttp(id), [id]);
  const [side, setSide] = useState<'request' | 'response'>('response');
  const data = detail.data?.summary.id === id ? detail.data : undefined;

  if (!data) {
    return (
      <aside className="http-detail">
        <header className="drawer-head">
          <h2>记录 #{id}</h2>
          <button className="icon-btn" aria-label="关闭详情" onClick={onClose}>
            <X size={16} />
          </button>
        </header>
        {detail.error !== undefined && !detail.loading ? (
          <ErrorState error={detail.error} onRetry={detail.reload} title="读取这条记录失败" />
        ) : (
          <EmptyState icon={<Spinner size={24} />} title="正在读取…" />
        )}
      </aside>
    );
  }

  const { summary } = data;
  const raw = isRaw(summary);
  // 契约里没有协议方案（http/https），所以只显示主机和路径，不替它编一个。
  const url = raw ? formatEndpoint(summary.remote_ip, summary.remote_port) : `${summary.host}${summary.path}`;
  const headers = side === 'request' ? data.request_headers : data.response_headers;
  const body = side === 'request' ? data.request_body : data.response_body;
  const contentType = headerValue(headers, 'content-type') ?? (side === 'response' ? summary.content_type : null);
  const filename = `skynet-http-${summary.id}-${side}.bin`;

  return (
    <aside className="http-detail">
      <header className="drawer-head">
        <h2>
          {raw ? '原始字节流' : summary.method} <StatusBadge status={summary.status} />
        </h2>
        <button className="icon-btn" aria-label="关闭详情" onClick={onClose}>
          <X size={16} />
        </button>
      </header>
      <div className="http-detail-body">
        <div className="http-url">
          <span className="mono break">{url}</span>
          <CopyButton text={url} label="复制地址" />
        </div>
        {raw && <div className="strip strip-info">这条连接解密之后不是 HTTP，下面是它的原始内容：“请求”是程序发出的，“响应”是对方发回的。</div>}
        {!raw && summary.status === 0 && <div className="strip strip-warn">没有收到响应（连接在响应到达之前结束，或者是一个还没结束的长连接）。</div>}
        <div className="http-facts">
          <KV label="时间">{formatDateTime(summary.ts)}.{String(summary.ts % 1000).padStart(3, '0')}</KV>
          <KV label="协议">{raw ? '不是 HTTP' : summary.protocol}</KV>
          <KV label="耗时">{summary.duration_ms > 0 ? `${formatCount(summary.duration_ms)} 毫秒` : '—'}</KV>
          <KV label="程序">
            <span title={summary.app_path}>{summary.app_name}</span>
            <span className="muted mono">PID {summary.pid}</span>
          </KV>
          <KV label="远端" mono>
            {formatEndpoint(summary.remote_ip, summary.remote_port)}
          </KV>
          <KV label="大小">
            请求 {formatBytes(summary.request_bytes)} · 响应 {formatBytes(summary.response_bytes)}
          </KV>
        </div>

        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={side === 'request'} className={cx('tab', side === 'request' && 'tab-on')} onClick={() => setSide('request')}>
            请求
            <span className="tab-count">{formatBytes(data.request_body?.stored ?? 0)}</span>
          </button>
          <button role="tab" aria-selected={side === 'response'} className={cx('tab', side === 'response' && 'tab-on')} onClick={() => setSide('response')}>
            响应
            <span className="tab-count">{formatBytes(data.response_body?.stored ?? 0)}</span>
          </button>
        </div>

        {!raw && (
          <section className="detail-section">
            <header>
              <h3>{side === 'request' ? '请求头' : '响应头'}</h3>
              <span className="muted">{headers.length} 个</span>
            </header>
            <HeaderTable headers={headers} />
          </section>
        )}
        <section className="detail-section">
          <header>
            <h3>{raw ? (side === 'request' ? '发出的内容' : '收到的内容') : side === 'request' ? '请求正文' : '响应正文'}</h3>
          </header>
          {/* key：换一条记录或者换一侧时，重置正文查看器里的展开状态 */}
          <BodyView key={`${summary.id}-${side}`} body={body} contentType={contentType} filename={filename} />
        </section>
      </div>
    </aside>
  );
}

// ---------------------------------------------------------------------------
// 列表
// ---------------------------------------------------------------------------

function toQuery(filters: Filters, anchor: number): HttpQuery {
  const status = Number(filters.status);
  return {
    from: filters.range === 'all' ? null : anchor - RANGE_MS[filters.range],
    // 上界固定在这次查询开始的时刻：之后新抓到的记录由推送追加，翻页时不会错位。
    to: anchor,
    app: filters.app.trim() || null,
    host: filters.host.trim() || null,
    method: filters.method || null,
    status: filters.status.trim() && Number.isInteger(status) && status >= 0 && status <= 999 ? status : null,
    text: filters.text.trim() || null,
  };
}

/** 推送来的新记录是否符合当前的过滤条件（全文检索只有服务能做，这里不判断）。 */
function matchesLocally(filters: Filters, row: HttpSummary): boolean {
  const app = filters.app.trim().toLowerCase();
  if (app && !row.app_path.toLowerCase().includes(app)) return false;
  const host = filters.host.trim().toLowerCase();
  if (host && !row.host.toLowerCase().includes(host)) return false;
  if (filters.method && row.method.toUpperCase() !== filters.method) return false;
  if (filters.status.trim() && row.status !== Number(filters.status)) return false;
  return true;
}

export function HttpPage() {
  const [params] = useSearchParams();
  const connected = useStore(connectionStore, (state) => state.connected);
  const tls = useStore(statusStore, (status) => status?.tls ?? null);
  const backend = useStore(statusStore, (status) => status?.backend ?? null);

  const [filters, setFilters] = useState<Filters>(() => ({
    text: '',
    host: params.get('host') ?? '',
    app: params.get('app') ?? '',
    method: '',
    status: '',
    range: 'all',
  }));
  const applied = useDebounced(filters, 350);
  const [live, setLive] = useState(true);
  const [rows, setRows] = useState<HttpSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [waiting, setWaiting] = useState(0);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [nonce, setNonce] = useState(0);

  /** 这次查询的时间上界，以及已经从服务取了多少行（不含实时追加的）。 */
  const cursor = useRef({ anchor: 0, fetched: 0, sequence: 0 });
  /** 首屏/刷新查询进行中时，实时捕获先攒着，避免被 setRows(page.rows) 冲掉。 */
  const snapshotGate = useRef<{ loading: boolean; hold: HttpSummary[] }>({ loading: false, hold: [] });
  const appliedRef = useRef(applied);
  appliedRef.current = applied;
  const liveRef = useRef(live);
  liveRef.current = live;

  const load = useCallback(async (more: boolean) => {
    const state = cursor.current;
    const sequence = ++state.sequence;
    if (!more) {
      state.anchor = Date.now();
      state.fetched = 0;
      snapshotGate.current = { loading: true, hold: [] };
    }
    setLoading(true);
    try {
      const page = await api.queryHttp({ ...toQuery(appliedRef.current, state.anchor), limit: PAGE_SIZE, offset: state.fetched });
      if (sequence !== state.sequence) return;
      state.fetched += page.rows.length;
      setError(undefined);
      if (more) {
        setTotal(page.total);
        setRows((current) => {
          const known = new Set(current.map((row) => row.id));
          return [...current, ...page.rows.filter((row) => !known.has(row.id))];
        });
      } else {
        const held = snapshotGate.current.hold;
        snapshotGate.current = { loading: false, hold: [] };
        const current = appliedRef.current;
        const known = new Set(page.rows.map((row) => row.id));
        // 查询用 to=anchor，期间到达且时间戳更晚的捕获不会进快照；合并回来并补上总数。
        const extras =
          liveRef.current && current.text.trim() === ''
            ? held
                .filter((row) => row.ts > state.anchor && matchesLocally(current, row) && !known.has(row.id))
                .reverse()
            : [];
        if (!(liveRef.current && current.text.trim() === '') && held.length > 0) {
          setWaiting(held.length);
        } else {
          setWaiting(0);
        }
        setTotal(page.total + extras.length);
        setRows([...extras, ...page.rows].slice(0, MAX_ROWS));
      }
    } catch (failure) {
      if (sequence === state.sequence) {
        snapshotGate.current.loading = false;
        setError(failure);
      }
    } finally {
      if (sequence === state.sequence) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!connected) {
      setError(new Error('服务未连接'));
      return;
    }
    void load(false);
  }, [applied, connected, nonce, load]);

  // 实时追加：推送先攒着，每 300 毫秒合并一次。
  useEffect(() => {
    let buffer: HttpSummary[] = [];
    const unsubscribe = subscribePush((push) => {
      if (push.event === 'http_captured') buffer.push(push.data);
    });
    const timer = setInterval(() => {
      if (buffer.length === 0) return;
      const batch = buffer;
      buffer = [];
      if (snapshotGate.current.loading) {
        snapshotGate.current.hold.push(...batch);
        return;
      }
      const current = appliedRef.current;
      // 全文检索的条件只有服务能判断；这时不追加，只提示有新记录。
      if (!liveRef.current || current.text.trim() !== '') {
        setWaiting((count) => count + batch.length);
        return;
      }
      const matching = batch.filter((row) => matchesLocally(current, row)).reverse();
      if (matching.length === 0) return;
      setTotal((count) => count + matching.length);
      setRows((rowsNow) => {
        const known = new Set(rowsNow.slice(0, 500).map((row) => row.id));
        return [...matching.filter((row) => !known.has(row.id)), ...rowsNow].slice(0, MAX_ROWS);
      });
    }, 300);
    return () => {
      unsubscribe();
      clearInterval(timer);
    };
  }, []);

  const patch = (fields: Partial<Filters>) => setFilters((current) => ({ ...current, ...fields }));
  const filtered = filters.text !== '' || filters.host !== '' || filters.app !== '' || filters.method !== '' || filters.status !== '' || filters.range !== 'all';
  const hasMore = cursor.current.fetched < total && rows.length < MAX_ROWS;

  return (
    <div className="page-body page-with-drawer">
      <div className="page-main">
        <div className="toolbar toolbar-wrap">
          <div className="search search-wide">
            <Search size={15} />
            <input
              className="input"
              placeholder="全文检索：在地址、头和正文里查找"
              value={filters.text}
              onChange={(event) => patch({ text: event.target.value })}
              aria-label="全文检索"
              title="检索所有命中的已索引记录。每个正文只索引前 256 KiB。"
            />
            <span className="search-help" title={'多个词之间是“与”的关系：每个词都要出现。\n用双引号括起来表示短语，例如 "access token"。'}>
              <CircleQuestionMark size={14} />
            </span>
            {filters.text && (
              <button className="icon-btn" aria-label="清空检索" onClick={() => patch({ text: '' })}>
                <X size={14} />
              </button>
            )}
          </div>
          <input className="input mono" style={{ width: 150 }} placeholder="主机包含" value={filters.host} onChange={(event) => patch({ host: event.target.value })} aria-label="主机" />
          <input className="input" style={{ width: 130 }} placeholder="程序包含" value={filters.app} onChange={(event) => patch({ app: event.target.value })} aria-label="程序" />
          <select className="select" value={filters.method} onChange={(event) => patch({ method: event.target.value })} aria-label="方法">
            <option value="">方法不限</option>
            {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((method) => (
              <option key={method} value={method}>
                {method}
              </option>
            ))}
          </select>
          <input className="input mono" style={{ width: 76 }} placeholder="状态码" inputMode="numeric" value={filters.status} onChange={(event) => patch({ status: event.target.value.replace(/\D/g, '') })} aria-label="状态码" />
          <select className="select" value={filters.range} onChange={(event) => patch({ range: event.target.value as RangeChoice })} aria-label="时间范围">
            <option value="all">全部时间</option>
            <option value="1h">最近 1 小时</option>
            <option value="24h">最近 24 小时</option>
            <option value="7d">最近 7 天</option>
          </select>
          {filtered && (
            <button className="btn btn-ghost btn-sm" onClick={() => setFilters({ text: '', host: '', app: '', method: '', status: '', range: 'all' })}>
              <X size={13} />
              清除条件
            </button>
          )}
          <div className="toolbar-spacer" />
          <span className="toolbar-count">
            {formatCount(rows.length)} / {formatCount(total)} 条
          </span>
          <button className={cx('btn', live && 'btn-live')} aria-pressed={live} onClick={() => setLive((value) => !value)} title="新抓到的记录是否自动加到列表顶部">
            <Radio size={14} />
            实时{live ? '开' : '关'}
          </button>
          <button className="btn" onClick={() => setNonce((value) => value + 1)} disabled={loading}>
            <RefreshCw size={14} className={loading ? 'spin' : undefined} />
            刷新
          </button>
        </div>

        {connected && tls && !tls.active && (
          <div className="strip strip-warn">
            <b>{tls.redirect_uncertain ? 'TLS 重定向状态未知' : 'TLS 解密当前未启用新重定向'}</b>
            {backend !== null && backend !== 'driver' ? '（服务没有使用内核驱动，这个模式下无法解密）' : tls.inactive_reason ? `（${tls.inactive_reason}）` : ''}
            。已有会话可能继续产生记录。
          </div>
        )}
        {waiting > 0 && (
          <button className="strip strip-info strip-button" onClick={() => setNonce((value) => value + 1)}>
            有 {formatCount(waiting)} 条新记录没有显示（{live ? '全文检索时不会自动追加' : '实时追加已关闭'}），点这里重新查询。
          </button>
        )}

        <div className="table-card">
          {loading && <div className="loading-bar" />}
          {error !== undefined && rows.length === 0 ? (
            <ErrorState error={error} onRetry={() => setNonce((value) => value + 1)} title="查询明文记录失败" />
          ) : (
            <>
              {error !== undefined && <div className="strip strip-danger">刷新失败，显示的是上一次的结果：{errorMessage(error)}</div>}
              <VirtualTable
                rows={rows}
                columns={COLUMNS}
                rowKey={(row) => row.id}
                selectedKey={selectedId}
                onRowClick={(row) => setSelectedId(row.id)}
                minWidth={900}
                empty={
                  loading ? (
                    <EmptyState icon={<Spinner size={24} />} title="正在查询…" />
                  ) : filtered ? (
                    <EmptyState title="没有符合条件的记录">换一个检索词，或者放宽过滤条件。</EmptyState>
                  ) : (
                    <EmptyState title="还没有明文记录">
                      开启 TLS 解密并安装根证书之后，解密得到的 HTTP 请求和响应会出现在这里。在“设置 → TLS 解密”里配置。
                    </EmptyState>
                  )
                }
              />
              {rows.length > 0 && (
                <footer className="pager">
                  <span>
                    已载入 {formatCount(rows.length)} 条，共 {formatCount(total)} 条
                    {rows[0] && rows[rows.length - 1] && `（${formatSmartTime(rows[rows.length - 1]!.ts)} 至 ${formatSmartTime(rows[0].ts)}）`}
                  </span>
                  <div className="toolbar-spacer" />
                  <button className="btn btn-sm" disabled={!hasMore || loading} onClick={() => void load(true)}>
                    {hasMore ? `再载入 ${PAGE_SIZE} 条更早的` : '已经到底了'}
                  </button>
                </footer>
              )}
            </>
          )}
        </div>
      </div>

      {selectedId !== null && <DetailPane id={selectedId} onClose={() => setSelectedId(null)} />}
    </div>
  );
}
