import { ChevronDown, ChevronLeft, ChevronRight, RefreshCw, Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router';

import { api } from '../api/client';
import type { Direction, FlowAction, FlowInfo, FlowQuery, Protocol, StatRow, StatsGroup, TimeBucket } from '../api/types';
import { TimelineChart, type TimelineMetric } from '../components/charts';
import { ActionBadge, AppCell, DecryptedMark, DirectionMark, FlowDetails, RemoteCell } from '../components/flowbits';
import { Drawer, EmptyState, ErrorState, Segmented, Spinner, cx } from '../components/ui';
import { VirtualTable, type Column } from '../components/VirtualTable';
import {
  STATS_GROUP_LABEL,
  baseName,
  errorMessage,
  formatAge,
  formatBytes,
  formatCount,
  formatDateTime,
  formatSmartTime,
  fromDateTimeLocal,
  protocolText,
  toDateTimeLocal,
} from '../lib/format';
import { useDebounced, useQuery } from '../lib/hooks';
import { toast } from '../state/notices';

type Preset = '1h' | '24h' | '7d' | '30d' | 'custom';

const PRESET_MS: Record<Exclude<Preset, 'custom'>, number> = {
  '1h': 3_600_000,
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
};

/** 桶宽的候选值（秒）。选最细的、又不让桶数超过 180 的那个。 */
const BUCKET_STEPS = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 7200, 21_600, 43_200, 86_400, 7 * 86_400];

function pickBucketSecs(spanMs: number): number {
  return BUCKET_STEPS.find((step) => spanMs / (step * 1000) <= 180) ?? BUCKET_STEPS[BUCKET_STEPS.length - 1]!;
}

interface Range {
  from: number;
  to: number;
}

function presetRange(preset: Exclude<Preset, 'custom'>): Range {
  const to = Date.now();
  return { from: to - PRESET_MS[preset], to };
}

/** 服务只返回有数据的桶也没关系：按起点和桶宽补成连续的序列。 */
function fillBuckets(sparse: TimeBucket[], from: number, to: number, bucketMs: number): TimeBucket[] {
  const count = Math.max(0, Math.round((to - from) / bucketMs));
  const dense: TimeBucket[] = Array.from({ length: count }, (_, index) => ({
    ts: from + index * bucketMs,
    flows: 0,
    bytes_out: 0,
    bytes_in: 0,
  }));
  for (const bucket of sparse) {
    const target = dense[Math.floor((bucket.ts - from) / bucketMs)];
    if (!target) continue;
    target.flows += bucket.flows;
    target.bytes_out += bucket.bytes_out;
    target.bytes_in += bucket.bytes_in;
  }
  return dense;
}

interface RecordFilters {
  host: string;
  remote_ip: string;
  remote_port: string;
  protocol: '' | Protocol;
  direction: '' | Direction;
  action: '' | FlowAction;
  pid: string;
}

const NO_BUCKETS: TimeBucket[] = [];

const NO_FILTERS: RecordFilters = { host: '', remote_ip: '', remote_port: '', protocol: '', direction: '', action: '', pid: '' };

const FLOW_COLUMNS: Column<FlowInfo>[] = [
  { key: 'time', header: '开始时间', width: '132px', render: (flow) => <span title={formatDateTime(flow.started_at)}>{formatSmartTime(flow.started_at)}</span> },
  { key: 'action', header: '处理', width: '104px', render: (flow) => <ActionBadge action={flow.action} /> },
  { key: 'app', header: '程序', width: 'minmax(190px, 1.5fr)', render: (flow) => <AppCell app={flow.app} /> },
  { key: 'pid', header: 'PID', width: '66px', align: 'right', render: (flow) => <span className="mono">{flow.pid}</span> },
  { key: 'direction', header: '方向', width: '68px', render: (flow) => <DirectionMark direction={flow.direction} /> },
  { key: 'protocol', header: '协议', width: '58px', render: (flow) => protocolText(flow.protocol, flow.protocol_number) },
  { key: 'remote', header: '远端', width: 'minmax(210px, 2fr)', render: (flow) => <RemoteCell host={flow.remote_host} ip={flow.remote_ip} port={flow.remote_port} /> },
  { key: 'out', header: '上行', width: '84px', align: 'right', render: (flow) => formatBytes(flow.bytes_out) },
  { key: 'in', header: '下行', width: '84px', align: 'right', render: (flow) => formatBytes(flow.bytes_in) },
  {
    key: 'duration',
    header: '持续',
    width: '76px',
    align: 'right',
    render: (flow) => (flow.ended_at === null ? <span className="text-accent">活动中</span> : formatAge(flow.ended_at - flow.started_at)),
  },
  { key: 'tls', header: '解密', width: '50px', align: 'center', render: (flow) => (flow.decrypted ? <DecryptedMark /> : null) },
];

function statKeyLabel(group: StatsGroup, key: string): { main: string; sub?: string } {
  if (key === '') {
    return { main: group === 'host' ? '（没有域名）' : group === 'publisher' ? '（没有有效签名）' : '（空）' };
  }
  if (group === 'app') return { main: baseName(key), sub: key };
  return { main: key };
}

export function HistoryPage() {
  const [params] = useSearchParams();
  const [preset, setPreset] = useState<Preset>('24h');
  const [range, setRange] = useState<Range>(() => presetRange('24h'));
  const [customFrom, setCustomFrom] = useState('');
  const [customTo, setCustomTo] = useState('');
  const [appText, setAppText] = useState(() => params.get('app') ?? '');
  const [tab, setTab] = useState<'records' | 'stats'>('records');
  const [showChart, setShowChart] = useState(true);
  const [metric, setMetric] = useState<TimelineMetric>('bytes');
  const [filters, setFilters] = useState<RecordFilters>(NO_FILTERS);
  const [pageSize, setPageSize] = useState(200);
  const [page, setPage] = useState<{ key: string; offset: number }>({ key: '', offset: 0 });
  const [groupBy, setGroupBy] = useState<StatsGroup>('app');
  const [statsLimit, setStatsLimit] = useState(50);
  const [selected, setSelected] = useState<FlowInfo | null>(null);

  const app = useDebounced(appText.trim(), 350);
  const debouncedFilters = useDebounced(filters, 350);

  const chooseRange = (next: Range) => {
    setPreset('custom');
    setRange(next);
    setCustomFrom(toDateTimeLocal(next.from));
    setCustomTo(toDateTimeLocal(next.to));
  };

  const refresh = () => {
    if (preset !== 'custom') setRange(presetRange(preset));
    else setRange((current) => ({ ...current }));
  };

  // ---- 时间线 -------------------------------------------------------------
  const bucketSecs = pickBucketSecs(range.to - range.from);
  const bucketMs = bucketSecs * 1000;
  // 起止时间对齐到桶宽的整数倍，这样不管服务按什么方式对齐，桶的边界都一致。
  const alignedFrom = Math.floor(range.from / bucketMs) * bucketMs;
  const alignedTo = Math.ceil(range.to / bucketMs) * bucketMs;

  const timeline = useQuery(
    async () => {
      const sparse = await api.queryTimeline({ from: alignedFrom, to: alignedTo, bucket_secs: bucketSecs, app: app || null });
      // 桶和它对应的桶宽放在一起，换时间范围、新结果还没回来时图表不会用错桶宽。
      return { buckets: fillBuckets(sparse, alignedFrom, alignedTo, bucketMs), bucketMs };
    },
    [range, app],
    showChart,
  );
  const buckets = timeline.data?.buckets ?? NO_BUCKETS;
  const chartBucketMs = timeline.data?.bucketMs ?? bucketMs;
  const totals = useMemo(() => {
    let flows = 0;
    let up = 0;
    let down = 0;
    for (const bucket of buckets) {
      flows += bucket.flows;
      up += bucket.bytes_out;
      down += bucket.bytes_in;
    }
    return { flows, up, down };
  }, [buckets]);

  // ---- 连接记录 -----------------------------------------------------------
  const flowQuery = useMemo<FlowQuery>(() => {
    const port = Number(debouncedFilters.remote_port);
    const pid = Number(debouncedFilters.pid);
    return {
      from: range.from,
      to: range.to,
      app: app || null,
      host: debouncedFilters.host.trim() || null,
      remote_ip: debouncedFilters.remote_ip.trim() || null,
      remote_port: debouncedFilters.remote_port.trim() && Number.isInteger(port) && port >= 0 && port <= 65535 ? port : null,
      protocol: debouncedFilters.protocol || null,
      direction: debouncedFilters.direction || null,
      action: debouncedFilters.action || null,
      pid: debouncedFilters.pid.trim() && Number.isInteger(pid) && pid >= 0 ? pid : null,
    };
  }, [range, app, debouncedFilters]);
  const queryKey = JSON.stringify(flowQuery) + pageSize;
  // 条件一变就回到第一页。
  const offset = page.key === queryKey ? page.offset : 0;

  const records = useQuery(() => api.queryFlows({ ...flowQuery, limit: pageSize, offset }), [queryKey, offset, range], tab === 'records');
  const total = records.data?.total ?? 0;
  const rows = records.data?.rows ?? [];
  const activeFilterCount = Object.values(filters).filter((value) => value !== '').length;

  // ---- 分组统计 -----------------------------------------------------------
  const stats = useQuery(
    () => api.queryStats({ from: range.from, to: range.to, group_by: groupBy, app: app || null, limit: statsLimit }),
    [range, app, groupBy, statsLimit],
    tab === 'stats',
  );
  const statRows = stats.data ?? [];
  const statMax = Math.max(1, ...statRows.map((row) => row.bytes_in + row.bytes_out));

  const drillDown = (row: StatRow) => {
    if (groupBy === 'publisher') {
      toast('info', '连接记录不支持按发布者过滤，无法从这里下钻。');
      return;
    }
    if (row.key === '') {
      toast('info', '连接记录不支持筛选“没有域名”的连接。');
      return;
    }
    if (groupBy === 'app') setAppText(row.key);
    else if (groupBy === 'host') setFilters({ ...NO_FILTERS, host: row.key });
    else if (groupBy === 'remote_ip') setFilters({ ...NO_FILTERS, remote_ip: row.key });
    else if (groupBy === 'remote_port') {
      // 统计键是 `tcp/443` 这种形式，要拆开才能填协议和端口过滤。
      const slash = row.key.lastIndexOf('/');
      const protocol = slash >= 0 ? row.key.slice(0, slash) : '';
      const port = slash >= 0 ? row.key.slice(slash + 1) : row.key;
      const known = protocol === 'tcp' || protocol === 'udp' || protocol === 'icmp' || protocol === 'other';
      setFilters({
        ...NO_FILTERS,
        remote_port: port,
        protocol: known ? protocol : '',
      });
    }
    setTab('records');
  };

  const filterInput = (key: 'host' | 'remote_ip' | 'remote_port' | 'pid', placeholder: string, width: number, mono = true) => (
    <input
      className={cx('input', mono && 'mono')}
      style={{ width }}
      placeholder={placeholder}
      value={filters[key]}
      onChange={(event) => setFilters((current) => ({ ...current, [key]: event.target.value }))}
      aria-label={placeholder}
    />
  );

  return (
    <div className="page-body page-with-drawer">
      <div className="page-main">
        <div className="toolbar">
          <Segmented<Preset>
            options={[
              { value: '1h', label: '1 小时' },
              { value: '24h', label: '24 小时' },
              { value: '7d', label: '7 天' },
              { value: '30d', label: '30 天' },
              { value: 'custom', label: '自定义' },
            ]}
            value={preset}
            onChange={(next) => {
              if (next === 'custom') chooseRange(range);
              else {
                setPreset(next);
                setRange(presetRange(next));
              }
            }}
          />
          {preset === 'custom' && (
            <div className="range-inputs">
              <input className="input" type="datetime-local" value={customFrom} onChange={(event) => setCustomFrom(event.target.value)} aria-label="开始时间" />
              <span className="muted">至</span>
              <input className="input" type="datetime-local" value={customTo} onChange={(event) => setCustomTo(event.target.value)} aria-label="结束时间" />
              <button
                className="btn"
                onClick={() => {
                  const from = fromDateTimeLocal(customFrom);
                  const to = fromDateTimeLocal(customTo);
                  if (from === null || to === null || to <= from) {
                    toast('warn', '请填写有效的时间范围（结束时间要晚于开始时间）');
                    return;
                  }
                  setRange({ from, to });
                }}
              >
                应用
              </button>
            </div>
          )}
          <div className="search search-narrow">
            <Search size={15} />
            <input className="input" placeholder="程序：路径或文件名的一部分" value={appText} onChange={(event) => setAppText(event.target.value)} aria-label="按程序过滤" />
            {appText && (
              <button className="icon-btn" aria-label="清空程序过滤" onClick={() => setAppText('')}>
                <X size={14} />
              </button>
            )}
          </div>
          <div className="toolbar-spacer" />
          <button className="btn" onClick={refresh} title={preset === 'custom' ? '按当前时间范围重新查询' : '把时间范围挪到现在并重新查询'}>
            <RefreshCw size={14} className={records.loading || stats.loading || timeline.loading ? 'spin' : undefined} />
            刷新
          </button>
        </div>

        <section className="card chart-card">
          <header className="card-head">
            <button className="collapse-toggle" onClick={() => setShowChart((value) => !value)} aria-expanded={showChart}>
              <ChevronDown size={15} className={showChart ? undefined : 'rotated'} />
              <h2>时间线</h2>
            </button>
            <span className="muted">
              {formatDateTime(range.from)} 至 {formatDateTime(range.to)}
            </span>
            {showChart && (
              <>
                <span className="totals">
                  连接 <b>{formatCount(totals.flows)}</b>
                  <i className="swatch swatch-in" />
                  下行 <b>{formatBytes(totals.down)}</b>
                  <i className="swatch swatch-out" />
                  上行 <b>{formatBytes(totals.up)}</b>
                </span>
                <div className="toolbar-spacer" />
                {timeline.loading && <Spinner size={14} />}
                <Segmented<TimelineMetric>
                  size="sm"
                  options={[
                    { value: 'bytes', label: '流量' },
                    { value: 'flows', label: '连接数' },
                  ]}
                  value={metric}
                  onChange={setMetric}
                />
              </>
            )}
          </header>
          {showChart &&
            (timeline.error && !timeline.data ? (
              <div className="chart-error">读取时间线失败：{errorMessage(timeline.error)}</div>
            ) : (
              <>
                <TimelineChart buckets={buckets} bucketMs={chartBucketMs} metric={metric} height={150} onZoom={(from, to) => chooseRange({ from, to })} />
                <div className="chart-hint">在图上拖动可以选一段时间放大。按连接的开始时间归入各个时间段。</div>
              </>
            ))}
        </section>

        <div className="tabs-row">
          <div className="tabs" role="tablist">
            <button role="tab" aria-selected={tab === 'records'} className={cx('tab', tab === 'records' && 'tab-on')} onClick={() => setTab('records')}>
              连接记录
              {records.data && <span className="tab-count">{formatCount(total)}</span>}
            </button>
            <button role="tab" aria-selected={tab === 'stats'} className={cx('tab', tab === 'stats' && 'tab-on')} onClick={() => setTab('stats')}>
              分组统计
            </button>
          </div>
          {tab === 'records' ? (
            <div className="filter-row">
              {filterInput('host', '域名包含', 150)}
              {filterInput('remote_ip', 'IP 前缀', 124)}
              {filterInput('remote_port', '端口', 70)}
              <select className="select" value={filters.protocol} onChange={(event) => setFilters((current) => ({ ...current, protocol: event.target.value as RecordFilters['protocol'] }))} aria-label="协议">
                <option value="">协议不限</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
                <option value="other">其他</option>
              </select>
              <select className="select" value={filters.direction} onChange={(event) => setFilters((current) => ({ ...current, direction: event.target.value as RecordFilters['direction'] }))} aria-label="方向">
                <option value="">方向不限</option>
                <option value="outbound">出站</option>
                <option value="inbound">入站</option>
              </select>
              <select className="select" value={filters.action} onChange={(event) => setFilters((current) => ({ ...current, action: event.target.value as RecordFilters['action'] }))} aria-label="处理结果">
                <option value="">结果不限</option>
                <option value="observed">仅记录</option>
                <option value="allowed">已放行</option>
                <option value="blocked">已阻止</option>
                <option value="pending">等待决定</option>
              </select>
              {filterInput('pid', 'PID', 70)}
              {activeFilterCount > 0 && (
                <button className="btn btn-ghost btn-sm" onClick={() => setFilters(NO_FILTERS)}>
                  <X size={13} />
                  清除 {activeFilterCount} 个条件
                </button>
              )}
            </div>
          ) : (
            <div className="filter-row">
              <span className="muted">分组</span>
              <Segmented<StatsGroup>
                size="sm"
                options={(['app', 'host', 'remote_ip', 'remote_port', 'publisher'] as const).map((value) => ({ value, label: STATS_GROUP_LABEL[value] }))}
                value={groupBy}
                onChange={setGroupBy}
              />
              <span className="muted">显示前</span>
              <select className="select" value={statsLimit} onChange={(event) => setStatsLimit(Number(event.target.value))} aria-label="显示多少组">
                {[20, 50, 100, 200].map((value) => (
                  <option key={value} value={value}>
                    {value} 组
                  </option>
                ))}
              </select>
              {groupBy !== 'publisher' && <span className="muted">点一行可以查看那一组的连接记录</span>}
            </div>
          )}
        </div>

        {tab === 'records' ? (
          <div className="table-card">
            {records.loading && <div className="loading-bar" />}
            {records.error && !records.data ? (
              <ErrorState error={records.error} onRetry={records.reload} title="查询连接记录失败" />
            ) : (
              <>
                {records.error !== undefined && <div className="strip strip-danger">刷新失败，显示的是上一次的结果：{errorMessage(records.error)}</div>}
                <VirtualTable
                  rows={rows}
                  columns={FLOW_COLUMNS}
                  rowKey={(flow) => flow.id}
                  selectedKey={selected?.id ?? null}
                  onRowClick={setSelected}
                  rowClass={(flow) => (flow.action === 'blocked' ? 'row-blocked' : undefined)}
                  minWidth={1120}
                  empty={
                    records.loading ? (
                      <EmptyState icon={<Spinner size={24} />} title="正在查询…" />
                    ) : (
                      <EmptyState title="这段时间里没有符合条件的连接">换一个时间范围，或者放宽过滤条件。</EmptyState>
                    )
                  }
                />
                <footer className="pager">
                  <span>
                    {total === 0 ? '没有记录' : `第 ${formatCount(offset + 1)}–${formatCount(offset + rows.length)} 条，共 ${formatCount(total)} 条`}
                  </span>
                  <div className="toolbar-spacer" />
                  <select className="select" value={pageSize} onChange={(event) => setPageSize(Number(event.target.value))} aria-label="每页条数">
                    {[100, 200, 500, 1000].map((value) => (
                      <option key={value} value={value}>
                        每页 {value} 条
                      </option>
                    ))}
                  </select>
                  <button className="btn btn-sm" disabled={offset === 0} onClick={() => setPage({ key: queryKey, offset: 0 })}>
                    首页
                  </button>
                  <button className="btn btn-sm" disabled={offset === 0} onClick={() => setPage({ key: queryKey, offset: Math.max(0, offset - pageSize) })}>
                    <ChevronLeft size={14} />
                    上一页
                  </button>
                  <span className="pager-page">
                    {Math.floor(offset / pageSize) + 1} / {Math.max(1, Math.ceil(total / pageSize))}
                  </span>
                  <button className="btn btn-sm" disabled={offset + pageSize >= total} onClick={() => setPage({ key: queryKey, offset: offset + pageSize })}>
                    下一页
                    <ChevronRight size={14} />
                  </button>
                </footer>
              </>
            )}
          </div>
        ) : (
          <div className="table-card table-card-scroll">
            {stats.loading && <div className="loading-bar" />}
            {stats.error && !stats.data ? (
              <ErrorState error={stats.error} onRetry={stats.reload} title="查询统计失败" />
            ) : statRows.length === 0 ? (
              stats.loading ? (
                <EmptyState icon={<Spinner size={24} />} title="正在统计…" />
              ) : (
                <EmptyState title="这段时间里没有连接记录" />
              )
            ) : (
              <table className="simple-table stats-table">
                <thead>
                  <tr>
                    <th style={{ width: 44 }}>#</th>
                    <th>{STATS_GROUP_LABEL[groupBy]}</th>
                    <th className="num" style={{ width: 96 }}>连接数</th>
                    <th className="num" style={{ width: 96 }}>被阻止</th>
                    <th className="num" style={{ width: 100 }}>上行</th>
                    <th className="num" style={{ width: 100 }}>下行</th>
                    <th style={{ width: '26%' }}>流量合计</th>
                  </tr>
                </thead>
                <tbody>
                  {statRows.map((row, index) => {
                    const label = statKeyLabel(groupBy, row.key);
                    const sum = row.bytes_in + row.bytes_out;
                    return (
                      <tr key={row.key} className="clickable" onClick={() => drillDown(row)}>
                        <td className="muted mono">{index + 1}</td>
                        <td title={label.sub ?? label.main}>
                          <div className={cx('stat-key', groupBy !== 'app' && groupBy !== 'publisher' && 'mono')}>{label.main}</div>
                          {label.sub && <div className="stat-key-sub mono">{label.sub}</div>}
                        </td>
                        <td className="num">{formatCount(row.flows)}</td>
                        <td className={cx('num', row.blocked > 0 && 'text-danger')}>{row.blocked > 0 ? formatCount(row.blocked) : <span className="muted">0</span>}</td>
                        <td className="num">{formatBytes(row.bytes_out)}</td>
                        <td className="num">{formatBytes(row.bytes_in)}</td>
                        <td>
                          <div className="bar-cell">
                            <div className="bar">
                              <span className="bar-in" style={{ width: `${(row.bytes_in / statMax) * 100}%` }} />
                              <span className="bar-out" style={{ width: `${(row.bytes_out / statMax) * 100}%` }} />
                            </div>
                            <span className="bar-value">{formatBytes(sum)}</span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>

      {selected && (
        <Drawer title={`${selected.app.name} → ${selected.remote_host ?? selected.remote_ip}`} onClose={() => setSelected(null)}>
          <FlowDetails flow={selected} />
        </Drawer>
      )}
    </div>
  );
}
