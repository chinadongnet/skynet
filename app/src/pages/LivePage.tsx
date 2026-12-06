import { ArrowDown, ArrowUp, Pause, Play, Search, X } from 'lucide-react';
import { useMemo, useRef, useState } from 'react';

import { ActionBadge, AppCell, DecryptedMark, DirectionMark, FlowDetails, RemoteCell } from '../components/flowbits';
import { Sparkline } from '../components/charts';
import { Drawer, EmptyState, Spinner, cx } from '../components/ui';
import { VirtualTable, type Column, type SortState } from '../components/VirtualTable';
import { formatBytes, formatClock, formatCount, formatRate, protocolText } from '../lib/format';
import { useStore } from '../lib/store';
import { flowStore, useFlowVersion, type LiveFlow } from '../state/flows';
import { connectionStore, statusStore } from '../state/session';

type Chip = 'pending' | 'blocked' | 'decrypted' | 'inbound';

const CHIPS: Array<{ value: Chip; label: string; test: (flow: LiveFlow) => boolean }> = [
  { value: 'pending', label: '等待决定', test: (flow) => flow.action === 'pending' },
  { value: 'blocked', label: '已阻止', test: (flow) => flow.action === 'blocked' },
  { value: 'decrypted', label: '已解密', test: (flow) => flow.decrypted },
  { value: 'inbound', label: '入站', test: (flow) => flow.direction === 'inbound' },
];

const COLUMNS: Column<LiveFlow>[] = [
  { key: 'action', header: '处理', width: '104px', render: (flow) => <ActionBadge action={flow.action} /> },
  { key: 'app', header: '程序', width: 'minmax(190px, 1.5fr)', sortKey: 'app', render: (flow) => <AppCell app={flow.app} /> },
  { key: 'pid', header: 'PID', width: '66px', align: 'right', sortKey: 'pid', render: (flow) => <span className="mono">{flow.pid}</span> },
  { key: 'direction', header: '方向', width: '68px', render: (flow) => <DirectionMark direction={flow.direction} /> },
  { key: 'protocol', header: '协议', width: '58px', render: (flow) => protocolText(flow.protocol, flow.protocol_number) },
  {
    key: 'remote',
    header: '远端',
    width: 'minmax(210px, 2fr)',
    sortKey: 'remote',
    render: (flow) => <RemoteCell host={flow.remote_host} ip={flow.remote_ip} port={flow.remote_port} />,
  },
  { key: 'out', header: '上行', width: '86px', align: 'right', sortKey: 'out', render: (flow) => formatBytes(flow.bytes_out) },
  { key: 'in', header: '下行', width: '86px', align: 'right', sortKey: 'in', render: (flow) => formatBytes(flow.bytes_in) },
  { key: 'started', header: '开始', width: '78px', align: 'right', sortKey: 'started', render: (flow) => formatClock(flow.started_at) },
  { key: 'tls', header: '解密', width: '50px', align: 'center', headerTitle: '这条连接是否经过了解密代理', render: (flow) => (flow.decrypted ? <DecryptedMark /> : null) },
];

const COMPARE: Record<string, (a: LiveFlow, b: LiveFlow) => number> = {
  app: (a, b) => a.app.name.localeCompare(b.app.name) || a.pid - b.pid,
  pid: (a, b) => a.pid - b.pid,
  remote: (a, b) => (a.remote_host ?? a.remote_ip).localeCompare(b.remote_host ?? b.remote_ip),
  out: (a, b) => a.bytes_out - b.bytes_out,
  in: (a, b) => a.bytes_in - b.bytes_in,
  started: (a, b) => a.started_at - b.started_at || a.id - b.id,
};

function rowClass(flow: LiveFlow): string | undefined {
  if (flow.closedAt !== undefined) return flow.action === 'blocked' ? 'row-closed row-blocked' : 'row-closed';
  if (flow.action === 'pending') return 'row-pending';
  return undefined;
}

function Summary({ version }: { version: number }) {
  const summary = useMemo(() => {
    let active = 0;
    let pending = 0;
    const apps = new Set<string>();
    for (const flow of flowStore.values()) {
      if (flow.closedAt !== undefined) continue;
      active += 1;
      if (flow.action === 'pending') pending += 1;
      apps.add(flow.app.path);
    }
    const samples = flowStore.rateSamples;
    const last = samples[samples.length - 1] ?? { up: 0, down: 0 };
    return {
      active,
      pending,
      apps: apps.size,
      up: last.up,
      down: last.down,
      upSeries: samples.map((sample) => sample.up),
      downSeries: samples.map((sample) => sample.down),
      blocked: flowStore.blockedSeen,
    };
    // 版本号变了才重新统计。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [version]);

  return (
    <div className="stat-strip">
      <div className="stat">
        <div className="stat-label">活动连接</div>
        <div className="stat-value">{formatCount(summary.active)}</div>
        <div className="stat-sub">{summary.apps} 个程序</div>
      </div>
      <div className="stat stat-wide">
        <div>
          <div className="stat-label">
            <ArrowDown size={12} /> 下行
          </div>
          <div className="stat-value">{formatRate(summary.down)}</div>
        </div>
        <Sparkline values={summary.downSeries} tone="in" />
      </div>
      <div className="stat stat-wide">
        <div>
          <div className="stat-label">
            <ArrowUp size={12} /> 上行
          </div>
          <div className="stat-value">{formatRate(summary.up)}</div>
        </div>
        <Sparkline values={summary.upSeries} tone="out" />
      </div>
      <div className="stat">
        <div className="stat-label">等待决定</div>
        <div className={cx('stat-value', summary.pending > 0 && 'text-warn')}>{summary.pending}</div>
        <div className="stat-sub">阻止模式下的询问</div>
      </div>
      <div className="stat">
        <div className="stat-label">已阻止</div>
        <div className={cx('stat-value', summary.blocked > 0 && 'text-danger')}>{formatCount(summary.blocked)}</div>
        <div className="stat-sub">打开界面以来</div>
      </div>
    </div>
  );
}

export function LivePage() {
  const version = useFlowVersion();
  const connected = useStore(connectionStore, (state) => state.connected);
  const hasStatus = useStore(statusStore, (status) => status !== null);
  const [text, setText] = useState('');
  const [chips, setChips] = useState<ReadonlySet<Chip>>(new Set());
  const [sort, setSort] = useState<SortState>({ key: 'started', dir: 'desc' });
  const [paused, setPaused] = useState(false);
  const pausedVersion = useRef(0);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const lastSelected = useRef<LiveFlow | null>(null);

  const shownVersion = paused ? pausedVersion.current : version;
  const needle = text.trim().toLowerCase();

  const rows = useMemo(() => {
    const words = needle.split(/\s+/).filter(Boolean);
    const tests = CHIPS.filter((chip) => chips.has(chip.value)).map((chip) => chip.test);
    const result: LiveFlow[] = [];
    for (const flow of flowStore.values()) {
      if (words.length > 0 && !words.every((word) => flow.searchKey.includes(word))) continue;
      if (tests.length > 0 && !tests.every((test) => test(flow))) continue;
      result.push(flow);
    }
    const compare = COMPARE[sort.key] ?? COMPARE.started!;
    const sign = sort.dir === 'asc' ? 1 : -1;
    result.sort((a, b) => sign * compare(a, b) || b.id - a.id);
    return result;
    // 数据在 flowStore 里，靠版本号触发重算。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [shownVersion, needle, chips, sort]);

  const selected = selectedId === null ? null : (flowStore.get(selectedId) ?? null);
  if (selected) lastSelected.current = selected;
  const shown = selectedId === null ? null : (selected ?? lastSelected.current);

  const total = flowStore.size;
  const filtered = needle !== '' || chips.size > 0;

  return (
    <div className="page-body page-with-drawer">
      <div className="page-main">
        <Summary version={version} />

        <div className="toolbar">
          <div className="search">
            <Search size={15} />
            <input
              className="input"
              placeholder="过滤：程序、发布者、域名、IP、端口、PID（空格分隔多个词）"
              value={text}
              onChange={(event) => setText(event.target.value)}
              aria-label="过滤实时连接"
            />
            {text && (
              <button className="icon-btn" aria-label="清空过滤" onClick={() => setText('')}>
                <X size={14} />
              </button>
            )}
          </div>
          <div className="chip-toggles">
            {CHIPS.map((chip) => (
              <button
                key={chip.value}
                className={cx('chip-toggle', chips.has(chip.value) && 'chip-toggle-on')}
                aria-pressed={chips.has(chip.value)}
                onClick={() =>
                  setChips((current) => {
                    const next = new Set(current);
                    if (!next.delete(chip.value)) next.add(chip.value);
                    return next;
                  })
                }
              >
                {chip.label}
              </button>
            ))}
          </div>
          <div className="toolbar-spacer" />
          <span className="toolbar-count">
            {filtered ? `${formatCount(rows.length)} / ${formatCount(total)} 条` : `${formatCount(rows.length)} 条`}
          </span>
          <button
            className={cx('btn', paused && 'btn-warn')}
            onClick={() => {
              pausedVersion.current = version;
              setPaused((value) => !value);
            }}
            title={paused ? '继续刷新表格' : '暂停刷新表格，方便阅读（数据仍在后台更新）'}
          >
            {paused ? <Play size={14} /> : <Pause size={14} />}
            {paused ? '继续' : '暂停'}
          </button>
        </div>

        {paused && <div className="strip strip-warn">表格已暂停刷新，显示的是暂停那一刻的连接。数据仍在后台更新，点“继续”回到实时。</div>}

        {/* 断开之后表里是旧数据：变淡，和横幅的说明呼应。 */}
        <div className={cx('table-card', !connected && total > 0 && 'table-stale')}>
          <VirtualTable
            rows={rows}
            columns={COLUMNS}
            rowKey={(flow) => flow.id}
            selectedKey={selectedId}
            onRowClick={(flow) => setSelectedId(flow.id)}
            rowClass={rowClass}
            sort={sort}
            onSort={(key) =>
              setSort((current) =>
                current.key === key ? { key, dir: current.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: key === 'app' || key === 'remote' ? 'asc' : 'desc' },
              )
            }
            minWidth={1000}
            empty={
              !connected && total === 0 ? (
                <EmptyState title="服务未连接">连上 Skynet 服务之后，这里会显示正在进行的网络连接。</EmptyState>
              ) : connected && !hasStatus ? (
                <EmptyState icon={<Spinner size={24} />} title="正在读取当前的连接…" />
              ) : filtered ? (
                <EmptyState title="没有符合过滤条件的连接">
                  <button
                    className="btn"
                    onClick={() => {
                      setText('');
                      setChips(new Set());
                    }}
                  >
                    清除过滤条件
                  </button>
                </EmptyState>
              ) : (
                <EmptyState title="现在没有活动的连接">有程序联网时会立刻出现在这里。</EmptyState>
              )
            }
          />
        </div>
      </div>

      {shown && (
        <Drawer title={`${shown.app.name} → ${shown.remote_host ?? shown.remote_ip}`} onClose={() => setSelectedId(null)}>
          {!selected && <div className="strip strip-info">这条连接已经结束，并且已从实时列表里移除。下面是它最后的状态；完整记录在“历史与统计”里。</div>}
          <FlowDetails flow={shown} />
        </Drawer>
      )}
    </div>
  );
}
