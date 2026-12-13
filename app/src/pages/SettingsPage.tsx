import { BadgeCheck, CircleX, Download, KeyRound, RefreshCw, ShieldCheck, ShieldOff, TriangleAlert } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';

import { api } from '../api/client';
import type { DriverStats, Settings, Status, StoreStatus, TlsStatus } from '../api/types';
import { Badge, ConfirmDialog, CopyButton, EmptyState, Field, KV, ListEditor, Modal, Segmented, Spinner, Switch, cx } from '../components/ui';
import { errorMessage, formatBytes, formatCount, formatDateTime, formatDuration } from '../lib/format';
import { useStore } from '../lib/store';
import { toast } from '../state/notices';
import { connectionStore, refreshSettings, refreshStatus, saveSettings, settingsStore, statusStore } from '../state/session';

type Tab = 'status' | 'protection' | 'tls' | 'retention';

const TABS: Array<{ value: Tab; label: string }> = [
  { value: 'status', label: '运行状态' },
  { value: 'protection', label: '防护' },
  { value: 'tls', label: 'TLS 解密' },
  { value: 'retention', label: '数据保留' },
];

function NumberInput({
  value,
  onChange,
  min,
  max,
  unit,
  disabled,
}: {
  value: number;
  onChange: (value: number) => void;
  min: number;
  max: number;
  unit?: string;
  disabled?: boolean;
}) {
  return (
    <span className="number-input">
      <input
        className="input input-narrow"
        type="number"
        min={min}
        max={max}
        step={1}
        disabled={disabled}
        value={Number.isFinite(value) ? value : ''}
        onChange={(event) => onChange(event.target.value === '' ? Number.NaN : Number(event.target.value))}
      />
      {unit && <span className="muted">{unit}</span>}
    </span>
  );
}

/** 保存之前的检查。返回第一个问题的说明，没问题返回 null。 */
function validateSettings(settings: Settings): string | null {
  const whole = (value: number, min: number, max: number) => Number.isInteger(value) && value >= min && value <= max;
  if (!whole(settings.pend_timeout_secs, 1, 300)) return '询问的等待时间应当是 1 到 300 秒之间的整数';
  if (new Set(settings.tls.ports).size > 16) return '解密端口最多 16 个';
  if (new Set(settings.tls.apps.map((app) => app.trim().toLowerCase()).filter(Boolean)).size > 1024) return '解密程序列表最多 1024 项';
  if (settings.tls.ports.length === 0 && settings.tls.enabled) return '开启解密时至少要有一个要解密的端口';
  if (!whole(settings.tls.body_limit_bytes, 1024, 0xffffffff)) return '每个正文最多保存的大小至少是 1 KB';
  if (!whole(settings.retention.flow_hot_days, 1, 36500)) return '连接记录在库内保留的天数至少是 1';
  if (!whole(settings.retention.flow_archive_days, 0, 36500)) return '归档保留的天数应当是 0（不删除）或正整数';
  if (!whole(settings.retention.plaintext_days, 1, 36500)) return '明文记录保留的天数至少是 1';
  if (!whole(settings.retention.plaintext_max_mb, 1, 1e9)) return '明文记录的磁盘上限至少是 1 MB';
  return null;
}

// ---------------------------------------------------------------------------
// 运行状态
// ---------------------------------------------------------------------------

const DRIVER_STAT_LABELS: Array<[keyof DriverStats, string, string]> = [
  ['connects_seen', '见到的连接', '驱动看到的连接尝试总数'],
  ['flows_total', '流总数', '建立过的流的总数'],
  ['flows_active', '活动的流', '驱动当前跟踪的流'],
  ['cache_hits', '决策缓存命中', '直接用缓存的决定处理、没有再问服务的次数'],
  ['pends_started', '挂起次数', '为了等待决定而挂起的连接数'],
  ['pending_now', '当前挂起', '此刻正在等待决定的连接数'],
  ['pends_timed_out', '挂起超时', '等不到决定、按拒绝处理的次数'],
  ['pends_failed', '挂起失败', '无法挂起、按离线策略处理的次数'],
  ['redirects', '重定向到代理', '被重定向到解密代理的连接数'],
  ['events_queued', '队列中的事件', '驱动里还没被服务取走的事件数'],
  ['events_dropped', '丢弃的事件', '因为队列满而丢掉的事件数'],
];

function Tile({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: 'ok' | 'danger' | 'warn' }) {
  return (
    <div className="tile">
      <div className="tile-label">{label}</div>
      <div className={cx('tile-value', tone && `text-${tone}`)}>{value}</div>
      {sub && <div className="tile-sub">{sub}</div>}
    </div>
  );
}

function StoreTiles({ store }: { store: StoreStatus }) {
  const totalBytes = store.database_bytes + store.archive_bytes + store.blob_bytes + store.index_bytes;
  return (
    <div className="tiles">
      <Tile label="库内连接记录" value={formatCount(store.flow_rows)} sub="尚未归档的行数" />
      <Tile label="已归档" value={`${formatCount(store.archived_days)} 天`} sub="按天导出为 Parquet，仍可查询" />
      <Tile label="明文记录" value={formatCount(store.http_rows)} sub="解密得到的 HTTP 记录数" />
      <Tile label="数据库" value={formatBytes(store.database_bytes)} />
      <Tile label="归档文件" value={formatBytes(store.archive_bytes)} />
      <Tile label="正文存储" value={formatBytes(store.blob_bytes)} />
      <Tile label="索引" value={formatBytes(store.index_bytes)} />
      <Tile label="合计占用" value={formatBytes(totalBytes)} />
    </div>
  );
}

function StatusTab({ status, stale }: { status: Status; stale: boolean }) {
  const driverBackend = status.backend === 'driver';
  return (
    <>
      {stale && <div className="callout callout-danger">服务未连接，下面是断开之前最后一次读到的状态。</div>}
      {!driverBackend && (
        <div className="callout callout-warn">
          <TriangleAlert size={16} />
          <span>
            服务当前的数据来源是 <b className="mono">{status.backend}</b>，没有使用内核驱动。这个模式只能定期查看系统的 TCP 连接表，
            <b>拦截和 TLS 解密都不可用</b>：模式固定为监控，不会有询问，也不会有新的明文记录。
          </span>
        </div>
      )}
      <section className="card">
        <header className="card-head">
          <h2>服务与驱动</h2>
        </header>
        <div className="tiles">
          <Tile label="服务版本" value={status.service_version || '—'} sub={`已运行 ${formatDuration(status.uptime_secs * 1000)}`} />
          <Tile label="数据来源" value={<span className="mono">{status.backend}</span>} sub={driverBackend ? '内核驱动' : '无驱动的开发模式'} tone={driverBackend ? undefined : 'warn'} />
          <Tile
            label="驱动"
            value={status.driver_connected ? '已连接' : driverBackend ? '未连接' : '不适用'}
            sub={status.driver_version ? `版本 ${status.driver_version}` : undefined}
            tone={status.driver_connected ? 'ok' : driverBackend ? 'danger' : undefined}
          />
          <Tile label="生效的模式" value={status.mode === 'block' ? '阻止' : '监控'} sub={status.mode === 'block' ? '没有规则的连接会询问' : '不执行拦截规则，TLS 设置独立生效'} />
          <Tile label="TLS 解密" value={status.tls.redirect_uncertain ? '未知' : status.tls.active ? '生效中' : '未生效'} sub={status.tls.active ? `代理端口 ${status.tls.proxy_port ?? '—'}` : (status.tls.inactive_reason ?? undefined)} tone={status.tls.active ? 'ok' : undefined} />
          <Tile label="活动连接" value={formatCount(status.active_flows)} />
          <Tile label="等待决定" value={formatCount(status.pending_prompts)} tone={status.pending_prompts > 0 ? 'warn' : undefined} />
        </div>
      </section>

      <section className="card">
        <header className="card-head">
          <h2>驱动统计</h2>
          <span className="muted">驱动加载以来的累计值</span>
        </header>
        {status.driver_stats ? (
          <div className="tiles tiles-dense">
            {DRIVER_STAT_LABELS.map(([key, label, title]) => (
              <div className="tile" key={key} title={title}>
                <div className="tile-label">{label}</div>
                <div className={cx('tile-value', (key === 'events_dropped' || key === 'pends_failed') && status.driver_stats![key] > 0 && 'text-danger')}>
                  {formatCount(status.driver_stats![key])}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState title="没有驱动统计">{driverBackend ? '驱动未连接。' : '当前的数据来源不是内核驱动。'}</EmptyState>
        )}
      </section>

      <section className="card">
        <header className="card-head">
          <h2>存储</h2>
        </header>
        <StoreTiles store={status.store} />
      </section>
    </>
  );
}

// ---------------------------------------------------------------------------
// TLS：根证书
// ---------------------------------------------------------------------------

function CertificateCard({ tls, onChange, disabled }: { tls: TlsStatus; onChange: (tls: TlsStatus) => void; disabled: boolean }) {
  const [dialog, setDialog] = useState<'install' | 'uninstall' | null>(null);
  const [pem, setPem] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const exportCa = async () => {
    setExporting(true);
    try {
      setPem(await api.exportCa());
    } catch (error) {
      toast('error', `导出证书失败：${errorMessage(error)}`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <section className="card">
      <header className="card-head">
        <h2>根证书</h2>
        {tls.ca_installed ? (
          <Badge tone="ok">
            <BadgeCheck size={12} />
            已安装到系统
          </Badge>
        ) : tls.ca_generated ? (
          <Badge tone="warn">已生成，未安装</Badge>
        ) : (
          <Badge>尚未生成</Badge>
        )}
      </header>
      <div className="card-body">
        <p className="card-text">
          解密 HTTPS 需要一张只属于这台电脑的根证书：Skynet 用它在本机为你访问的网站现场签发证书，程序信任了这张根证书，才会接受被解密的连接。
        </p>
        <div className="kv-grid">
          <KV label="解密状态">
            {tls.active ? (
              <span className="text-ok">正在生效</span>
            ) : (
              <span>
                {tls.redirect_uncertain ? '状态未知' : '没有生效'}
                {tls.inactive_reason && <span className="muted">：{tls.inactive_reason}</span>}
              </span>
            )}
          </KV>
          <KV label="系统信任">{tls.ca_installed ? '根证书在系统的受信任根存储里' : '根证书不在系统的受信任根存储里'}</KV>
          <KV label="SHA-256 指纹" mono>
            {tls.ca_fingerprint ? (
              <>
                <span className="break">{tls.ca_fingerprint}</span>
                <CopyButton text={tls.ca_fingerprint} label="复制指纹" />
              </>
            ) : (
              <span className="muted">—</span>
            )}
          </KV>
          <KV label="有效期至">{tls.ca_not_after ? formatDateTime(tls.ca_not_after) : <span className="muted">—</span>}</KV>
          <KV label="代理端口" mono>
            {tls.proxy_port ?? <span className="muted">代理没有运行</span>}
          </KV>
        </div>
        <div className="card-actions">
          {!tls.ca_installed && (
            <button className="btn btn-primary" disabled={disabled} onClick={() => setDialog('install')}>
              <ShieldCheck size={14} />
              安装证书
            </button>
          )}
          {tls.ca_installed && (
            <button className="btn btn-danger-outline" disabled={disabled} onClick={() => setDialog('uninstall')}>
              <ShieldOff size={14} />
              卸载证书
            </button>
          )}
          <button className="btn" disabled={disabled || !tls.ca_generated || exporting} onClick={() => void exportCa()} title={tls.ca_generated ? '导出 PEM 文本，用于导入 Firefox、Java 等自带信任库的程序' : '还没有生成根证书'}>
            {exporting ? <Spinner size={14} /> : <Download size={14} />}
            导出证书
          </button>
        </div>
      </div>

      {dialog === 'install' && (
        <ConfirmDialog
          title="安装根证书到系统"
          confirmLabel="安装证书"
          tone="danger"
          acknowledge="我明白这样做的含义，并且这是我自己的电脑"
          onClose={() => setDialog(null)}
          onConfirm={async () => {
            onChange(await api.installCa());
            void refreshStatus();
            toast('success', '根证书已安装到系统的受信任根存储');
          }}
        >
          <p>
            这一步会{tls.ca_generated ? '把 Skynet 的根证书' : '生成一张根证书，并把它'}加入 Windows 的<b>“受信任的根证书颁发机构”</b>。请先看清楚这意味着什么：
          </p>
          <ul className="consequences">
            <li>
              这台电脑上使用系统信任库的程序（浏览器、大多数应用）会<b>信任由这张根证书签发的任何网站证书</b>。Skynet 正是靠它冒充目标网站、解开 HTTPS 的内容。
            </li>
            <li>
              根证书的私钥就在这台电脑上。<b>任何拿到这个私钥的程序或人，都可以伪造任意网站</b>而不触发浏览器警告。
            </li>
            <li>
              解密出来的请求和响应会保存在本机的明文记录里，其中可能有<b>密码、登录令牌、聊天内容</b>等敏感信息。
            </li>
            <li>使用证书固定的程序不接受这张证书，它们连接的域名会被自动加入免解密名单。Firefox、Java 等自带信任库的程序不受影响，需要用“导出证书”另行导入。</li>
          </ul>
          <p>只应当在你自己的、由你一人使用的电脑上这样做。之后可以随时在这里卸载。</p>
        </ConfirmDialog>
      )}
      {dialog === 'uninstall' && (
        <ConfirmDialog
          title="卸载根证书"
          confirmLabel="卸载证书"
          tone="danger"
          onClose={() => setDialog(null)}
          onConfirm={async () => {
            onChange(await api.uninstallCa());
            // 卸载会顺带关闭解密，设置和状态都跟着变了。
            await Promise.all([refreshSettings(), refreshStatus()]);
            toast('success', '根证书已从系统移除，解密已关闭');
          }}
        >
          <p>这一步会把根证书从系统的受信任根存储里移除，并<b>关闭 TLS 解密</b>。</p>
          <p className="muted">已经保存的明文记录不受影响。手动导入过这张证书的程序（Firefox、Java 等）需要你自己到那些程序里删除。</p>
        </ConfirmDialog>
      )}
      {pem !== null && (
        <Modal
          title="导出根证书"
          onClose={() => setPem(null)}
          width={640}
          footer={
            <>
              <button className="btn" onClick={() => void navigator.clipboard.writeText(pem).then(() => toast('success', '已复制到剪贴板'))}>
                复制
              </button>
              <button
                className="btn btn-primary"
                onClick={() => {
                  const url = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
                  const link = document.createElement('a');
                  link.href = url;
                  link.download = 'skynet-root-ca.pem';
                  link.click();
                  setTimeout(() => URL.revokeObjectURL(url), 10_000);
                }}
              >
                <Download size={14} />
                保存为文件
              </button>
            </>
          }
        >
          <p className="card-text">
            这是根证书的公开部分（PEM 格式），不含私钥。把它导入 Firefox、Java 等自带信任库的程序之后，它们的连接也能被解密。
          </p>
          <textarea className="pem" readOnly value={pem} rows={12} spellCheck={false} />
        </Modal>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// 页面
// ---------------------------------------------------------------------------

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

export function SettingsPage() {
  const connected = useStore(connectionStore, (state) => state.connected);
  const status = useStore(statusStore);
  const server = useStore(settingsStore);
  const [params, setParams] = useSearchParams();
  const tab = (TABS.find((item) => item.value === params.get('tab'))?.value ?? 'status') as Tab;

  /** 编辑中的设置，以及它是从服务的哪一份设置开始改的。 */
  const [draft, setDraft] = useState<Settings | null>(server);
  const [base, setBase] = useState<Settings | null>(server);
  const [saving, setSaving] = useState(false);
  const [tls, setTls] = useState<TlsStatus | null>(status?.tls ?? null);
  const [cleaning, setCleaning] = useState(false);
  const [clearing, setClearing] = useState<string | null>(null);

  // 服务那边的设置变了（别处改了模式、卸载证书关掉了解密……）：
  // 没有未保存的修改时直接跟上；有的话保留用户正在改的内容。
  useEffect(() => {
    if (server === base) return;
    if (draft === null || same(draft, base)) setDraft(server);
    setBase(server);
  }, [server, base, draft]);

  // 状态面板上的数字没有推送，开着这一页时定时刷新。
  useEffect(() => {
    if (!connected || tab !== 'status') return;
    void refreshStatus();
    const timer = setInterval(() => void refreshStatus(), 3000);
    return () => clearInterval(timer);
  }, [connected, tab]);

  // 证书状态：状态推送里带着一份，进入这一页时再向服务确认一次。
  const pushedTls = status?.tls ?? null;
  useEffect(() => {
    if (pushedTls) setTls(pushedTls);
  }, [pushedTls]);
  useEffect(() => {
    if (!connected || tab !== 'tls') return;
    let cancelled = false;
    api.getTlsStatus().then(
      (fresh) => {
        if (!cancelled) setTls(fresh);
      },
      (error: unknown) => toast('error', `读取证书状态失败：${errorMessage(error)}`),
    );
    return () => {
      cancelled = true;
    };
  }, [connected, tab]);

  const dirty = draft !== null && base !== null && !same(draft, base);
  const problem = draft ? validateSettings(draft) : null;
  const disabled = !connected || saving;

  const save = async () => {
    if (!draft || problem) return;
    setSaving(true);
    try {
      const saved = await saveSettings(draft);
      setDraft(saved);
      setBase(saved);
      const issue = statusStore.get()?.apply_error;
      if (issue) toast('warn', '设置已保存，但尚未完全生效。请查看上方提示。');
      else toast('success', same(saved, draft) ? '设置已保存' : '设置已保存，服务对部分内容做了调整');
    } catch (error) {
      toast('error', `保存设置失败：${errorMessage(error)}`);
    } finally {
      setSaving(false);
    }
  };

  const runRetention = async () => {
    setCleaning(true);
    try {
      const store = await api.runRetention();
      void refreshStatus();
      toast('success', `清理完成：库内连接记录 ${formatCount(store.flow_rows)} 行，明文记录 ${formatCount(store.http_rows)} 条`);
    } catch (error) {
      toast('error', `清理失败：${errorMessage(error)}`);
    } finally {
      setCleaning(false);
    }
  };

  /** 正在移除的域名；`''` 表示正在清空整个名单，`null` 表示没有在进行。 */
  const clearAutoBypass = async (host: string | null) => {
    setClearing(host ?? '');
    try {
      setTls(await api.clearAutoBypass(host ?? undefined));
      void refreshStatus();
      toast('success', host ? `已把 ${host} 从自动免解密名单里移除` : '已清空自动免解密名单');
    } catch (error) {
      toast('error', `操作失败：${errorMessage(error)}`);
    } finally {
      setClearing(null);
    }
  };

  const patch = (fields: Partial<Settings>) => setDraft((current) => (current ? { ...current, ...fields } : current));
  const patchTls = (fields: Partial<Settings['tls']>) => setDraft((current) => (current ? { ...current, tls: { ...current.tls, ...fields } } : current));
  const patchRetention = (fields: Partial<Settings['retention']>) =>
    setDraft((current) => (current ? { ...current, retention: { ...current.retention, ...fields } } : current));

  const noDriver = status !== null && status.backend !== 'driver';

  let content: ReactNode;
  if (tab === 'status') {
    content = status ? (
      <StatusTab status={status} stale={!connected} />
    ) : (
      <section className="card">
        <EmptyState icon={connected ? <Spinner size={24} /> : <CircleX size={28} />} title={connected ? '正在读取状态…' : '服务未连接'}>
          {!connected && '连上 Skynet 服务之后，这里会显示服务、驱动和存储的状态。'}
        </EmptyState>
      </section>
    );
  } else if (!draft) {
    content = (
      <section className="card">
        <EmptyState icon={connected ? <Spinner size={24} /> : <CircleX size={28} />} title={connected ? '正在读取设置…' : '服务未连接'}>
          {!connected && '设置保存在服务里，连上服务之后才能查看和修改。'}
        </EmptyState>
      </section>
    );
  } else if (tab === 'protection') {
    content = (
      <>
        {noDriver && (
          <div className="callout callout-warn">
            <TriangleAlert size={16} />
            <span>
              服务没有使用内核驱动（数据来源：<b className="mono">{status.backend}</b>），<b>无法拦截连接</b>。这里的设置可以修改并保存，但在驱动可用之前，实际生效的模式始终是监控。
            </span>
          </div>
        )}
        <section className="card">
          <header className="card-head">
            <h2>模式</h2>
            {status && draft.mode !== status.mode && same(draft, base) && <Badge tone="warn">设置为{draft.mode === 'block' ? '阻止' : '监控'}，实际生效的是{status.mode === 'block' ? '阻止' : '监控'}</Badge>}
          </header>
          <div className="card-body">
            <div className="mode-cards" role="radiogroup" aria-label="模式">
              <button role="radio" aria-checked={draft.mode === 'monitor'} disabled={disabled} className={cx('mode-card', draft.mode === 'monitor' && 'mode-card-on')} onClick={() => patch({ mode: 'monitor' })}>
                <span className="mode-card-title">监控</span>
                <span className="mode-card-text">不执行拦截规则，也不会有询问。TLS 解密与 QUIC 封锁仍由解密设置控制。</span>
              </button>
              <button role="radio" aria-checked={draft.mode === 'block'} disabled={disabled} className={cx('mode-card', draft.mode === 'block' && 'mode-card-on')} onClick={() => patch({ mode: 'block' })}>
                <span className="mode-card-title">阻止</span>
                <span className="mode-card-text">按规则放行或拒绝；没有规则的连接先挂起并询问你，超时没有回答按拒绝处理。</span>
              </button>
            </div>
            <div className="form-grid">
              <Field label="询问的等待时间" hint="一个询问最多等多久。到时间没有回答，这条连接按拒绝处理。范围 1–300 秒。">
                <NumberInput value={draft.pend_timeout_secs} min={1} max={300} unit="秒" disabled={disabled} onChange={(value) => patch({ pend_timeout_secs: value })} />
              </Field>
              <Field
                label="服务不在线时"
                hint={
                  draft.offline_policy === 'allow'
                    ? '服务没有运行、或者连接无法挂起时放行，等服务恢复后补记。网络不会因为服务出问题而中断。'
                    : '服务没有运行、或者连接无法挂起时全部拒绝。更严格，但服务一旦出问题，整台电脑都无法联网。'
                }
              >
                <Segmented
                  disabled={disabled}
                  options={[
                    { value: 'allow', label: '放行' },
                    { value: 'deny', label: '全部拒绝' },
                  ]}
                  value={draft.offline_policy}
                  onChange={(offline_policy) => patch({ offline_policy })}
                />
              </Field>
              <Field label="记录本机回环连接" hint="是否记录发往 127.0.0.1、::1 的连接。开发时本机服务之间的连接很多，默认不记录。">
                <Switch checked={draft.report_loopback} disabled={disabled} onChange={(report_loopback) => patch({ report_loopback })} label="记录本机回环连接" />
              </Field>
            </div>
          </div>
        </section>
      </>
    );
  } else if (tab === 'tls') {
    content = (
      <>
        {noDriver && (
          <div className="callout callout-warn">
            <TriangleAlert size={16} />
            <span>
              服务没有使用内核驱动（数据来源：<b className="mono">{status.backend}</b>），<b>TLS 解密不可用</b>：没有驱动就无法把连接重定向到解密代理。下面的设置可以修改，但现在不会生效。
            </span>
          </div>
        )}
        {tls ? <CertificateCard tls={tls} onChange={setTls} disabled={!connected} /> : null}
        <section className="card">
          <header className="card-head">
            <h2>解密设置</h2>
          </header>
          <div className="card-body">
            <div className="form-grid">
              <Field
                label="开启 TLS 解密"
                wide
                hint={
                  draft.tls.enabled && tls && !tls.ca_installed
                    ? undefined
                    : '开启后，范围内的 TLS 连接会被重定向到本机的解密代理，明文的 HTTP 请求和响应保存在“明文流量”里。'
                }
                error={draft.tls.enabled && tls && !tls.ca_installed ? '根证书还没有安装到系统，开启了也不会生效。请先在上面安装证书。' : null}
              >
                <Switch checked={draft.tls.enabled} disabled={disabled} onChange={(enabled) => patchTls({ enabled })} label="开启 TLS 解密" />
              </Field>
              {status?.redirect_receipt && (
                <Field label="驱动上次确认" hint="这里显示最近一次成功下发的范围。关闭失败时，原范围可能仍在生效。">
                  <span>
                    {status.redirect_receipt.scope === null ? '重定向已关闭' :
                      (status.redirect_receipt.scope === 'only' ? '仅包含' : '排除') +
                      ' ' + status.redirect_receipt.app_count + ' 个程序，' + status.redirect_receipt.port_count + ' 个端口'}
                    {' · '}{new Date(status.redirect_receipt.confirmed_at).toLocaleString()}
                  </span>
                </Field>
              )}
              <Field label="要解密的端口" hint="只解密发往这些远端端口的连接。一般只需要 443。">
                <ListEditor
                  disabled={disabled}
                  items={draft.tls.ports.map(String)}
                  placeholder="端口号，例如 8443"
                  emptyText="没有端口：不会解密任何连接"
                  validate={(value) => (/^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 65535 ? null : '端口号应当在 1 到 65535 之间')}
                  onChange={(items) => patchTls({ ports: items.map(Number).sort((a, b) => a - b) })}
                />
              </Field>
              <Field
                label="解密哪些程序"
                hint={draft.tls.scope === 'all_except' ? '所有程序的连接都解密，下面列表里的程序除外。' : '只解密下面列表里的程序，其他程序不受影响。'}
              >
                <Segmented
                  disabled={disabled}
                  options={[
                    { value: 'all_except', label: '所有程序，列表里的除外' },
                    { value: 'only', label: '只有列表里的程序' },
                  ]}
                  value={draft.tls.scope}
                  onChange={(scope) => patchTls({ scope })}
                />
              </Field>
              <Field label={draft.tls.scope === 'all_except' ? '不解密的程序' : '要解密的程序'} wide hint="填写完整的本地程序路径。排除项无法解析时会暂停新重定向，已建立的会话可能继续。">
                <ListEditor
                  disabled={disabled}
                  items={draft.tls.apps}
                  placeholder="C:\Program Files\…\app.exe"
                  emptyText={draft.tls.scope === 'all_except' ? '列表为空：所有程序都解密' : '列表为空：不会解密任何程序'}
                  onChange={(apps) => patchTls({ apps })}
                />
              </Field>
              <Field label="免解密的域名" wide hint="这些域名的连接原样放过，不解密。支持 *.example.com 这样的写法。银行、支付类网站适合放在这里。">
                <ListEditor
                  disabled={disabled}
                  items={draft.tls.bypass_hosts}
                  placeholder="example.com 或 *.example.com"
                  normalize={(value) => value.toLowerCase()}
                  validate={(value) => (/^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(value) ? null : '应当是一个域名，或者 *.example.com 这样的写法')}
                  emptyText="没有手动指定的免解密域名"
                  onChange={(bypass_hosts) => patchTls({ bypass_hosts })}
                />
              </Field>
              <Field label="封锁 QUIC" hint="封锁解密范围内程序的 UDP 443，迫使 QUIC / HTTP3 回退到 TCP，这样才能解密。关闭后，走 QUIC 的流量不会被解密。">
                <Switch checked={draft.tls.block_quic} disabled={disabled} onChange={(block_quic) => patchTls({ block_quic })} label="封锁 QUIC" />
              </Field>
              <Field label="隐去敏感的头" hint="保存之前把 Authorization、Cookie 等头的值替换掉，网址参数与正文仍可能包含登录凭据。">
                <Switch checked={draft.tls.redact_headers} disabled={disabled} onChange={(redact_headers) => patchTls({ redact_headers })} label="隐去敏感的头" />
              </Field>
              <Field label="每个正文最多保存" hint="每个请求体或响应体最多保存这么多，超出的部分丢弃，记录上会标明“已截断”。">
                <NumberInput
                  value={Math.round(draft.tls.body_limit_bytes / 1024)}
                  min={1}
                  max={4 * 1024 * 1024}
                  unit={`KB（${formatBytes(draft.tls.body_limit_bytes)}）`}
                  disabled={disabled}
                  onChange={(value) => patchTls({ body_limit_bytes: Number.isFinite(value) ? Math.round(value * 1024) : Number.NaN })}
                />
              </Field>
            </div>
          </div>
        </section>

        <section className="card">
          <header className="card-head">
            <h2>自动免解密的域名</h2>
            {tls && <span className="muted">{tls.auto_bypassed.length} 个</span>}
            <div className="toolbar-spacer" />
            {tls && tls.auto_bypassed.length > 0 && (
              <button className="btn btn-sm" disabled={!connected || clearing !== null} onClick={() => void clearAutoBypass(null)}>
                清空名单
              </button>
            )}
          </header>
          <div className="card-body">
            <p className="card-text">
              这些域名在解密时<b>握手失败</b>，Skynet 已经自动不再解密它们，让连接照常进行。最常见的原因是程序使用了证书固定：它只认自己内置的证书，不接受 Skynet 签发的。也可能是服务器的证书没有通过校验，或者服务器要求客户端证书。
            </p>
            <p className="card-text">把一个域名从名单里移除之后，下次连接它时会重新尝试解密；如果还是失败，它会再次被加进来。</p>
            {!tls || tls.auto_bypassed.length === 0 ? (
              <div className="list-editor-empty">目前没有自动免解密的域名</div>
            ) : (
              <ul className="list-editor-items bypass-list">
                {tls.auto_bypassed.map((host) => (
                  <li key={host}>
                    <KeyRound size={13} className="muted" />
                    <span className="mono" title={host}>
                      {host}
                    </span>
                    <button
                      className="btn btn-ghost btn-sm"
                      disabled={!connected || clearing !== null}
                      title="从名单里移除，下次连接时重新尝试解密"
                      onClick={() => void clearAutoBypass(host)}
                    >
                      {clearing === host ? <Spinner size={13} /> : null}
                      重新尝试解密
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      </>
    );
  } else {
    content = (
      <>
        <section className="card">
          <header className="card-head">
            <h2>连接记录</h2>
          </header>
          <div className="card-body">
            <div className="form-grid">
              <Field label="在库内保留" hint="连接记录先放在数据库里；超过这个天数的按天导出为 Parquet 归档，归档后仍然可以在“历史与统计”里查到。">
                <NumberInput value={draft.retention.flow_hot_days} min={1} max={36500} unit="天" disabled={disabled} onChange={(value) => patchRetention({ flow_hot_days: value })} />
              </Field>
              <Field label="归档保留" hint={draft.retention.flow_archive_days === 0 ? '0 表示归档永不删除。' : `归档超过 ${draft.retention.flow_archive_days || '…'} 天后删除。填 0 表示永不删除。`}>
                <NumberInput value={draft.retention.flow_archive_days} min={0} max={36500} unit="天" disabled={disabled} onChange={(value) => patchRetention({ flow_archive_days: value })} />
              </Field>
            </div>
          </div>
        </section>
        <section className="card">
          <header className="card-head">
            <h2>明文记录</h2>
          </header>
          <div className="card-body">
            <div className="form-grid">
              <Field label="保留天数" hint="解密得到的 HTTP 记录保留多少天，更早的删除。">
                <NumberInput value={draft.retention.plaintext_days} min={1} max={36500} unit="天" disabled={disabled} onChange={(value) => patchRetention({ plaintext_days: value })} />
              </Field>
              <Field label="磁盘占用上限" hint="明文记录占用的磁盘超过这个大小时，从最旧的开始删除。">
                <NumberInput
                  value={draft.retention.plaintext_max_mb}
                  min={1}
                  max={1e9}
                  unit={`MB（${formatBytes(draft.retention.plaintext_max_mb * 1024 * 1024)}）`}
                  disabled={disabled}
                  onChange={(value) => patchRetention({ plaintext_max_mb: value })}
                />
              </Field>
            </div>
          </div>
        </section>
        <section className="card">
          <header className="card-head">
            <h2>立即清理</h2>
          </header>
          <div className="card-body">
            <p className="card-text">让服务马上按保留策略清理一次，用的是<b>已经保存</b>的策略{dirty ? '（上面还有没保存的修改，不会被用到）' : ''}。</p>
            {status && <StoreTiles store={status.store} />}
            <div className="card-actions">
              <button className="btn" disabled={!connected || cleaning} onClick={() => void runRetention()}>
                {cleaning ? <Spinner size={14} /> : <RefreshCw size={14} />}
                立即清理
              </button>
            </div>
          </div>
        </section>
      </>
    );
  }

  return (
    <div className="page-body settings">
      <div className="tabs settings-tabs" role="tablist">
        {TABS.map((item) => (
          <button key={item.value} role="tab" aria-selected={tab === item.value} className={cx('tab', tab === item.value && 'tab-on')} onClick={() => setParams({ tab: item.value }, { replace: true })}>
            {item.label}
          </button>
        ))}
      </div>
      <div className="page-scroll settings-scroll">
        <div className="page-narrow">{content}</div>
      </div>
      {!dirty && status?.apply_error && connected && (
        <div className="save-bar" role="region" aria-label="重试配置">
          <span>已保存的配置尚未完全生效，服务会自动重试。</span>
          <div className="toolbar-spacer" />
          <button className="btn" disabled={disabled || problem !== null} onClick={() => void save()}>
            重新应用设置
          </button>
        </div>
      )}
      {dirty && (
        <div className="save-bar" role="region" aria-label="未保存的修改">
          <span className={problem ? 'text-danger' : undefined}>{problem ?? '有未保存的修改。设置保存到服务之后才会生效。'}</span>
          <div className="toolbar-spacer" />
          <button className="btn" disabled={saving} onClick={() => setDraft(base)}>
            放弃修改
          </button>
          <button className="btn btn-primary" disabled={disabled || problem !== null} onClick={() => void save()}>
            {saving && <Spinner size={14} />}
            保存设置
          </button>
        </div>
      )}
    </div>
  );
}
