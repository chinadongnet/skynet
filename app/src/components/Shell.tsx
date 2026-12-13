import {
  Activity,
  ChartColumn,
  FileSearch,
  FlaskConical,
  Info,
  ListChecks,
  Monitor,
  Moon,
  RefreshCw,
  Settings as SettingsIcon,
  ShieldQuestionMark,
  Sun,
  TriangleAlert,
  Unplug,
  X,
} from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router';

import type { MockControl, MockLoad } from '../api/transport';
import type { Mode } from '../api/types';
import { errorMessage, formatCount } from '../lib/format';
import { useNow } from '../lib/hooks';
import { useStore } from '../lib/store';
import { setTheme, themeStore, type ThemeChoice } from '../lib/theme';
import { clearEventsLost, dismissToast, eventsLostStore, toast, toastStore } from '../state/notices';
import { promptStore, setPromptsCollapsed } from '../state/prompts';
import { connectionStore, mockControlStore, resync, saveSettings, settingsStore, statusStore } from '../state/session';
import { PromptOverlay } from './PromptOverlay';
import { ConfirmDialog, Segmented, cx } from './ui';

const NAV = [
  { to: '/live', label: '实时连接', icon: Activity },
  { to: '/prompts', label: '拦截询问', icon: ShieldQuestionMark },
  { to: '/rules', label: '规则', icon: ListChecks },
  { to: '/history', label: '历史与统计', icon: ChartColumn },
  { to: '/http', label: '明文流量', icon: FileSearch },
  { to: '/settings', label: '设置', icon: SettingsIcon },
] as const;

const PAGE_TITLES: Record<string, string> = Object.fromEntries(NAV.map((item) => [item.to, item.label]));

function Logo() {
  return (
    <svg width="26" height="26" viewBox="0 0 1024 1024" aria-hidden>
      <path d="M512 92 L860 218 V512 C860 724 716 868 512 940 C308 868 164 724 164 512 V218 Z" fill="#7f8bff" />
      <path d="M512 176 L780 274 V512 C780 676 672 790 512 852 C352 790 244 676 244 512 V274 Z" fill="#161a33" />
      <g stroke="#9aa5ff" strokeWidth="34" strokeLinecap="round">
        <line x1="512" y1="512" x2="512" y2="330" />
        <line x1="512" y1="512" x2="372" y2="618" />
        <line x1="512" y1="512" x2="652" y2="618" />
      </g>
      <circle cx="512" cy="330" r="50" fill="#e8ebff" />
      <circle cx="372" cy="618" r="50" fill="#e8ebff" />
      <circle cx="652" cy="618" r="50" fill="#e8ebff" />
      <circle cx="512" cy="512" r="72" fill="#4ade80" />
    </svg>
  );
}

function Sidebar() {
  const pending = useStore(promptStore, (state) => state.queue.length);
  const theme = useStore(themeStore);
  const connected = useStore(connectionStore, (state) => state.connected);
  const version = useStore(statusStore, (status) => status?.service_version ?? null);
  const themes: Array<{ value: ThemeChoice; icon: ReactNode; title: string }> = [
    { value: 'system', icon: <Monitor size={14} />, title: '跟随系统' },
    { value: 'light', icon: <Sun size={14} />, title: '浅色' },
    { value: 'dark', icon: <Moon size={14} />, title: '深色' },
  ];
  return (
    <nav className="sidebar" aria-label="主导航">
      <div className="brand">
        <Logo />
        <div>
          <div className="brand-name">Skynet</div>
          <div className="brand-sub">应用防火墙</div>
        </div>
      </div>
      <ul className="nav">
        {NAV.map((item) => (
          <li key={item.to}>
            <NavLink to={item.to} className={({ isActive }) => cx('nav-item', isActive && 'nav-item-on')}>
              <item.icon size={17} />
              <span>{item.label}</span>
              {item.to === '/prompts' && pending > 0 && <span className="nav-count">{pending}</span>}
            </NavLink>
          </li>
        ))}
      </ul>
      <div className="sidebar-foot">
        <div className="theme-switch" role="radiogroup" aria-label="主题">
          {themes.map((item) => (
            <button
              key={item.value}
              role="radio"
              aria-checked={theme === item.value}
              title={item.title}
              className={cx('theme-option', theme === item.value && 'theme-option-on')}
              onClick={() => setTheme(item.value)}
            >
              {item.icon}
            </button>
          ))}
        </div>
        <div className="sidebar-version">{connected && version ? `服务 ${version}` : '服务未连接'}</div>
      </div>
    </nav>
  );
}

// ---------------------------------------------------------------------------
// 模拟后端的标记和调试面板
// ---------------------------------------------------------------------------

function MockPanel({ control, onClose }: { control: MockControl; onClose: () => void }) {
  const [options, setOptions] = useState(control.getOptions());
  useEffect(() => control.subscribe(() => setOptions(control.getOptions())), [control]);
  const panelRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const onDown = (event: MouseEvent) => {
      if (!panelRef.current?.parentElement?.contains(event.target as Node)) onClose();
    };
    window.addEventListener('mousedown', onDown);
    return () => window.removeEventListener('mousedown', onDown);
  }, [onClose]);

  const loads: Array<{ value: MockLoad; label: string; title: string }> = [
    { value: 'light', label: '轻', title: '约 60 条活动连接' },
    { value: 'normal', label: '中', title: '约 320 条活动连接，每秒 150 次更新' },
    { value: 'heavy', label: '重', title: '约 5000 条活动连接，每秒 2000 次更新' },
  ];

  return (
    <div className="mock-panel" ref={panelRef} role="dialog" aria-label="模拟后端">
      <div className="mock-panel-title">模拟后端</div>
      <p className="mock-panel-note">
        现在看到的一切都是界面自己编造的假数据，没有连接真实的服务和驱动。下面的开关用来把界面切到各种状态。
      </p>
      <div className="mock-row">
        <span>流量负载</span>
        <Segmented size="sm" options={loads} value={options.load} onChange={(load) => control.setLoad(load)} />
      </div>
      <div className="mock-row">
        <span>数据来源</span>
        <Segmented
          size="sm"
          options={[
            { value: 'driver', label: 'driver' },
            { value: 'iphlp', label: 'iphlp' },
          ]}
          value={options.backend}
          onChange={(backend) => control.setBackend(backend)}
        />
      </div>
      <div className="mock-row">
        <span>驱动</span>
        <Segmented
          size="sm"
          disabled={options.backend !== 'driver'}
          options={[
            { value: 'on', label: '已连接' },
            { value: 'off', label: '断开' },
          ]}
          value={options.driverConnected ? 'on' : 'off'}
          onChange={(value) => control.setDriverConnected(value === 'on')}
        />
      </div>
      <div className="mock-row">
        <span>服务</span>
        <Segmented
          size="sm"
          options={[
            { value: 'on', label: '运行中' },
            { value: 'off', label: '停止' },
          ]}
          value={options.serviceUp ? 'on' : 'off'}
          onChange={(value) => control.setServiceUp(value === 'on')}
        />
      </div>
      <div className="mock-row">
        <span>自动出现询问</span>
        <Segmented
          size="sm"
          options={[
            { value: 'on', label: '开', title: '阻止模式下每隔几十秒冒出一个询问' },
            { value: 'off', label: '关', title: '只有点“制造一个询问”才会有' },
          ]}
          value={options.autoPrompts ? 'on' : 'off'}
          onChange={(value) => control.setAutoPrompts(value === 'on')}
        />
      </div>
      <div className="mock-actions">
        <button
          className="btn btn-sm"
          onClick={() => {
            if (!control.triggerPrompt()) toast('warn', '只有阻止模式、驱动在线时才会有询问');
          }}
        >
          制造一个询问
        </button>
        <button className="btn btn-sm" onClick={() => control.triggerEventsLost()}>
          制造事件丢失
        </button>
      </div>
    </div>
  );
}

function MockBadge() {
  const control = useStore(mockControlStore);
  const [open, setOpen] = useState(false);
  if (!control) return null;
  return (
    <div className="mock-badge-wrap">
      <button className="mock-badge" onClick={() => setOpen((value) => !value)} aria-expanded={open} title="当前显示的是模拟数据，点击打开调试面板">
        <FlaskConical size={14} />
        模拟数据
      </button>
      {open && <MockPanel control={control} onClose={() => setOpen(false)} />}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 顶栏：连接状态和模式
// ---------------------------------------------------------------------------

function Indicator({ tone, label, value, title }: { tone: 'ok' | 'danger' | 'warn' | 'off'; label: string; value: string; title?: string }) {
  return (
    <div className="indicator" title={title}>
      <span className={`indicator-dot indicator-${tone}`} />
      <span className="indicator-label">{label}</span>
      <span className="indicator-value">{value}</span>
    </div>
  );
}

function ModeSwitch() {
  const connected = useStore(connectionStore, (state) => state.connected);
  const status = useStore(statusStore);
  const settings = useStore(settingsStore);
  const [target, setTarget] = useState<Mode | null>(null);

  if (!connected || !status || !settings) {
    return (
      <div className="mode-switch">
        <span className="indicator-label">模式</span>
        <Segmented
          options={[
            { value: 'monitor', label: '监控' },
            { value: 'block', label: '阻止' },
          ]}
          value={null}
          onChange={() => undefined}
          disabled
        />
      </div>
    );
  }

  const ineffective = settings.mode !== status.mode;

  return (
    <div className="mode-switch">
      <span className="indicator-label">模式</span>
      <Segmented<Mode>
        options={[
          { value: 'monitor', label: '监控', title: '不执行拦截规则，TLS 与 QUIC 设置独立生效' },
          { value: 'block', label: '阻止', title: '没有规则的连接先挂起，询问你之后再决定' },
        ]}
        value={status.mode}
        onChange={(mode) => setTarget(mode)}
      />
      {ineffective && (
        <span className="mode-warning" title="设置与当前驱动确认的模式不一致，请检查驱动连接和配置提示。">
          <TriangleAlert size={15} />
        </span>
      )}
      {target === 'block' && (
        <ConfirmDialog
          title="切换到阻止模式"
          confirmLabel="切换到阻止模式"
          onClose={() => setTarget(null)}
          onConfirm={async () => {
            const current = settingsStore.get();
            if (!current) throw new Error('还没有读到当前的设置');
            await saveSettings({ ...current, mode: 'block' });
          }}
        >
          <p>切换之后，没有规则的连接会先被挂起，并弹出询问让你决定。</p>
          <p>
            每个询问最多等待 <b>{settings.pend_timeout_secs} 秒</b>，到时间没有回答按<b>拒绝</b>处理。离开电脑时，没有规则的程序将无法联网。
          </p>
          {status.backend !== 'driver' && (
            <p className="text-warn">当前没有使用内核驱动，这个设置会被保存，但在驱动可用之前不会生效。</p>
          )}
        </ConfirmDialog>
      )}
      {target === 'monitor' && (
        <ConfirmDialog
          title="切换到监控模式"
          confirmLabel="切换到监控模式"
          tone="danger"
          onClose={() => setTarget(null)}
          onConfirm={async () => {
            const current = settingsStore.get();
            if (!current) throw new Error('还没有读到当前的设置');
            await saveSettings({ ...current, mode: 'monitor' });
          }}
        >
          <p>监控模式不执行拦截规则。<b>TLS 解密和 QUIC 封锁仍由解密设置控制。</b></p>
          <p>正在等待决定的连接会被放行。</p>
        </ConfirmDialog>
      )}
    </div>
  );
}

function TopBar() {
  const location = useLocation();
  const connection = useStore(connectionStore);
  const status = useStore(statusStore);
  const title = PAGE_TITLES[`/${location.pathname.split('/')[1] ?? ''}`] ?? 'Skynet';
  const connected = connection.connected;

  let driver: { tone: 'ok' | 'danger' | 'warn' | 'off'; value: string; title: string };
  if (!connected || !status) {
    driver = { tone: 'off', value: '未知', title: '服务未连接，不知道驱动的状态' };
  } else if (status.backend !== 'driver') {
    driver = { tone: 'warn', value: `无（${status.backend}）`, title: '服务运行在没有驱动的开发模式，只能观察 TCP 连接，无法拦截和解密' };
  } else if (status.driver_connected) {
    driver = { tone: 'ok', value: status.driver_version ? `已连接 v${status.driver_version}` : '已连接', title: '内核驱动已连接' };
  } else {
    driver = { tone: 'danger', value: '未连接', title: '服务没有连上内核驱动，现在无法拦截和解密' };
  }

  return (
    <header className="topbar">
      <h1>{title}</h1>
      <MockBadge />
      <div className="topbar-spacer" />
      <Indicator
        tone={connected ? 'ok' : 'danger'}
        label="服务"
        value={connected ? '已连接' : connection.kind === null ? '初始化中' : '未连接'}
        title={connected ? '界面已连上 Skynet 服务' : (connection.message ?? '服务未连接')}
      />
      <Indicator tone={driver.tone} label="驱动" value={driver.value} title={driver.title} />
      <Indicator
        tone={!connected || !status ? 'off' : status.tls.active ? 'ok' : 'off'}
        label="解密"
        value={!connected || !status || status.tls.redirect_uncertain ? '未知' : status.tls.active ? '生效中' : '未生效'}
        title={!connected || !status ? undefined : status.tls.active ? 'TLS 解密正在生效' : (status.tls.inactive_reason ?? 'TLS 解密没有生效')}
      />
      <ModeSwitch />
    </header>
  );
}

// ---------------------------------------------------------------------------
// 横幅
// ---------------------------------------------------------------------------

function Banner({ tone, icon, children, actions }: { tone: 'danger' | 'warn' | 'info'; icon: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className={`banner banner-${tone}`} role={tone === 'info' ? 'status' : 'alert'}>
      <span className="banner-icon">{icon}</span>
      <div className="banner-text">{children}</div>
      {actions && <div className="banner-actions">{actions}</div>}
    </div>
  );
}

function PendingBanner() {
  const queue = useStore(promptStore, (state) => state.queue);
  const collapsed = useStore(promptStore, (state) => state.collapsed);
  const now = useNow(500);
  if (!collapsed || queue.length === 0) return null;
  const soonest = Math.min(...queue.map((item) => item.expires_at));
  const seconds = Math.max(0, Math.ceil((soonest - now) / 1000));
  return (
    <div className="banner banner-pending" role="alert">
      <span className="banner-icon">
        <ShieldQuestionMark size={18} />
      </span>
      <div className="banner-text">
        <b>{queue.length} 个连接正在等待你的决定</b>，最近的一个 {seconds} 秒后按拒绝处理。
      </div>
      <div className="banner-actions">
        <button className="btn btn-sm btn-primary" onClick={() => setPromptsCollapsed(false)}>
          立即处理
        </button>
      </div>
    </div>
  );
}

function Banners() {
  const connection = useStore(connectionStore);
  const status = useStore(statusStore);
  const eventsLost = useStore(eventsLostStore);
  const [resyncing, setResyncing] = useState(false);
  const [hideBackendNote, setHideBackendNote] = useState(false);
  const backend = status?.backend;
  useEffect(() => setHideBackendNote(false), [backend]);

  // `connecting` 是刚启动、还没有第一次结果的时候，不算断开。
  const disconnected = !connection.connected && connection.reason !== 'connecting';

  return (
    <div className="banners">
      <PendingBanner />
      {connection.connected && status?.apply_error && (
        <Banner tone="danger" icon={<TriangleAlert size={18} />}>
          <b>配置未完全生效。</b>{status.apply_error}。服务会自动重试，请检查设置。
        </Banner>
      )}
      {connection.connected && status?.cache_pending && (
        <Banner tone="warn" icon={<TriangleAlert size={18} />}>
          规则版本 {status.rules_revision} 已更新，驱动缓存刷新待重试。上次确认版本为 {status.flushed_revision ?? '未知'}，旧的决定可能暂时有效。
        </Banner>
      )}
      {disconnected && (
        <Banner tone="danger" icon={<Unplug size={18} />}>
          <b>服务未连接。</b>
          {connection.message ?? '无法连接 Skynet 服务'}。界面会自动重试；
          {status ? '下面显示的是断开之前的数据，不会更新。' : '连上之前没有数据可以显示。'}
          {connection.reason === 'access_denied' && ' 请以管理员身份运行界面。'}
        </Banner>
      )}
      {connection.connected && status && status.backend !== 'driver' && !hideBackendNote && (
        <Banner
          tone="warn"
          icon={<TriangleAlert size={18} />}
          actions={
            <button className="icon-btn" aria-label="关闭提示" onClick={() => setHideBackendNote(true)}>
              <X size={15} />
            </button>
          }
        >
          <b>服务没有使用内核驱动（当前数据来源：{status.backend}）。</b>
          这个模式只能定期查看系统的 TCP 连接表：<b>拦截和 TLS 解密都不可用</b>，模式固定为监控，也看不到 TCP 以外的协议。
        </Banner>
      )}
      {connection.connected && status && status.backend === 'driver' && !status.driver_connected && (
        <Banner tone="danger" icon={<TriangleAlert size={18} />}>
          <b>驱动未连接。</b>服务没有连上内核驱动，现在无法拦截连接，也无法解密；新的连接不会出现在这里。
        </Banner>
      )}
      {eventsLost.count > 0 && (
        <Banner
          tone="warn"
          icon={<Info size={18} />}
          actions={
            <>
              <button
                className="btn btn-sm"
                disabled={resyncing || !connection.connected}
                onClick={() => {
                  setResyncing(true);
                  void resync()
                    .then(() => clearEventsLost())
                    .catch((error) => toast('error', errorMessage(error)))
                    .finally(() => setResyncing(false));
                }}
              >
                <RefreshCw size={13} className={resyncing ? 'spin' : undefined} />
                重新同步
              </button>
              <button className="icon-btn" aria-label="关闭提示" onClick={clearEventsLost}>
                <X size={15} />
              </button>
            </>
          }
        >
          <b>驱动的事件队列溢出，累计丢失了 {formatCount(eventsLost.count)} 个事件。</b>
          实时连接里的数据可能不完整（缺少某些连接，或者已结束的连接仍然显示）。重新同步会向服务重新取一遍当前的连接。
        </Banner>
      )}
    </div>
  );
}

function Toasts() {
  const toasts = useStore(toastStore);
  if (toasts.length === 0) return null;
  return (
    <div className="toasts" role="status">
      {toasts.map((item) => (
        <div key={item.id} className={`toast toast-${item.tone}`}>
          <span>{item.text}</span>
          {item.action && (
            <button className="btn" onClick={() => {
              dismissToast(item.id);
              item.action?.run();
            }}>{item.action.label}</button>
          )}
          <button className="icon-btn" aria-label="关闭" onClick={() => dismissToast(item.id)}>
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}

export function Shell() {
  return (
    <div className="shell">
      <Sidebar />
      <div className="main">
        <TopBar />
        <Banners />
        <main className="page">
          <Outlet />
        </main>
      </div>
      <PromptOverlay />
      <Toasts />
    </div>
  );
}
