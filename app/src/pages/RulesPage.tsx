import { reliableIdentity } from '../lib/remember';
import { Pencil, Plus, RefreshCw, Search, Trash2, X } from 'lucide-react';
import { useEffect, useMemo, useState, type ChangeEvent } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';

import { api } from '../api/client';
import type { Direction, FlowInfo, Protocol, Rule, RuleAction } from '../api/types';
import { Badge, ConfirmDialog, EmptyState, ErrorState, Field, Modal, Segmented, Spinner, Switch, cx, type Tone } from '../components/ui';
import { VirtualTable, type Column } from '../components/VirtualTable';
import {
  DIRECTION_LABEL,
  PROTOCOL_LABEL,
  RULE_ACTION_LABEL,
  errorMessage,
  formatCount,
  formatDateTime,
  formatRelative,
  formatRemaining,
  fromDateTimeLocal,
  toDateTimeLocal,
} from '../lib/format';
import { useNow, useQuery } from '../lib/hooks';
import { useStore } from '../lib/store';
import { toast } from '../state/notices';
import { settingsStore, statusStore, subscribePush } from '../state/session';

const ACTION_TONE: Record<RuleAction, Tone> = { allow: 'ok', block: 'danger', ask: 'warn' };

function blankRule(): Rule {
  return {
    id: 0,
    name: '',
    enabled: true,
    action: 'allow',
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
    created_at: 0,
    hits: 0,
    last_hit_at: null,
  };
}

function conditionChips(rule: Rule): Array<{ label: string; value: string }> {
  const chips: Array<{ label: string; value: string }> = [];
  if (rule.app_path) chips.push({ label: '程序', value: rule.app_path });
  if (rule.publisher) chips.push({ label: '发布者', value: rule.publisher });
  if (rule.sha256) chips.push({ label: 'SHA-256', value: `${rule.sha256.slice(0, 12)}…` });
  if (rule.direction) chips.push({ label: '方向', value: DIRECTION_LABEL[rule.direction] });
  if (rule.protocol) chips.push({ label: '协议', value: PROTOCOL_LABEL[rule.protocol] });
  if (rule.remote_host) chips.push({ label: '域名', value: rule.remote_host });
  if (rule.remote_ip) chips.push({ label: 'IP', value: rule.remote_ip });
  if (rule.remote_ports) chips.push({ label: '端口', value: rule.remote_ports });
  return chips;
}

// ---------------------------------------------------------------------------
// 编辑器
// ---------------------------------------------------------------------------

const PORTS_PATTERN = /^\d{1,5}(-\d{1,5})?(\s*,\s*\d{1,5}(-\d{1,5})?)*$/;
const IP_PATTERN = /^(\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?|[0-9a-fA-F:]*:[0-9a-fA-F:.]*(\/\d{1,3})?)$/;

type Errors = Partial<Record<'remote_ports' | 'remote_ip' | 'sha256' | 'expires_at' | 'priority', string>>;

function validate(rule: Rule, expiryMode: 'never' | 'until'): Errors {
  const errors: Errors = {};
  if (rule.remote_ports) {
    if (!PORTS_PATTERN.test(rule.remote_ports.trim())) {
      errors.remote_ports = '写法不对。例如 443、80,443、8000-8100';
    } else {
      const numbers = rule.remote_ports.split(/[,-]/).map((part) => Number(part.trim()));
      if (numbers.some((port) => port > 65535)) errors.remote_ports = '端口号不能超过 65535';
    }
  }
  if (rule.remote_ip && !IP_PATTERN.test(rule.remote_ip.trim())) {
    errors.remote_ip = '应当是一个 IP 地址或者 CIDR，例如 10.0.0.0/8、2001:db8::/32';
  }
  if (rule.sha256 && !/^[0-9a-fA-F]{64}$/.test(rule.sha256.trim())) {
    errors.sha256 = 'SHA-256 是 64 位十六进制字符';
  }
  if (expiryMode === 'until') {
    if (rule.expires_at === null) errors.expires_at = '请选择过期时间';
    else if (rule.expires_at <= Date.now()) errors.expires_at = '过期时间已经过去了';
  }
  if (!Number.isInteger(rule.priority)) errors.priority = '优先级必须是整数';
  return errors;
}

function RuleEditor({ initial, onClose, onSaved }: { initial: Rule; onClose: () => void; onSaved: (rule: Rule) => void }) {
  const [rule, setRule] = useState(initial);
  const loopback = useStore(settingsStore, (settings) => settings?.report_loopback);
  const [expiryMode, setExpiryMode] = useState<'never' | 'until'>(initial.expires_at === null ? 'never' : 'until');
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [showErrors, setShowErrors] = useState(false);

  const isNew = rule.id === 0;
  const locked = rule.builtin;
  const errors = validate(rule, expiryMode);
  const visible = showErrors ? errors : {};
  const noConditions = conditionChips(rule).length === 0;

  const patch = (fields: Partial<Rule>) => setRule((current) => ({ ...current, ...fields }));
  const text = (key: 'app_path' | 'publisher' | 'sha256' | 'remote_host' | 'remote_ip' | 'remote_ports') => ({
    value: rule[key] ?? '',
    disabled: locked,
    onChange: (event: ChangeEvent<HTMLInputElement>) => patch({ [key]: event.target.value === '' ? null : event.target.value }),
  });

  const save = async () => {
    setShowErrors(true);
    if (Object.keys(errors).length > 0) return;
    if (rule.from_prompt && !reliableIdentity(rule.app_path ?? '')) {
      setFailure('询问生成的规则需要完整程序路径。如需全局规则，请单独新建。');
      return;
    }
    setSaving(true);
    setFailure(null);
    const trimmed = (value: string | null) => (value && value.trim() ? value.trim() : null);
    try {
      const saved = await api.saveRule({
        ...rule,
        name: rule.name.trim(),
        app_path: trimmed(rule.app_path),
        publisher: trimmed(rule.publisher),
        sha256: trimmed(rule.sha256)?.toLowerCase() ?? null,
        remote_host: trimmed(rule.remote_host),
        remote_ip: trimmed(rule.remote_ip),
        remote_ports: trimmed(rule.remote_ports)?.replace(/\s+/g, '') ?? null,
        expires_at: expiryMode === 'until' ? rule.expires_at : null,
      });
      onSaved(saved);
      onClose();
    } catch (error) {
      setFailure(errorMessage(error));
      setSaving(false);
    }
  };

  return (
    <Modal
      title={isNew ? '新建规则' : locked ? `内置规则 #${rule.id}` : `编辑规则 #${rule.id}`}
      onClose={onClose}
      dismissible={!saving}
      width={760}
      footer={
        <>
          {failure && <span className="inline-error modal-foot-error">{failure}</span>}
          <button className="btn" disabled={saving} onClick={onClose}>
            取消
          </button>
          <button className="btn btn-primary" disabled={saving} onClick={() => void save()}>
            {saving && <Spinner size={14} />}
            {isNew ? '创建规则' : '保存'}
          </button>
        </>
      }
    >
      {locked && <div className="callout callout-info">这是一条内置规则：不能修改或删除，只能启用或停用。</div>}

      <div className="form-grid">
        <Field label="名称" wide>
          <input className="input" value={rule.name} disabled={locked} placeholder="例如：允许 Chrome 访问 GitHub" onChange={(event) => patch({ name: event.target.value })} autoFocus={isNew} />
        </Field>
        <Field
          label="动作"
          hint={
            rule.action === 'ask'
              ? '“询问”表示匹配的连接总是弹出询问，用来给更宽的放行或阻止规则开例外。'
              : rule.action === 'block'
                ? '匹配的连接直接拒绝，不询问。'
                : '匹配的连接直接放行，不询问。'
          }
        >
          <Segmented<RuleAction>
            disabled={locked}
            options={[
              { value: 'allow', label: '放行' },
              { value: 'block', label: '阻止' },
              { value: 'ask', label: '询问' },
            ]}
            value={rule.action}
            onChange={(action) => patch({ action })}
          />
        </Field>
        <Field label="优先级" error={visible.priority} hint="数字大的先匹配。相同时条件更具体的优先；还相同时阻止优先于放行。">
          <input
            className="input input-narrow"
            type="number"
            step={1}
            disabled={locked}
            value={Number.isFinite(rule.priority) ? rule.priority : ''}
            onChange={(event) => patch({ priority: event.target.value === '' ? Number.NaN : Number(event.target.value) })}
          />
        </Field>
        <Field label="启用" hint="停用的规则保留在列表里，但不参与匹配。">
          <Switch checked={rule.enabled} onChange={(enabled) => patch({ enabled })} label="启用这条规则" />
        </Field>
      </div>

      <h3 className="form-section">匹配条件</h3>
      <p className="form-note">每个条件都可以留空，留空表示不限；填了多个条件时，必须同时满足才算匹配。</p>
      {loopback === false && rule.action === 'ask' && (
        <div className="callout callout-warn">回环连接当前不执行询问规则。如需询问本机连接，请在设置中打开“记录本机回环连接”。</div>
      )}
      {noConditions && !locked && (
        <div className="callout callout-warn">现在没有填任何条件，这条规则会匹配所有连接。</div>
      )}
      {!noConditions && !locked && !rule.app_path?.trim() && !rule.publisher?.trim() && !rule.sha256?.trim() && (
        <div className="callout callout-warn">当前条件适用于所有程序，请核对规则范围。</div>
      )}
      <div className="form-grid">
        <Field label="程序路径" wide hint="不区分大小写，* 匹配任意一段字符。例如 C:\Program Files\Google\*\chrome.exe、*\git.exe">
          <input className="input mono" placeholder="C:\Program Files\…\app.exe" {...text('app_path')} />
        </Field>
        <Field label="发布者（签名者）" hint="只匹配数字签名有效的程序；没有签名或者签名校验失败的程序不会匹配。">
          <input className="input" placeholder="例如 Microsoft Corporation" {...text('publisher')} />
        </Field>
        <Field label="文件 SHA-256" error={visible.sha256} hint="64 位十六进制。程序更新之后哈希会变，规则随之失效。">
          <input className="input mono" placeholder="可留空" {...text('sha256')} />
        </Field>
        <Field label="方向">
          <select className="select" disabled={locked} value={rule.direction ?? ''} onChange={(event) => patch({ direction: (event.target.value || null) as Direction | null })}>
            <option value="">不限</option>
            <option value="outbound">出站</option>
            <option value="inbound">入站</option>
          </select>
        </Field>
        <Field label="协议">
          <select className="select" disabled={locked} value={rule.protocol ?? ''} onChange={(event) => patch({ protocol: (event.target.value || null) as Protocol | null })}>
            <option value="">不限</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
            <option value="other">其他</option>
          </select>
        </Field>
        <Field label="远端域名" hint="不区分大小写。*.example.com 匹配所有子域名，但不包含 example.com 本身。">
          <input className="input mono" placeholder="example.com 或 *.example.com" {...text('remote_host')} />
        </Field>
        <Field label="远端 IP 或网段" error={visible.remote_ip} hint="单个 IP，或者 CIDR，例如 10.0.0.0/8、2001:db8::/32。">
          <input className="input mono" placeholder="可留空" {...text('remote_ip')} />
        </Field>
        <Field label="远端端口" error={visible.remote_ports} hint="单个端口、逗号分隔的多个端口、或者范围：443、80,443、8000-8100。">
          <input className="input mono" placeholder="可留空" {...text('remote_ports')} />
        </Field>
      </div>

      <h3 className="form-section">有效期</h3>
      <div className="form-grid">
        <Field label="过期时间" error={visible.expires_at} hint={expiryMode === 'never' ? '规则一直有效，直到你删除或停用它。' : '到时间之后规则自动失效。'}>
          <div className="row-gap">
            <Segmented
              disabled={locked}
              options={[
                { value: 'never', label: '永久' },
                { value: 'until', label: '到指定时间' },
              ]}
              value={expiryMode}
              onChange={(mode) => {
                setExpiryMode(mode);
                if (mode === 'until' && rule.expires_at === null) patch({ expires_at: Date.now() + 3_600_000 });
              }}
            />
            {expiryMode === 'until' && (
              <input
                className="input"
                type="datetime-local"
                disabled={locked}
                value={rule.expires_at === null ? '' : toDateTimeLocal(rule.expires_at)}
                onChange={(event) => patch({ expires_at: fromDateTimeLocal(event.target.value) })}
              />
            )}
          </div>
        </Field>
        <Field label="仅本次服务运行" hint="勾选后规则不写入磁盘，服务重启后就没有了。">
          <Switch checked={rule.session_only} disabled={locked} onChange={(session_only) => patch({ session_only })} label="仅本次服务运行期间有效" />
        </Field>
      </div>

      {!isNew && (
        <div className="form-meta">
          创建于 {formatDateTime(rule.created_at)} · 命中 {formatCount(rule.hits)} 次
          {rule.last_hit_at !== null && ` · 最近一次命中 ${formatDateTime(rule.last_hit_at)}`}
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// 列表
// ---------------------------------------------------------------------------

type ActionFilter = 'all' | RuleAction;

export function RulesPage() {
  const revision = useStore(statusStore, (status) => status?.rules_revision);
  const query = useQuery(() => api.listRules(), [revision]);
  const [rules, setRules] = useState<Rule[]>([]);
  const [text, setText] = useState('');
  const [actionFilter, setActionFilter] = useState<ActionFilter>('all');
  const [editing, setEditing] = useState<Rule | null>(null);
  const [deleting, setDeleting] = useState<Rule | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const now = useNow(10_000);
  const mode = useStore(statusStore, (status) => status?.mode ?? null);

  const location = useLocation();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const highlightId = Number(params.get('rule')) || null;

  useEffect(() => {
    if (query.data) setRules(query.data);
  }, [query.data]);

  // 旧服务没有规则版本推送，在询问有结果之后重新读取。
  const reload = query.reload;
  useEffect(
    () =>
      subscribePush((push) => {
        if (push.event === 'prompt_resolved' && revision === undefined) reload();
      }),
    [reload, revision],
  );

  // 从实时连接的详情里点“为这个程序新建规则”过来。
  useEffect(() => {
    const fromFlow = (location.state as { fromFlow?: FlowInfo } | null)?.fromFlow;
    if (!fromFlow) return;
    if (!reliableIdentity(fromFlow.app.path)) {
      toast('warn', '程序路径不完整，无法从这条连接创建程序规则。');
      void navigate(location.pathname + location.search, { replace: true, state: null });
      return;
    }
    setEditing({
      ...blankRule(),
      name: `${fromFlow.app.name} → ${fromFlow.remote_host ?? fromFlow.remote_ip}`,
      app_path: fromFlow.app.path,
      direction: fromFlow.direction,
      remote_host: fromFlow.remote_host,
      remote_ip: fromFlow.remote_host ? null : fromFlow.remote_ip,
    });
    void navigate(location.pathname + location.search, { replace: true, state: null });
  }, [location, navigate]);

  const rows = useMemo(() => {
    const words = text.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return rules
      .filter((rule) => actionFilter === 'all' || rule.action === actionFilter)
      .filter((rule) => {
        if (words.length === 0) return true;
        const haystack = [rule.name, rule.app_path, rule.publisher, rule.remote_host, rule.remote_ip, rule.remote_ports, rule.sha256, `#${rule.id}`]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        return words.every((word) => haystack.includes(word));
      })
      .sort((a, b) => b.priority - a.priority || a.id - b.id);
  }, [rules, text, actionFilter]);

  const upsert = (saved: Rule) =>
    setRules((current) => (current.some((rule) => rule.id === saved.id) ? current.map((rule) => (rule.id === saved.id ? saved : rule)) : [...current, saved]));

  const toggle = async (rule: Rule, enabled: boolean) => {
    setBusyId(rule.id);
    try {
      upsert(await api.saveRule({ ...rule, enabled }));
    } catch (error) {
      toast('error', `${enabled ? '启用' : '停用'}规则失败：${errorMessage(error)}`);
    } finally {
      setBusyId(null);
    }
  };

  const columns = useMemo<Column<Rule>[]>(
    () => [
      {
        key: 'enabled',
        header: '启用',
        width: '60px',
        render: (rule) => (
          <span onClick={(event) => event.stopPropagation()}>
            <Switch checked={rule.enabled} disabled={busyId === rule.id} onChange={(enabled) => void toggle(rule, enabled)} label={`启用规则 ${rule.name}`} />
          </span>
        ),
      },
      {
        key: 'name',
        header: '名称',
        width: 'minmax(190px, 1.3fr)',
        render: (rule) => (
          <span className="rule-name" title={rule.name}>
            <span className="rule-name-text">{rule.name || <span className="muted">（未命名）</span>}</span>
            {rule.builtin && <Badge tone="accent">内置</Badge>}
            {rule.from_prompt && <Badge>询问</Badge>}
            {!rule.builtin && !rule.app_path && !rule.publisher && !rule.sha256 && (
              <Badge tone="warn" title="没有限定程序身份，请核对这条规则的范围">所有程序</Badge>
            )}
            {rule.session_only && <Badge title="只在本次服务运行期间有效">会话</Badge>}
          </span>
        ),
      },
      {
        key: 'action',
        header: '动作',
        width: '76px',
        render: (rule) => (
          <Badge tone={ACTION_TONE[rule.action]}>
            <span className="dot" />
            {RULE_ACTION_LABEL[rule.action]}
          </Badge>
        ),
      },
      { key: 'priority', header: '优先级', width: '70px', align: 'right', render: (rule) => <span className="mono">{rule.priority}</span> },
      {
        key: 'conditions',
        header: '匹配条件',
        width: 'minmax(260px, 2.6fr)',
        render: (rule) => {
          const chips = conditionChips(rule);
          if (chips.length === 0) return <span className="muted">所有连接</span>;
          return (
            <span className="cond-chips" title={chips.map((chip) => `${chip.label}：${chip.value}`).join('\n')}>
              {chips.map((chip) => (
                <span key={chip.label} className="cond-chip">
                  <span className="cond-chip-label">{chip.label}</span>
                  <span className="cond-chip-value">{chip.value}</span>
                </span>
              ))}
            </span>
          );
        },
      },
      {
        key: 'expires',
        header: '有效期',
        width: '110px',
        render: (rule) =>
          rule.expires_at === null ? (
            <span className="muted">{rule.session_only ? '到服务重启' : '永久'}</span>
          ) : rule.expires_at <= now ? (
            <span className="text-danger">已过期</span>
          ) : (
            <span className="text-warn" title={formatDateTime(rule.expires_at)}>
              还剩 {formatRemaining(rule.expires_at - now)}
            </span>
          ),
      },
      { key: 'hits', header: '命中', width: '72px', align: 'right', render: (rule) => formatCount(rule.hits) },
      {
        key: 'last',
        header: '最近命中',
        width: '96px',
        render: (rule) => (rule.last_hit_at === null ? <span className="muted">从未</span> : <span title={formatDateTime(rule.last_hit_at)}>{formatRelative(rule.last_hit_at, now)}</span>),
      },
      {
        key: 'ops',
        header: '',
        width: '76px',
        align: 'right',
        render: (rule) => (
          <span className="row-ops" onClick={(event) => event.stopPropagation()}>
            <button className="icon-btn" title={rule.builtin ? '查看' : '编辑'} aria-label="编辑" onClick={() => setEditing(rule)}>
              <Pencil size={14} />
            </button>
            <button
              className="icon-btn icon-btn-danger"
              title={rule.builtin ? '内置规则不能删除，只能停用' : '删除'}
              aria-label="删除"
              disabled={rule.builtin}
              onClick={() => setDeleting(rule)}
            >
              <Trash2 size={14} />
            </button>
          </span>
        ),
      },
    ],
    // toggle 用到的只有 busyId 和 setState。
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [busyId, now],
  );

  return (
    <div className="page-body">
      <div className="page-main">
        <div className="toolbar">
          <div className="search">
            <Search size={15} />
            <input className="input" placeholder="搜索规则：名称、程序、发布者、域名、IP、端口" value={text} onChange={(event) => setText(event.target.value)} aria-label="搜索规则" />
            {text && (
              <button className="icon-btn" aria-label="清空搜索" onClick={() => setText('')}>
                <X size={14} />
              </button>
            )}
          </div>
          <Segmented<ActionFilter>
            options={[
              { value: 'all', label: '全部' },
              { value: 'allow', label: '放行' },
              { value: 'block', label: '阻止' },
              { value: 'ask', label: '询问' },
            ]}
            value={actionFilter}
            onChange={setActionFilter}
          />
          <div className="toolbar-spacer" />
          <span className="toolbar-count">
            {rows.length === rules.length ? `${rules.length} 条规则` : `${rows.length} / ${rules.length} 条规则`}
          </span>
          <button className="btn" onClick={query.reload} disabled={query.loading} title="重新读取规则（命中次数不会自动刷新）">
            <RefreshCw size={14} className={query.loading ? 'spin' : undefined} />
            刷新
          </button>
          <button className="btn btn-primary" onClick={() => setEditing(blankRule())}>
            <Plus size={14} />
            新建规则
          </button>
        </div>

        <div className={cx('strip', mode === 'monitor' ? 'strip-warn' : 'strip-info')}>
          {mode === 'monitor' && <b>当前是监控模式，不干预任何连接，规则不会起作用。</b>}
          匹配顺序：优先级数字大的先匹配；优先级相同时条件更具体的优先；还相同时阻止优先于放行。没有规则匹配的连接，在阻止模式下会询问你。
        </div>

        <div className="table-card">
          {query.error && rules.length === 0 ? (
            <ErrorState error={query.error} onRetry={query.reload} title="读取规则失败" />
          ) : (
            <VirtualTable
              rows={rows}
              columns={columns}
              rowKey={(rule) => rule.id}
              rowHeight={34}
              selectedKey={highlightId}
              onRowClick={(rule) => setEditing(rule)}
              rowClass={(rule) => (rule.enabled ? undefined : 'row-disabled')}
              minWidth={1010}
              empty={
                query.loading ? (
                  <EmptyState icon={<Spinner size={24} />} title="正在读取规则…" />
                ) : rules.length === 0 ? (
                  <EmptyState title="还没有规则">
                    在阻止模式下回答询问时选择“记住这个决定”，或者点右上角的“新建规则”。
                  </EmptyState>
                ) : (
                  <EmptyState title="没有符合条件的规则" />
                )
              }
            />
          )}
        </div>
      </div>

      {editing && (
        <RuleEditor
          key={editing.id}
          initial={editing}
          onClose={() => {
            setEditing(null);
            if (params.has('rule')) setParams({}, { replace: true });
          }}
          onSaved={(saved) => {
            upsert(saved);
            toast('success', editing.id === 0 ? `已创建规则 #${saved.id}` : `已保存规则 #${saved.id}`);
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title="删除规则"
          confirmLabel="删除"
          tone="danger"
          onClose={() => setDeleting(null)}
          onConfirm={async () => {
            await api.deleteRule(deleting.id);
            setRules((current) => current.filter((rule) => rule.id !== deleting.id));
            toast('success', `已删除规则 #${deleting.id}`);
          }}
        >
          <p>
            删除规则 <b>{deleting.name || `#${deleting.id}`}</b>？
          </p>
          <p className="muted">删除之后，原本由它决定的连接会落到其他规则上；没有规则匹配时，阻止模式下会重新询问。</p>
        </ConfirmDialog>
      )}
    </div>
  );
}
