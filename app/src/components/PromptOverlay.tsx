import { reliableIdentity } from '../lib/remember';
import { Ban, Check, CornerDownRight, Minimize2, ShieldQuestionMark, TriangleAlert } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

import type { PromptInfo, RememberDuration, RememberScope } from '../api/types';
import { DIRECTION_LABEL, DURATION_LABEL, formatEndpoint, protocolText } from '../lib/format';
import { useNow } from '../lib/hooks';
import { useStore } from '../lib/store';
import { answerPrompt, promptStore, setPromptsCollapsed } from '../state/prompts';
import { AppDetails, DirectionMark, Section, SignatureMark, publisherText } from './flowbits';
import { KV, Segmented, Spinner, cx, trapFocus, type SegmentOption } from './ui';

/** 新的询问出现之后，按钮过这么久才能点：防止正在点别处的那一下、或者连点的第二下落到它上面。 */
const ARM_DELAY_MS = 450;

const DURATION_OPTIONS: SegmentOption<RememberDuration>[] = (
  ['once', 'minutes15', 'hour1', 'session', 'forever'] as const
).map((value) => ({ value, label: DURATION_LABEL[value] }));

/**
 * 记住用户上一次选的“记住多久”，下一个询问沿用。
 * 范围不沿用，每次都从最窄的开始：给另一个程序放开“所有连接”应当是有意的选择。
 */
let lastDuration: RememberDuration = 'once';

export function promptTarget(info: PromptInfo): string {
  const where = info.remote_host ?? info.remote_ip;
  if (!info.remote_port) return where;
  return info.remote_host ? `${where}:${info.remote_port}` : formatEndpoint(info.remote_ip, info.remote_port);
}

function scopeOptions(info: PromptInfo): Array<{ value: RememberScope; title: string; detail: string }> {
  const where = info.remote_host ?? info.remote_ip;
  const protocol = protocolText(info.protocol, info.protocol_number);
  return [
    {
      value: 'destination',
      title: '这个目的地的这个端口',
      detail: info.remote_port ? `${where} 的 ${protocol} ${info.remote_port} 端口` : `${where}（${protocol}）`,
    },
    { value: 'host', title: '这个目的地的任意端口', detail: `${where} 的所有端口` },
    { value: 'app', title: '这个程序的所有连接', detail: `${info.app.name} 的全部${DIRECTION_LABEL[info.direction]}连接` },
  ];
}

export function Countdown({ info, compact }: { info: PromptInfo; compact?: boolean }) {
  const now = useNow(200);
  const total = Math.max(1, info.expires_at - info.created_at);
  const remaining = info.expires_at - now;
  const seconds = Math.max(0, Math.ceil(remaining / 1000));
  const urgent = remaining < 10_000;
  if (info.awaiting_driver) return <span className="countdown-compact">等待驱动确认</span>;
  if (compact) {
    return <span className={cx('countdown-compact', urgent && 'countdown-urgent')}>{remaining > 0 ? `${seconds} 秒` : '待确认'}</span>;
  }
  return (
    <div className={cx('countdown', urgent && 'countdown-urgent')}>
      <div className="countdown-track">
        <div className="countdown-fill" style={{ width: `${Math.max(0, Math.min(1, remaining / total)) * 100}%` }} />
      </div>
      <div className="countdown-text" role="timer">
        {remaining > 0 ? (
          <>
            预计还剩 <b>{seconds}</b> 秒，超时通常按<b>拒绝</b>处理
          </>
        ) : (
          '已到预计期限，等待驱动确认…'
        )}
      </div>
    </div>
  );
}

function rememberNote(duration: RememberDuration): string {
  if (duration === 'once') return '只决定这一次连接，不生成规则；下次同样的连接还会再问。';
  const kind = duration === 'forever' ? '永久' : duration === 'session' ? '到服务重启为止有效的' : `${DURATION_LABEL[duration]}后过期的`;
  return `回答后会生成一条${kind}规则，之后符合所选范围的连接不再询问。`;
}

function PromptPanel({ info, armed }: { info: PromptInfo; armed: boolean }) {
  const answering = useStore(promptStore, (state) => state.answering.has(info.prompt_id));
  const error = useStore(promptStore, (state) => state.errors.get(info.prompt_id));
  const canRemember = reliableIdentity(info.app.path);
  const [choice, setDuration] = useState<RememberDuration>(lastDuration);
  const duration = canRemember ? choice : 'once';
  const [scope, setScope] = useState<RememberScope>('destination');

  const answer = (allow: boolean) => {
    if (canRemember) lastDuration = duration;
    void answerPrompt(info, allow, duration, scope);
  };

  const suspicious = info.app.signature === 'invalid' || info.app.signature === 'unsigned';
  const now = useNow(250);
  const disabled = !armed || answering || info.awaiting_driver || now >= info.expires_at;
  const scopes = scopeOptions(info);

  // 三段：上面（倒计时、谁要连哪里）和下面（记住选项、两个按钮）始终可见，
  // 中间的细节在窗口矮的时候自己滚动。
  return (
    <div className="prompt-panel">
      <div className="prompt-panel-top">
        <Countdown info={info} />
        <div className="prompt-headline">
          <div className="prompt-app">
            <SignatureMark state={info.app.signature} size={20} />
            <span className="prompt-app-name">{info.app.name}</span>
            <span className={cx('prompt-app-publisher', info.app.signature === 'invalid' && 'text-danger')}>{publisherText(info.app)}</span>
          </div>
          <div className="prompt-verb">{info.direction === 'outbound' ? '想要连接到' : '收到了来自以下地址的连接'}</div>
          <div className="prompt-target">
            <span className="prompt-target-host">{promptTarget(info)}</span>
            <span className="prompt-target-meta">
              {protocolText(info.protocol, info.protocol_number)} · {DIRECTION_LABEL[info.direction]}
              {info.remote_host && <> · {info.remote_ip}</>}
            </span>
          </div>
        </div>
        {(info.request_count ?? 1) > 1 && (
          <details>
            <summary>本次决定涉及 {info.request_count} 条连接，展开查看前 16 条</summary>
            {info.members?.map((member, i) => (
              <div className="mono" key={i}>PID {member.pid} · 本地端口 {member.local_port} · {member.remote_ip}</div>
            ))}
          </details>
        )}
        {suspicious && (
          <div className={cx('callout', info.app.signature === 'invalid' ? 'callout-danger' : 'callout-warn')}>
            <TriangleAlert size={16} />
            <span>
              {info.app.signature === 'invalid'
                ? '这个程序带有数字签名，但签名校验失败：文件可能被篡改过。'
                : '这个程序没有数字签名，无法确认它的发布者。'}
            </span>
          </div>
        )}
      </div>

      <div className="prompt-panel-scroll">
        <div className="prompt-columns">
          <Section title="程序">
            <AppDetails app={info.app} pid={info.pid} />
            <KV label="父进程链">
              {info.parents.length === 0 ? (
                <span className="muted">没有父进程信息</span>
              ) : (
                <ol className="parent-chain">
                  {info.parents.map((parent, index) => (
                    <li key={`${parent.pid}-${index}`} style={{ paddingLeft: index * 14 }} title={parent.path ?? undefined}>
                      <CornerDownRight size={12} />
                      <span className="parent-name">{parent.name}</span>
                      <span className="muted mono">{parent.pid}</span>
                      {parent.path && <span className="parent-path mono">{parent.path}</span>}
                    </li>
                  ))}
                </ol>
              )}
            </KV>
          </Section>

          <Section title="目的地">
            <KV label="域名">{info.remote_host ?? <span className="muted">未知（没有 DNS 或 SNI 信息）</span>}</KV>
            <KV label="IP 地址" mono>
              {info.remote_ip}
            </KV>
            <KV label="端口" mono>
              {info.remote_port || '—'}
            </KV>
            <KV label="协议">{protocolText(info.protocol, info.protocol_number)}</KV>
            <KV label="方向">
              <DirectionMark direction={info.direction} />
            </KV>
            <KV label="本地地址" mono>
              {formatEndpoint(info.local_ip, info.local_port)}
            </KV>
          </Section>
        </div>
      </div>

      <div className="prompt-panel-bottom">
        <div className="prompt-remember">
          <div className="prompt-remember-row">
            <span className="prompt-remember-label">记住这个决定</span>
            <Segmented options={DURATION_OPTIONS} value={duration} onChange={setDuration} disabled={answering || !canRemember} />
            <span className="prompt-remember-note">{canRemember ? rememberNote(duration) : '无法确认完整的程序路径，只能决定本次连接。'}</span>
          </div>
          {/* “仅本次”时范围选项也留在原处（只是变灰），免得选了时长之后按钮的位置跟着跳。 */}
          <div className={cx('prompt-scopes', duration === 'once' && 'prompt-scopes-off')}>
            {scopes.map((option) => (
              <label key={option.value} className={cx('scope-option', scope === option.value && duration !== 'once' && 'scope-option-on')}>
                <input
                  type="radio"
                  name={`scope-${info.prompt_id}`}
                  checked={scope === option.value}
                  disabled={duration === 'once' || answering}
                  onChange={() => setScope(option.value)}
                />
                <span className="scope-title">{option.title}</span>
                <span className="scope-detail" title={option.detail}>
                  {option.detail}
                </span>
              </label>
            ))}
          </div>
        </div>

        {error && <div className="inline-error">回答没有送达：{error}</div>}

        <div className="prompt-actions">
          <button className="btn btn-xl btn-deny" disabled={disabled} onClick={() => answer(false)}>
            {answering ? <Spinner size={18} /> : <Ban size={18} />}
            拒绝
          </button>
          <button className="btn btn-xl btn-allow" disabled={disabled} onClick={() => answer(true)}>
            {answering ? <Spinner size={18} /> : <Check size={18} />}
            允许
          </button>
        </div>
      </div>
    </div>
  );
}

/**
 * 阻止模式的询问弹层。只要有连接在等待决定，它就盖在整个界面上（包括其他对话框），
 * 不管当前在哪一页。可以收起，收起后顶部仍有醒目的提示条；来了新的询问会自动重新展开。
 */
export function PromptOverlay() {
  const queue = useStore(promptStore, (state) => state.queue);
  const collapsed = useStore(promptStore, (state) => state.collapsed);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [armed, setArmed] = useState(false);
  const shellRef = useRef<HTMLDivElement>(null);

  const current = queue.find((item) => item.prompt_id === selectedId) ?? queue[0];
  const currentId = current?.prompt_id ?? null;
  const visible = current !== undefined && !collapsed;

  useEffect(() => {
    if (!visible) return;
    setArmed(false);
    const timer = setTimeout(() => setArmed(true), ARM_DELAY_MS);
    return () => clearTimeout(timer);
  }, [currentId, current?.revision, visible]);

  // 这个 effect 必须排在下面那个抢焦点的 effect 前面：先记下原来的焦点在哪里，
  // 弹层消失之后还回去（比如还给正在填的对话框）。
  useEffect(() => {
    if (!visible) return;
    const previous = document.activeElement as HTMLElement | null;
    return () => {
      if (previous?.isConnected) previous.focus();
    };
  }, [visible]);

  useEffect(() => {
    // 把键盘焦点从底下的页面拿过来，免得用户正在输入的内容继续落到被遮住的输入框里。
    if (visible) shellRef.current?.focus();
  }, [visible, currentId]);

  if (!visible) return null;
  const position = queue.indexOf(current) + 1;

  return createPortal(
    <div className="prompt-overlay">
      <div
        ref={shellRef}
        className="prompt-shell"
        role="alertdialog"
        aria-modal="true"
        aria-label="有连接在等待你的决定"
        tabIndex={-1}
        onKeyDown={(event) => {
          if (event.key === 'Escape') {
            event.stopPropagation();
            setPromptsCollapsed(true);
          }
          trapFocus(event);
        }}
      >
        <header className="prompt-shell-head">
          <ShieldQuestionMark size={20} />
          <h2>有连接在等待你的决定</h2>
          {queue.length > 1 && (
            <span className="prompt-position">
              第 {position} 个，共 {queue.length} 个
            </span>
          )}
          <button className="btn btn-ghost btn-sm prompt-collapse" onClick={() => setPromptsCollapsed(true)} title="收起弹层，不做决定（Esc）">
            <Minimize2 size={14} />
            稍后处理
          </button>
        </header>
        <div className="prompt-shell-body">
          {/* key：换到另一个询问时重置面板里的选择状态 */}
          <PromptPanel key={current.prompt_id + '-' + (current.revision ?? 0)} info={current} armed={armed} />
          {queue.length > 1 && (
            <aside className="prompt-queue" aria-label="等待中的询问">
              <div className="prompt-queue-title">等待队列</div>
              <ul>
                {queue.map((item) => (
                  <li key={item.prompt_id}>
                    <button
                      className={cx('prompt-queue-item', item.prompt_id === current.prompt_id && 'prompt-queue-item-on')}
                      onClick={() => setSelectedId(item.prompt_id)}
                    >
                      <span className="prompt-queue-app">
                        <SignatureMark state={item.app.signature} />
                        {item.app.name}
                      </span>
                      <span className="prompt-queue-target" title={promptTarget(item)}>
                        {promptTarget(item)}
                      </span>
                      <Countdown info={item} compact />
                    </button>
                  </li>
                ))}
              </ul>
            </aside>
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
}
