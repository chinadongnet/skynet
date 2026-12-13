import { ShieldCheck, ShieldQuestionMark } from 'lucide-react';

import { DirectionMark, SignatureMark, publisherText } from '../components/flowbits';
import { Countdown, promptTarget } from '../components/PromptOverlay';
import { Badge, EmptyState } from '../components/ui';
import { OUTCOME_LABEL, formatClock, protocolText } from '../lib/format';
import { useStore } from '../lib/store';
import { promptStore, setPromptsCollapsed, type PromptLogEntry } from '../state/prompts';
import { connectionStore, settingsStore, statusStore } from '../state/session';

function outcomeText(entry: PromptLogEntry): string {
  if (entry.reason === 'unknown') return '未收到确认，实际结果未知';
  return OUTCOME_LABEL[entry.reason];
}

export function PromptsPage() {
  const queue = useStore(promptStore, (state) => state.queue);
  const log = useStore(promptStore, (state) => state.log);
  const connected = useStore(connectionStore, (state) => state.connected);
  const status = useStore(statusStore);
  const settings = useStore(settingsStore);

  const blockMode = status?.mode === 'block';

  return (
    <div className="page-body page-scroll">
      <div className="page-narrow">
        <section className="card">
          <header className="card-head">
            <h2>等待决定</h2>
            {queue.length > 0 && <Badge tone="warn">{queue.length} 个</Badge>}
          </header>
          {!connected ? (
            <EmptyState title="服务未连接">连上服务之后，阻止模式下等待决定的连接会出现在这里。</EmptyState>
          ) : queue.length === 0 ? (
            blockMode ? (
              <EmptyState icon={<ShieldCheck size={28} />} title="没有等待决定的连接">
                阻止模式已生效。没有规则的程序联网时，会在任何页面上弹出询问
                {settings ? `，${settings.pend_timeout_secs} 秒内没有回答按拒绝处理` : ''}。
              </EmptyState>
            ) : (
              <EmptyState icon={<ShieldQuestionMark size={28} />} title="现在不会有询问">
                {status && status.backend !== 'driver'
                  ? '服务没有使用内核驱动，无法拦截连接，所以不会产生询问。'
                  : settings?.mode === 'block'
                    ? '设置里选的是阻止模式，但它现在没有生效（驱动未连接），所以不会产生询问。'
                    : '当前是监控模式：只记录连接，不拦截也不询问。在右上角切换到阻止模式之后，没有规则的连接会先挂起并询问你。'}
              </EmptyState>
            )
          ) : (
            <ul className="prompt-list">
              {queue.map((info) => (
                <li key={info.prompt_id} className="prompt-list-item">
                  <SignatureMark state={info.app.signature} size={18} />
                  <div className="prompt-list-main">
                    <div className="prompt-list-title">
                      <b>{info.app.name}</b>
                      <span className="muted">{publisherText(info.app)}</span>
                    </div>
                    <div className="prompt-list-sub">
                      <DirectionMark direction={info.direction} />
                      <span className="mono">{promptTarget(info)}</span>
                      <span className="muted">{protocolText(info.protocol, info.protocol_number)}</span>
                    </div>
                  </div>
                  <Countdown info={info} compact />
                  <button className="btn btn-primary" onClick={() => setPromptsCollapsed(false)}>
                    处理
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="card">
          <header className="card-head">
            <h2>最近的结果</h2>
            <span className="muted">只包含界面这次打开以来的询问；生成的规则在“规则”页，连接本身在“历史与统计”页</span>
          </header>
          {log.length === 0 ? (
            <EmptyState title="还没有处理过询问" />
          ) : (
            <table className="simple-table">
              <thead>
                <tr>
                  <th style={{ width: 84 }}>时间</th>
                  <th style={{ width: 92 }}>结果</th>
                  <th>程序</th>
                  <th>目的地</th>
                  <th>原因</th>
                </tr>
              </thead>
              <tbody>
                {log.map((entry) => (
                  <tr key={`${entry.info.prompt_id}-${entry.at}`}>
                    <td className="mono">{formatClock(entry.at)}</td>
                    <td>
                      {entry.reason === 'unknown' || entry.reason === 'mixed' ? (
                        <Badge tone="warn">{entry.reason === 'unknown' ? '未知' : '结果不一'}</Badge>
                      ) : <Badge tone={entry.allowed ? 'ok' : 'danger'}>
                        <span className="dot" />
                        {entry.allowed ? '已放行' : '已拒绝'}
                      </Badge>}
                      {entry.intent !== undefined && <small> 选择{entry.intent ? '放行' : '拒绝'}</small>}
                    </td>
                    <td title={entry.info.app.path}>
                      <span className="app-cell">
                        <SignatureMark state={entry.info.app.signature} />
                        <span className="app-name">{entry.info.app.name}</span>
                      </span>
                    </td>
                    <td className="mono">{promptTarget(entry.info)}</td>
                    <td className="muted">{outcomeText(entry)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>
    </div>
  );
}
