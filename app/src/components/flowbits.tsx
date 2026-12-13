import { reliableIdentity } from '../lib/remember';
import {
  ArrowDownLeft,
  ArrowUpRight,
  CircleQuestionMark,
  LockKeyholeOpen,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';

import type { AppInfo, Direction, FlowAction, FlowInfo, SignatureState } from '../api/types';
import {
  ACTION_LABEL,
  DIRECTION_LABEL,
  SIGNATURE_LABEL,
  formatBytes,
  formatCount,
  formatDateTime,
  formatDuration,
  formatEndpoint,
  protocolText,
} from '../lib/format';
import { Badge, CopyButton, KV, type Tone } from './ui';

export const ACTION_TONE: Record<FlowAction, Tone> = {
  observed: 'info',
  allowed: 'ok',
  blocked: 'danger',
  pending: 'warn',
};

export function ActionBadge({ action }: { action: FlowAction }) {
  return (
    <Badge tone={ACTION_TONE[action]}>
      <span className="dot" />
      {ACTION_LABEL[action]}
    </Badge>
  );
}

const SIGNATURE_TONE: Record<SignatureState, string> = {
  valid: 'sig-valid',
  unsigned: 'sig-unsigned',
  invalid: 'sig-invalid',
  unknown: 'sig-unknown',
};

export function SignatureMark({ state, size = 14 }: { state: SignatureState; size?: number }) {
  const Icon =
    state === 'valid' ? ShieldCheck : state === 'invalid' ? ShieldAlert : state === 'unsigned' ? ShieldOff : CircleQuestionMark;
  return (
    <span className={`sig ${SIGNATURE_TONE[state]}`} title={SIGNATURE_LABEL[state]}>
      <Icon size={size} aria-label={SIGNATURE_LABEL[state]} />
    </span>
  );
}

/** 签名状态的文字说明：有效时是发布者，否则是状态本身。 */
export function publisherText(app: AppInfo): string {
  if (app.signature === 'valid') return app.publisher ?? '签名有效（发布者未知）';
  return SIGNATURE_LABEL[app.signature];
}

/** 表格里的“程序”单元格：签名标记、文件名、发布者或签名状态。 */
export function AppCell({ app }: { app: AppInfo }) {
  return (
    <span className="app-cell" title={app.path}>
      <SignatureMark state={app.signature} />
      <span className="app-name">{app.name}</span>
      {app.services.length > 0 && <span className="app-services">{app.services.join(', ')}</span>}
      <span className={`app-publisher ${app.signature === 'invalid' ? 'text-danger' : ''}`}>{publisherText(app)}</span>
    </span>
  );
}

export function DirectionMark({ direction }: { direction: Direction }) {
  return (
    <span className={`dir dir-${direction}`} title={DIRECTION_LABEL[direction]}>
      {direction === 'outbound' ? <ArrowUpRight size={14} /> : <ArrowDownLeft size={14} />}
      {DIRECTION_LABEL[direction]}
    </span>
  );
}

/** 表格里的“远端”单元格：有域名时域名在前、IP 在后。 */
export function RemoteCell({ host, ip, port }: { host: string | null; ip: string; port: number }) {
  if (host) {
    return (
      <span className="remote-cell" title={`${host}\n${formatEndpoint(ip, port)}`}>
        <span className="remote-host">{host}</span>
        {port > 0 && <span className="remote-port">:{port}</span>}
        <span className="remote-ip mono">{ip}</span>
      </span>
    );
  }
  return (
    <span className="remote-cell mono" title={formatEndpoint(ip, port)}>
      {formatEndpoint(ip, port)}
    </span>
  );
}

export function DecryptedMark() {
  return (
    <span className="decrypted" title="这条连接经过了解密代理，明文内容在“明文流量”里">
      <LockKeyholeOpen size={14} />
    </span>
  );
}

export function Section({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="detail-section">
      <header>
        <h3>{title}</h3>
        {aside}
      </header>
      {children}
    </section>
  );
}

/** 程序的完整信息，实时连接、历史记录和询问里共用。 */
export function AppDetails({ app, pid }: { app: AppInfo; pid?: number }) {
  return (
    <>
      <KV label="路径" mono>
        <span className="break">{app.path}</span>
        <CopyButton text={app.path} label="复制路径" />
      </KV>
      <KV label="签名">
        <span className="sig-line">
          <SignatureMark state={app.signature} />
          <span className={app.signature === 'invalid' ? 'text-danger' : app.signature === 'unsigned' ? 'text-warn' : ''}>
            {SIGNATURE_LABEL[app.signature]}
          </span>
        </span>
      </KV>
      <KV label="发布者">{app.publisher ?? <span className="muted">—</span>}</KV>
      {pid !== undefined && (
        <KV label="进程号" mono>
          {pid}
        </KV>
      )}
      {app.services.length > 0 && (
        <KV label="承载的服务">
          <span className="chips">
            {app.services.map((service) => (
              <span key={service} className="chip">
                {service}
              </span>
            ))}
          </span>
        </KV>
      )}
      <KV label="SHA-256" mono>
        {app.sha256 ? (
          <>
            <span className="break">{app.sha256}</span>
            <CopyButton text={app.sha256} label="复制 SHA-256" />
          </>
        ) : (
          <span className="muted">尚未计算</span>
        )}
      </KV>
    </>
  );
}

/** 一条流的全部字段。 */
export function FlowDetails({ flow, now }: { flow: FlowInfo; now?: number }) {
  const end = flow.ended_at ?? now ?? Date.now();
  const httpLink = `/http?host=${encodeURIComponent(flow.remote_host ?? '')}&app=${encodeURIComponent(flow.app.name)}`;
  return (
    <div className="detail">
      <div className="detail-summary">
        <ActionBadge action={flow.action} />
        <Badge tone={flow.state === 'active' ? 'accent' : 'neutral'}>{flow.state === 'active' ? '活动中' : flow.state === 'interrupted' ? '跟踪中断，结束时间为最后观测' : '已结束'}</Badge>
        {flow.decrypted && (
          <Badge tone="accent">
            <LockKeyholeOpen size={12} />
            已解密
          </Badge>
        )}
        <span className="muted mono">#{flow.id}</span>
      </div>

      <Section title="程序">
        <AppDetails app={flow.app} pid={flow.pid} />
      </Section>

      <Section title="连接">
        <KV label="方向">
          <DirectionMark direction={flow.direction} />
        </KV>
        <KV label="协议">
          {protocolText(flow.protocol, flow.protocol_number)}
          <span className="muted">（协议号 {flow.protocol_number}）</span>
        </KV>
        <KV label="远端域名">{flow.remote_host ?? <span className="muted">未知</span>}</KV>
        <KV label="远端地址" mono>
          {formatEndpoint(flow.remote_ip, flow.remote_port)}
          <CopyButton text={flow.remote_ip} label="复制 IP" />
        </KV>
        <KV label="本地地址" mono>
          {formatEndpoint(flow.local_ip, flow.local_port)}
        </KV>
      </Section>

      <Section title="流量">
        <KV label="上行">
          {formatBytes(flow.bytes_out)}
          <span className="muted">（{formatCount(flow.packets_out)} 个包）</span>
        </KV>
        <KV label="下行">
          {formatBytes(flow.bytes_in)}
          <span className="muted">（{formatCount(flow.packets_in)} 个包）</span>
        </KV>
        <KV label="开始">{formatDateTime(flow.started_at)}</KV>
        <KV label="结束">{flow.ended_at ? formatDateTime(flow.ended_at) : <span className="muted">尚未结束</span>}</KV>
        <KV label="持续">{formatDuration(end - flow.started_at)}</KV>
      </Section>

      <Section title="处理">
        <KV label="结果">{ACTION_LABEL[flow.action]}</KV>
        <KV label="规则">
          {flow.rule_id !== null ? (
            <Link to={`/rules?rule=${flow.rule_id}`}>规则 #{flow.rule_id}</Link>
          ) : (
            <span className="muted">没有规则参与</span>
          )}
        </KV>
        <KV label="解密">
          {flow.decrypted ? (
            <span>
              已解密
              {flow.remote_host && (
                <>
                  ，<Link to={httpLink}>查看这个域名的明文记录</Link>
                </>
              )}
            </span>
          ) : (
            <span className="muted">未解密</span>
          )}
        </KV>
      </Section>

      <div className="detail-actions">
        {reliableIdentity(flow.app.path) ? (
          <Link className="btn" to="/rules" state={{ fromFlow: flow }}>为这个程序新建规则</Link>
        ) : <span className="muted">无法确认程序路径，不能从此连接创建规则。</span>}
        <Link className="btn" to={`/history?app=${encodeURIComponent(flow.app.path)}`}>
          这个程序的历史记录
        </Link>
      </div>
    </div>
  );
}
