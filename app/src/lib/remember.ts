import type { PromptInfo, RememberDuration, RememberScope, Rule } from '../api/types';

/** 与服务端自动规则的身份要求一致。手动全局规则不受此限制。 */
export function reliableIdentity(path: string): boolean {
  if (/^system$/i.test(path)) return true;
  if (path.trim() !== path || /[*?/\0\ufffd]/.test(path)) return false;
  const prefix = /^(?:[a-z]:\\|\\device\\|\\\\)/i.exec(path)?.[0];
  if (!prefix) return false;
  const parts = path.slice(prefix.length).split('\\');
  return (prefix !== '\\\\' || parts.length >= 3)
    && parts.every((part) => !!part && part !== '.' && part !== '..' && !part.includes(':'));
}

/** 保存失败后的单独重试。只按原范围构建规则，不再回答询问，也不延长有效期。 */
export function rememberedRule(
  info: PromptInfo, allow: boolean, duration: RememberDuration, scope: RememberScope, at: number,
): Rule | null {
  if (duration === 'once' || !reliableIdentity(info.app.path)) return null;
  const where = info.remote_host || info.remote_ip;
  const target = scope === 'app' ? '所有连接' : scope === 'host' ? where : where + ':' + info.remote_port;
  return {
    id: 0, name: (allow ? '允许 ' : '阻止 ') + info.app.name + ' → ' + target,
    enabled: true, action: allow ? 'allow' : 'block', priority: 0,
    from_prompt: true, app_path: info.app.path, publisher: null, sha256: null,
    direction: info.direction, protocol: scope === 'destination' ? info.protocol : null,
    remote_host: scope === 'app' ? null : info.remote_host,
    remote_ip: scope === 'app' || info.remote_host ? null : info.remote_ip,
    remote_ports: scope === 'destination' ? String(info.remote_port) : null,
    expires_at: duration === 'minutes15' ? at + 900_000 : duration === 'hour1' ? at + 3_600_000 : null,
    session_only: duration === 'session', builtin: false, created_at: at, hits: 0, last_hit_at: null,
  };
}
