import type { Transport } from './transport';
import type {
  FlowQuery,
  HttpQuery,
  MethodName,
  Methods,
  PromptAnswer,
  Rule,
  Settings,
  StatsQuery,
  TimelineQuery,
} from './types';

function insideTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/**
 * 是否使用模拟后端：不在 Tauri 里运行（浏览器里直接开 vite），或者显式设置了 VITE_MOCK=1。
 * 模拟后端的数据全是假的，界面上会有明显的标记。
 */
export const USE_MOCK = import.meta.env.VITE_MOCK === '1' || !insideTauri();

let transportPromise: Promise<Transport> | null = null;

export function getTransport(): Promise<Transport> {
  if (!transportPromise) {
    // 两个实现都按需加载：真实运行时不会把模拟后端的代码和假数据带进主包。
    transportPromise = USE_MOCK
      ? import('./mock').then((module) => module.createMockTransport())
      : import('./tauri').then((module) => module.createTauriTransport());
  }
  return transportPromise;
}

async function call<M extends MethodName>(
  method: M,
  ...params: Methods[M]['params'] extends void ? [] : [Methods[M]['params']]
): Promise<Methods[M]['result']> {
  const transport = await getTransport();
  return (await transport.call(method, params[0])) as Methods[M]['result'];
}

/** 服务的全部方法，一一对应 skynet-ipc 的 `Call`。 */
export const api = {
  getStatus: () => call('get_status'),
  getSettings: () => call('get_settings'),
  setSettings: (settings: Settings) => call('set_settings', settings),
  listActiveFlows: () => call('list_active_flows'),
  listPrompts: () => call('list_prompts'),
  resolvePrompt: (answer: PromptAnswer) => call('resolve_prompt', answer),
  listRules: () => call('list_rules'),
  saveRule: (rule: Rule) => call('save_rule', rule),
  deleteRule: (id: number) => call('delete_rule', { id }),
  queryFlows: (query: FlowQuery) => call('query_flows', query),
  queryStats: (query: StatsQuery) => call('query_stats', query),
  queryTimeline: (query: TimelineQuery) => call('query_timeline', query),
  queryHttp: (query: HttpQuery) => call('query_http', query),
  getHttp: (id: number) => call('get_http', { id }),
  getTlsStatus: () => call('get_tls_status'),
  installCa: () => call('install_ca'),
  uninstallCa: () => call('uninstall_ca'),
  exportCa: () => call('export_ca'),
  /** 把一个域名从自动免解密名单里移除；不给域名表示清空整个名单。 */
  clearAutoBypass: (host?: string) => call('clear_auto_bypass', { host: host ?? null }),
  runRetention: () => call('run_retention'),
};
