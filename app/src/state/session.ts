import { api, getTransport } from '../api/client';
import type { ConnectionState, MockControl } from '../api/transport';
import type { Push, Settings, Status } from '../api/types';
import { errorMessage } from '../lib/format';
import { createStore } from '../lib/store';
import { flowStore } from './flows';
import { noteEventsLost, toast } from './notices';
import {
  addPrompt,
  beginPromptSync,
  bufferPromptPush,
  dropAllPrompts,
  endPromptSync,
  promptResolved,
  replacePrompts,
} from './prompts';

export interface ConnectionInfo extends ConnectionState {
  /** 用的是哪种通道；还没初始化完时为 null。 */
  kind: 'tauri' | 'mock' | null;
}

export const connectionStore = createStore<ConnectionInfo>({
  kind: null,
  connected: false,
  reason: 'connecting',
  message: '正在连接服务',
});

/** 服务的状态。断开之后保留最后一次的值，界面自己根据连接状态决定怎么显示。 */
export const statusStore = createStore<Status | null>(null);
export const settingsStore = createStore<Settings | null>(null);
/** 模拟后端的调试开关；真实运行时为 null。 */
export const mockControlStore = createStore<MockControl | null>(null);

const pushListeners = new Set<(push: Push) => void>();

/** 页面按需订阅推送（例如明文流量页关心 http_captured）。 */
export function subscribePush(listener: (push: Push) => void): () => void {
  pushListeners.add(listener);
  return () => {
    pushListeners.delete(listener);
  };
}

function dispatchPush(push: Push): void {
  switch (push.event) {
    case 'flow_opened':
    case 'flow_updated':
    case 'flow_closed':
      flowStore.enqueue(push);
      break;
    case 'prompt':
    case 'prompt_resolved':
      // 重新同步期间先攒着，等快照到位再放进去，避免 list_prompts 和推送打架。
      if (bufferPromptPush(push)) break;
      if (push.event === 'prompt') addPrompt(push.data);
      else promptResolved(push.data);
      break;
    case 'status_changed':
      statusStore.set(push.data);
      // 状态变化常常伴随着设置变化（例如卸载证书会顺带关闭解密），而设置没有自己的推送。
      void refreshSettings();
      break;
    case 'events_lost':
      noteEventsLost(push.data.count);
      if (!resyncTimer) {
        resyncTimer = setTimeout(() => {
          resyncTimer = undefined;
          if (connectionStore.get().connected) void resync();
        }, 500);
      }
      break;
    case 'http_captured':
      break;
  }
  for (const listener of [...pushListeners]) listener(push);
}

let syncGeneration = 0;
let resyncTimer: ReturnType<typeof setTimeout> | undefined;

/**
 * 取一遍服务当前的全貌：状态、设置、活动流、等待中的询问。
 * 连上服务时、以及得知推送有丢失时调用。
 */
export async function resync(): Promise<void> {
  const generation = ++syncGeneration;
  flowStore.beginSync();
  const promptGeneration = beginPromptSync();
  // 短时询问独立同步，活动流快照慢或失败时仍及时显示并回放推送。
  const syncPrompts = async () => {
    try {
      const prompts = await api.listPrompts();
      if (generation === syncGeneration) replacePrompts(prompts);
    } finally {
      endPromptSync(promptGeneration);
    }
  };
  const syncState = async () => {
    try {
      const [status, settings, flows] = await Promise.all([
        api.getStatus(), api.getSettings(), api.listActiveFlows(),
      ]);
      if (generation !== syncGeneration) return;
      statusStore.set(status);
      settingsStore.set(settings);
      flowStore.applySnapshot(flows);
    } catch (error) {
      if (generation === syncGeneration) flowStore.endSync();
      throw error;
    }
  };
  try {
    await Promise.all([syncPrompts(), syncState()]);
  } catch (error) {
    if (generation === syncGeneration && connectionStore.get().connected) {
      toast('error', '读取服务状态失败：' + errorMessage(error));
    }
  }
}

export async function refreshStatus(): Promise<void> {
  if (!connectionStore.get().connected) return;
  try {
    statusStore.set(await api.getStatus());
  } catch {
    // 状态面板会在下一轮再试；断线由连接状态另行提示。
  }
}

export async function refreshSettings(): Promise<void> {
  if (!connectionStore.get().connected) return;
  try {
    settingsStore.set(await api.getSettings());
  } catch {
    // 同上。
  }
}

/** 整体替换设置。返回服务规范化之后的结果。 */
export async function saveSettings(next: Settings): Promise<Settings> {
  const saved = await api.setSettings(next);
  settingsStore.set(saved);
  await refreshStatus();
  return saved;
}

function onConnection(state: ConnectionState): void {
  const previous = connectionStore.get();
  connectionStore.set({ ...previous, ...state });
  if (state.connected && !previous.connected) {
    void resync();
  } else if (!state.connected && previous.connected) {
    syncGeneration += 1;
    flowStore.endSync();
    // 窗口断线不代表驱动断线。重连后重新读取仍在等待的询问。
    dropAllPrompts();
  }
}

let started = false;

/** 建立通道并开始接收推送。只需要在启动时调用一次。 */
export async function startSession(): Promise<void> {
  if (started) return;
  started = true;
  try {
    const transport = await getTransport();
    connectionStore.set({ ...connectionStore.get(), kind: transport.kind });
    mockControlStore.set(transport.mock ?? null);
    transport.onPush(dispatchPush);
    transport.onConnection(onConnection);
    onConnection(await transport.connectionState());
  } catch (error) {
    connectionStore.set({
      kind: connectionStore.get().kind,
      connected: false,
      reason: 'other',
      message: `界面初始化失败：${errorMessage(error)}`,
    });
  }
}
