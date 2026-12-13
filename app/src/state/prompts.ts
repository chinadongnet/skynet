import { api } from '../api/client';
import { ApiError } from '../api/transport';
import type {
  PromptInfo,
  PromptOutcome,
  PromptResolved,
  Push,
  RememberDuration,
  RememberScope,
} from '../api/types';
import { errorMessage } from '../lib/format';
import { createStore } from '../lib/store';
import { toast } from './notices';
import { rememberedRule } from '../lib/remember';

type PromptPush = Extract<Push, { event: 'prompt' | 'prompt_resolved' }>;

/** 重新同步期间收到的询问推送，等快照到位后再放进去。 */
let promptSyncing = false;
let promptSyncGeneration = 0;
let promptPushBuffer: PromptPush[] = [];

/** 一个询问的结局，留在“拦截询问”页的记录里（只在本次打开界面期间）。 */
export interface PromptLogEntry {
  info: PromptInfo;
  allowed: boolean;
  /** `unknown`：过了期限却没有收到 prompt_resolved（例如推送丢了）。 */
  reason: PromptOutcome | 'unknown';
  at: number;
}

export interface PromptState {
  /** 等待回答的询问，按到达顺序。 */
  queue: PromptInfo[];
  /** 已经发出回答、还没收到结果的询问。 */
  answering: ReadonlySet<number>;
  /** 回答失败的原因，按询问编号。 */
  errors: ReadonlyMap<number, string>;
  log: PromptLogEntry[];
  /** 用户把弹层收起来了（顶部仍有醒目的提示条）。来新询问时自动重新展开。 */
  collapsed: boolean;
}

const LOG_LIMIT = 200;
/** 过了期限还没有结果的询问，再等这么久就当它已经没了。 */
const EXPIRY_GRACE_MS = 4000;

export const promptStore = createStore<PromptState>({
  queue: [],
  answering: new Set(),
  errors: new Map(),
  log: [],
  collapsed: false,
});

function setWithout(set: ReadonlySet<number>, id: number): ReadonlySet<number> {
  if (!set.has(id)) return set;
  const next = new Set(set);
  next.delete(id);
  return next;
}

function mapWithout<T>(map: ReadonlyMap<number, T>, id: number): ReadonlyMap<number, T> {
  if (!map.has(id)) return map;
  const next = new Map(map);
  next.delete(id);
  return next;
}

function remove(state: PromptState, id: number, entry?: Omit<PromptLogEntry, 'info' | 'at'>): PromptState {
  const info = state.queue.find((item) => item.prompt_id === id);
  if (!info) return state;
  return {
    ...state,
    queue: state.queue.filter((item) => item.prompt_id !== id),
    answering: setWithout(state.answering, id),
    errors: mapWithout(state.errors, id),
    log: entry ? [{ info, at: Date.now(), ...entry }, ...state.log].slice(0, LOG_LIMIT) : state.log,
  };
}

export function addPrompt(info: PromptInfo): void {
  promptStore.set((state) => {
    if (state.queue.some((item) => item.prompt_id === info.prompt_id)) return state;
    return { ...state, queue: [...state.queue, info], collapsed: false };
  });
}

export function promptResolved(resolved: PromptResolved): void {
  promptStore.set((state) => remove(state, resolved.prompt_id, { allowed: resolved.allowed, reason: resolved.reason }));
}

/** 重新同步：以服务给的列表为准。 */
export function replacePrompts(list: PromptInfo[]): void {
  promptStore.set((state) => {
    const known = new Set(list.map((item) => item.prompt_id));
    let next = state;
    for (const item of state.queue) {
      if (!known.has(item.prompt_id)) next = remove(next, item.prompt_id, { allowed: false, reason: 'unknown' });
    }
    const have = new Set(next.queue.map((item) => item.prompt_id));
    const added = list.filter((item) => !have.has(item.prompt_id));
    if (added.length === 0) return next;
    return { ...next, queue: [...next.queue, ...added].sort((a, b) => a.created_at - b.created_at), collapsed: false };
  });
}

/** 开始一次重新同步：之后的询问推送先攒着。返回本次同步的代数。 */
export function beginPromptSync(): number {
  const generation = ++promptSyncGeneration;
  promptSyncing = true;
  promptPushBuffer = [];
  return generation;
}

/**
 * 同步期间收到的询问推送。返回 true 表示已经收下，调用方不要再立刻处理。
 */
export function bufferPromptPush(push: PromptPush): boolean {
  if (!promptSyncing) return false;
  promptPushBuffer.push(push);
  return true;
}

/** 快照已应用：把同步期间攒下的推送按顺序放进去。 */
export function endPromptSync(generation: number): void {
  if (generation !== promptSyncGeneration) return;
  promptSyncing = false;
  const pending = promptPushBuffer;
  promptPushBuffer = [];
  for (const push of pending) {
    if (push.event === 'prompt') addPrompt(push.data);
    else promptResolved(push.data);
  }
}

/** 同步失败或被更新的一次同步取代：丢掉攒着的推送。 */
export function cancelPromptSync(generation: number): void {
  if (generation !== promptSyncGeneration) return;
  promptSyncing = false;
  promptPushBuffer = [];
}

/** 与服务断开：这些询问已经没法回答了。 */
export function dropAllPrompts(): void {
  promptSyncGeneration += 1;
  promptSyncing = false;
  promptPushBuffer = [];
  promptStore.set((state) => {
    let next = state;
    for (const item of state.queue) next = remove(next, item.prompt_id, { allowed: false, reason: 'unknown' });
    return next;
  });
}

export function setPromptsCollapsed(collapsed: boolean): void {
  promptStore.set((state) => (state.collapsed === collapsed ? state : { ...state, collapsed }));
}

export async function answerPrompt(
  info: PromptInfo,
  allow: boolean,
  duration: RememberDuration,
  scope: RememberScope,
): Promise<void> {
  const id = info.prompt_id;
  const answeredAt = Date.now();
  promptStore.set((state) => ({
    ...state,
    answering: new Set(state.answering).add(id),
    errors: mapWithout(state.errors, id),
  }));
  try {
    await api.resolvePrompt({ prompt_id: id, allow, duration, scope });
    // 正常情况下 prompt_resolved 推送会把它移走；这里兜底，免得推送丢了之后它一直挂着。
    promptStore.set((state) => remove(state, id, { allowed: allow, reason: 'answered' }));
  } catch (error) {
    if (error instanceof ApiError && error.code === 'remember_failed') {
      // 本次裁决已被接受，保存失败不能重发裁决。推送可能先于应答移除了弹窗。
      promptStore.set((state) => remove(state, id, { allowed: allow, reason: 'answered' }));
      const rule = rememberedRule(info, allow, duration, scope, answeredAt);
      if (!rule) {
        toast('error', error.message);
        return;
      }
      let sent = false;
      toast('error', error.message, 30_000, {
        label: '仅重试保存规则',
        run: () => {
          if (sent) return;
          sent = true;
          if (rule.expires_at !== null && rule.expires_at <= Date.now()) {
            toast('warn', '规则已过期，未保存。');
            return;
          }
          void api.saveRule(rule).then(
            (saved) => toast('success', '已保存规则 #' + saved.id),
            (cause) => toast('error', '请在规则页核对保存结果。' + errorMessage(cause)),
          );
        },
      });
      return;
    }
    if (error instanceof ApiError && error.code === 'not_found') {
      // 回答之前它已经有了结果（多半是超时）。
      promptStore.set((state) => remove(state, id, { allowed: false, reason: 'unknown' }));
      return;
    }
    promptStore.set((state) => ({
      ...state,
      answering: setWithout(state.answering, id),
      errors: new Map(state.errors).set(id, errorMessage(error)),
    }));
  }
}

// 过了期限的询问：服务会按拒绝处理并推送结果；万一结果没到，稍等一下自己清掉。
setInterval(() => {
  const state = promptStore.get();
  if (state.queue.length === 0) return;
  const now = Date.now();
  const expired = state.queue.filter((item) => now > item.expires_at + EXPIRY_GRACE_MS);
  if (expired.length === 0) return;
  promptStore.set((current) => {
    let next = current;
    for (const item of expired) next = remove(next, item.prompt_id, { allowed: false, reason: 'unknown' });
    return next;
  });
}, 1000);
