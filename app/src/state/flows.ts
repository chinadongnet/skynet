import { useSyncExternalStore } from 'react';

import type { FlowInfo, FlowUpdate, Push } from '../api/types';

/** 实时表里的一行：流本身，加上界面自己记的一点东西。 */
export interface LiveFlow extends FlowInfo {
  /** 流结束时的本地时刻。结束的流还会在表里停留一小会儿。 */
  closedAt?: number;
  /** 过滤框用的小写检索串。 */
  searchKey: string;
}

type FlowPush = Extract<Push, { event: 'flow_opened' | 'flow_updated' | 'flow_closed' }>;

/** 推送攒够这么久才统一应用一次，表格每秒最多刷新 6 次左右。 */
const FLUSH_MS = 160;
/** 结束的流在表里停留多久；被阻止的更值得看，多留一会儿。 */
const LINGER_MS = 5_000;
const LINGER_BLOCKED_MS = 12_000;
const RATE_SAMPLES = 60;

export interface RateSample {
  up: number;
  down: number;
}

function searchKeyOf(flow: FlowInfo): string {
  return [
    flow.app.name,
    flow.app.path,
    flow.app.publisher ?? '',
    flow.app.services.join(' '),
    flow.remote_host ?? '',
    flow.remote_ip,
    flow.remote_port,
    flow.pid,
    flow.protocol,
  ]
    .join(' ')
    .toLowerCase();
}

/**
 * 活动流的集合。
 *
 * 推送可能每秒上千条，所以不走 React 状态：先进队列，定时批量应用，
 * 应用完把 `version` 加一，订阅者据此重新取数据。被更新的流换成新对象，
 * 没变的保持原引用，表格的行组件靠这个跳过重渲染。
 */
class FlowStore {
  private flows = new Map<number, LiveFlow>();
  private queue: FlowPush[] = [];
  private flushTimer: ReturnType<typeof setTimeout> | null = null;
  private listeners = new Set<() => void>();
  private version = 0;

  /** 正在等 list_active_flows 的结果。期间的推送照常应用，对不上号的先留着。 */
  private syncing = false;
  private orphanUpdates = new Map<number, FlowUpdate>();
  private closedWhileSyncing = new Set<number>();

  private pendingUp = 0;
  private pendingDown = 0;
  private samples: RateSample[] = [];
  private blockedCount = 0;

  constructor() {
    setInterval(() => this.everySecond(), 1000);
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getVersion = (): number => this.version;

  private bump(): void {
    this.version += 1;
    for (const listener of [...this.listeners]) listener();
  }

  values(): IterableIterator<LiveFlow> {
    return this.flows.values();
  }

  get(id: number): LiveFlow | undefined {
    return this.flows.get(id);
  }

  get size(): number {
    return this.flows.size;
  }

  /** 最近一分钟每秒的上下行字节数，最新的在最后。 */
  get rateSamples(): readonly RateSample[] {
    return this.samples;
  }

  /** 本次打开界面以来看到的被阻止的连接数。 */
  get blockedSeen(): number {
    return this.blockedCount;
  }

  enqueue(push: FlowPush): void {
    this.queue.push(push);
    if (this.flushTimer === null) {
      // 用 setTimeout 而不是 requestAnimationFrame：窗口最小化时 rAF 不跑，队列会无限增长。
      this.flushTimer = setTimeout(() => this.flush(), FLUSH_MS);
    }
  }

  /** 重新同步的开始：清空，之后等 applySnapshot。 */
  beginSync(): void {
    this.flows.clear();
    this.queue = [];
    this.orphanUpdates.clear();
    this.closedWhileSyncing.clear();
    this.syncing = true;
    this.bump();
  }

  /** list_active_flows 的结果到了：补上推送里没出现过的流。 */
  applySnapshot(snapshot: FlowInfo[]): void {
    this.flush();
    for (const flow of snapshot) {
      if (this.flows.has(flow.id) || this.closedWhileSyncing.has(flow.id)) continue;
      const live: LiveFlow = { ...flow, searchKey: searchKeyOf(flow) };
      const update = this.orphanUpdates.get(flow.id);
      if (update) this.mergeUpdate(live, update);
      this.flows.set(flow.id, live);
    }
    this.endSync();
    this.bump();
  }

  /** 同步失败或者连接断了：不再等快照。 */
  endSync(): void {
    this.syncing = false;
    this.orphanUpdates.clear();
    this.closedWhileSyncing.clear();
  }

  private mergeUpdate(flow: LiveFlow, update: FlowUpdate): void {
    flow.bytes_out = update.bytes_out;
    flow.bytes_in = update.bytes_in;
    flow.packets_out = update.packets_out;
    flow.packets_in = update.packets_in;
    flow.action = update.action;
    flow.decrypted = update.decrypted;
    // 域名为空表示“还不知道”，不会把已经知道的域名抹掉。
    if (update.remote_host && update.remote_host !== flow.remote_host) {
      flow.remote_host = update.remote_host;
      flow.searchKey = searchKeyOf(flow);
    }
  }

  private flush(): void {
    if (this.flushTimer !== null) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.queue.length === 0) return;
    const queue = this.queue;
    this.queue = [];
    const now = Date.now();

    for (const push of queue) {
      switch (push.event) {
        case 'flow_opened': {
          const flow = push.data;
          const live: LiveFlow = { ...flow, searchKey: searchKeyOf(flow) };
          // 被拒绝的连接尝试没有后续的 flow_closed，到这里就算结束了。
          if (flow.state === 'closed' || flow.ended_at !== null) {
            live.closedAt = now;
            if (this.syncing) this.closedWhileSyncing.add(flow.id);
          }
          if (flow.action === 'blocked') this.blockedCount += 1;
          this.flows.set(flow.id, live);
          break;
        }
        case 'flow_updated': {
          const update = push.data;
          const existing = this.flows.get(update.id);
          if (!existing) {
            if (this.syncing) this.orphanUpdates.set(update.id, update);
            break;
          }
          this.pendingUp += Math.max(0, update.bytes_out - existing.bytes_out);
          this.pendingDown += Math.max(0, update.bytes_in - existing.bytes_in);
          const next: LiveFlow = { ...existing };
          this.mergeUpdate(next, update);
          this.flows.set(update.id, next);
          break;
        }
        case 'flow_closed': {
          const flow = push.data;
          const existing = this.flows.get(flow.id);
          if (existing) {
            this.pendingUp += Math.max(0, flow.bytes_out - existing.bytes_out);
            this.pendingDown += Math.max(0, flow.bytes_in - existing.bytes_in);
            if (existing.action !== 'blocked' && flow.action === 'blocked') this.blockedCount += 1;
          } else if (flow.action === 'blocked') {
            this.blockedCount += 1;
          }
          if (this.syncing) this.closedWhileSyncing.add(flow.id);
          this.flows.set(flow.id, { ...flow, closedAt: now, searchKey: searchKeyOf(flow) });
          break;
        }
      }
    }
    this.bump();
  }

  private everySecond(): void {
    this.samples.push({ up: this.pendingUp, down: this.pendingDown });
    if (this.samples.length > RATE_SAMPLES) this.samples.shift();
    this.pendingUp = 0;
    this.pendingDown = 0;

    const now = Date.now();
    for (const [id, flow] of this.flows) {
      if (flow.closedAt === undefined) continue;
      const linger = flow.action === 'blocked' ? LINGER_BLOCKED_MS : LINGER_MS;
      if (now - flow.closedAt > linger) this.flows.delete(id);
    }
    this.bump();
  }
}

export const flowStore = new FlowStore();

/** 订阅活动流的变化。返回值只是一个版本号，数据从 `flowStore` 里取。 */
export function useFlowVersion(): number {
  return useSyncExternalStore(flowStore.subscribe, flowStore.getVersion);
}
