import { createStore } from '../lib/store';

export type ToastTone = 'info' | 'success' | 'warn' | 'error';

export interface Toast {
  id: number;
  tone: ToastTone;
  text: string;
  action?: { label: string; run: () => void };
}

export const toastStore = createStore<Toast[]>([]);

let nextToastId = 1;

export function toast(tone: ToastTone, text: string, durationMs = tone === 'error' ? 8000 : 4500, action?: Toast['action']): void {
  const id = nextToastId++;
  toastStore.set((toasts) => [...toasts.slice(-4), { id, tone, text, action }]);
  setTimeout(() => dismissToast(id), durationMs);
}

export function dismissToast(id: number): void {
  toastStore.set((toasts) => toasts.filter((item) => item.id !== id));
}

/** 驱动事件队列溢出的累计情况。`count` 为 0 表示没有（或者用户已经关掉了提示）。 */
export interface EventsLost {
  count: number;
  lastAt: number;
}

export const eventsLostStore = createStore<EventsLost>({ count: 0, lastAt: 0 });

export function noteEventsLost(count: number): void {
  eventsLostStore.set((previous) => ({ count: previous.count + count, lastAt: Date.now() }));
}

export function clearEventsLost(): void {
  eventsLostStore.set({ count: 0, lastAt: 0 });
}
