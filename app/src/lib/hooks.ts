import { useCallback, useEffect, useRef, useState, type RefObject } from 'react';

import { useStore } from './store';
import { connectionStore } from '../state/session';

export interface QueryState<T> {
  /** 最近一次成功的结果。重新查询期间保留旧数据，表格不会闪成空白。 */
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
}

/**
 * 向服务查询。`deps` 变化、连上服务、或者调用 `reload` 时重新查；
 * 只采用最后一次查询的结果，早先发出的慢查询回来之后会被丢弃。
 */
export function useQuery<T>(fetcher: () => Promise<T>, deps: readonly unknown[], enabled = true): QueryState<T> {
  const connected = useStore(connectionStore, (state) => state.connected);
  const [state, setState] = useState<{ data: T | undefined; error: unknown; loading: boolean }>({
    data: undefined,
    error: undefined,
    loading: enabled,
  });
  const [nonce, setNonce] = useState(0);
  const sequence = useRef(0);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  useEffect(() => {
    if (!enabled) return;
    const current = ++sequence.current;
    if (!connected) {
      setState((previous) => ({ ...previous, loading: false, error: new Error('服务未连接') }));
      return;
    }
    setState((previous) => ({ ...previous, loading: true }));
    fetcherRef.current().then(
      (data) => {
        if (current === sequence.current) setState({ data, error: undefined, loading: false });
      },
      (error: unknown) => {
        if (current === sequence.current) setState((previous) => ({ ...previous, error, loading: false }));
      },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, connected, nonce, enabled]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  return { ...state, reload };
}

/** 每隔一段时间重新渲染一次，返回当时的时间戳。用于倒计时、相对时间。 */
export function useNow(intervalMs: number, active = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs, active]);
  return now;
}

/** 输入框的值延迟一会儿再生效，免得每敲一个字就查一次。 */
export function useDebounced<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delayMs);
    return () => clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}

/** 跟踪一个元素的宽度（图表用）。 */
export function useElementWidth<E extends HTMLElement>(): [RefObject<E | null>, number] {
  const ref = useRef<E | null>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    setWidth(element.clientWidth);
    const observer = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (entry) setWidth(Math.round(entry.contentRect.width));
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}
