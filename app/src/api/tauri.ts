import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

import { ApiError, type ConnectionState, type Transport } from './transport';
import type { Push } from './types';

/** Tauri 后端定义的命令和事件名（见 `src-tauri/src/main.rs`）。 */
const COMMAND_CALL = 'ipc_call';
const COMMAND_STATE = 'ipc_state';
const EVENT_PUSH = 'skynet:push';
const EVENT_CONNECTION = 'skynet:connection';

export async function createTauriTransport(): Promise<Transport> {
  const pushListeners = new Set<(push: Push) => void>();
  const connectionListeners = new Set<(state: ConnectionState) => void>();

  await listen<Push>(EVENT_PUSH, (event) => {
    for (const listener of pushListeners) listener(event.payload);
  });
  await listen<ConnectionState>(EVENT_CONNECTION, (event) => {
    for (const listener of connectionListeners) listener(event.payload);
  });

  return {
    kind: 'tauri',
    async call(method, params) {
      try {
        return await invoke(COMMAND_CALL, { method, params: params ?? null });
      } catch (error) {
        throw ApiError.from(error);
      }
    },
    onPush(listener) {
      pushListeners.add(listener);
      return () => pushListeners.delete(listener);
    },
    onConnection(listener) {
      connectionListeners.add(listener);
      return () => connectionListeners.delete(listener);
    },
    connectionState() {
      return invoke<ConnectionState>(COMMAND_STATE);
    },
  };
}
