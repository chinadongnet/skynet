import type { IpcErrorBody, Push } from './types';

/** 与服务的连接状态（Tauri 后端的 `ipc_state` 命令和 `skynet:connection` 事件的载荷）。 */
export interface ConnectionState {
  connected: boolean;
  /** `not_running`、`access_denied`、`busy`、`closed`、`protocol`、`connecting`、`other`。 */
  reason: string | null;
  message: string | null;
}

/** 调用失败。`code` 是 skynet-ipc 的错误类别，另加中继给出的 `timeout`。 */
export class ApiError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
  }

  static from(error: unknown): ApiError {
    if (error instanceof ApiError) return error;
    if (error && typeof error === 'object') {
      const body = error as Partial<IpcErrorBody>;
      if (typeof body.code === 'string' && typeof body.message === 'string') {
        return new ApiError(body.code, body.message);
      }
    }
    if (error instanceof Error) return new ApiError('internal', error.message);
    return new ApiError('internal', String(error));
  }
}

export type MockLoad = 'light' | 'normal' | 'heavy';

export interface MockOptions {
  load: MockLoad;
  backend: 'driver' | 'iphlp';
  driverConnected: boolean;
  serviceUp: boolean;
  /** 阻止模式下是否自己隔一阵冒出一个询问。关掉之后只有“制造一个询问”才会有。 */
  autoPrompts: boolean;
}

/** 模拟后端的调试开关，只在模拟数据模式下存在。 */
export interface MockControl {
  getOptions(): MockOptions;
  subscribe(listener: () => void): () => void;
  setLoad(load: MockLoad): void;
  setBackend(backend: 'driver' | 'iphlp'): void;
  setDriverConnected(connected: boolean): void;
  setServiceUp(up: boolean): void;
  setAutoPrompts(enabled: boolean): void;
  /** 立刻制造一个询问。只在阻止模式且驱动在线时有效，返回是否制造成功。 */
  triggerPrompt(): boolean;
  triggerEventsLost(): void;
}

/** 界面和服务之间的通道。真实实现走 Tauri 后端的命名管道中继，模拟实现全在内存里。 */
export interface Transport {
  readonly kind: 'tauri' | 'mock';
  call(method: string, params?: unknown): Promise<unknown>;
  onPush(listener: (push: Push) => void): () => void;
  onConnection(listener: (state: ConnectionState) => void): () => void;
  connectionState(): Promise<ConnectionState>;
  readonly mock?: MockControl;
}
