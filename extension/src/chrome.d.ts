declare module 'react-dom/client' {
  import type { ReactNode } from 'react';
  export function createRoot(container: Element | DocumentFragment): {
    render(children: ReactNode): void;
    unmount(): void;
  };
}

declare namespace chrome {
  namespace runtime {
    interface MessageSender {
      id?: string;
      url?: string;
      origin?: string;
      tab?: { id?: number; url?: string };
    }
    interface Port {
      name: string;
      sender?: MessageSender;
      postMessage(message: unknown): void;
      disconnect(): void;
      onMessage: {
        addListener(callback: (message: unknown, port: Port) => void): void;
      };
      onDisconnect: {
        addListener(callback: (port: Port) => void): void;
      };
    }
    const id: string;
    const lastError: { message?: string } | undefined;
    function getURL(path: string): string;
    function connect(connectInfo?: { name?: string }): Port;
    const onConnect: {
      addListener(callback: (port: Port) => void): void;
    };
    function sendMessage<TReq = unknown, TRes = unknown>(
      message: TReq,
      callback?: (response: TRes) => void
    ): void;
    const onMessage: {
      addListener(
        callback: (
          message: unknown,
          sender: MessageSender,
          sendResponse: (response?: unknown) => void
        ) => boolean | void
      ): void;
    };
    const onInstalled: {
      addListener(callback: (details: { reason: string }) => void): void;
    };
  }

  namespace storage {
    interface StorageArea {
      get(
        keys?: string | string[] | Record<string, unknown> | null
      ): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove?(keys: string | string[]): Promise<void>;
    }
    const local: StorageArea;
    const session: StorageArea | undefined;
  }

  namespace permissions {
    function contains(permissions: { origins?: string[] }): Promise<boolean>;
    function request(permissions: { origins?: string[] }): Promise<boolean>;
  }

  namespace windows {
    function create(createData: {
      url: string;
      type?: 'normal' | 'popup' | 'panel' | 'detached_panel';
      width?: number;
      height?: number;
      focused?: boolean;
    }): Promise<{ id?: number }>;
  }
}
