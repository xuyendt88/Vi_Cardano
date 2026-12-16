const BRIDGE_CHANNEL = 'VI_CARDANO_CIP30_BRIDGE';
const MAX_CIP30_TX_HEX_LENGTH = 65_536;
const ALLOWED_CIP30_METHODS = new Set([
  'getNetworkId',
  'getUtxos',
  'getCollateral',
  'getBalance',
  'getUsedAddresses',
  'getUnusedAddresses',
  'getChangeAddress',
  'getRewardAddresses',
  'signTx',
  'signData',
  'submitTx',
]);

function injectPageScript(): void {
  try {
    const script = document.createElement('script');
    script.src = chrome.runtime.getURL('dist/injected.js');
    script.type = 'text/javascript';
    script.async = false;
    (document.head || document.documentElement).appendChild(script);
    script.remove();
  } catch {
    // Bỏ qua nếu trang chặn DOM injection trước khi document sẵn sàng
  }
}

injectPageScript();

interface PageToExtMessage {
  channel?: string;
  direction?: string;
  requestId?: string;
  action?: 'IS_ENABLED' | 'ENABLE' | 'API_CALL';
  method?: string;
  args?: unknown[];
}

window.addEventListener('message', (event: MessageEvent) => {
  if (event.source !== window) return;
  const data = event.data as PageToExtMessage | undefined;
  if (!data || data.channel !== BRIDGE_CHANNEL || data.direction !== 'PAGE_TO_EXT') {
    return;
  }

  if (
    typeof data.requestId !== 'string' ||
    data.requestId.length === 0 ||
    data.requestId.length > 128
  ) {
    return;
  }

  const reply = (payload: {
    ok: boolean;
    value?: unknown;
    code?: number;
    info?: string;
  }) => {
    window.postMessage(
      {
        channel: BRIDGE_CHANNEL,
        direction: 'EXT_TO_PAGE',
        requestId: data.requestId,
        ...payload,
      },
      window.location.origin
    );
  };

  let bgReq: unknown;
  if (data.action === 'IS_ENABLED') {
    bgReq = { type: 'CIP30_IS_ENABLED' };
  } else if (data.action === 'ENABLE') {
    bgReq = { type: 'CIP30_ENABLE' };
  } else if (
    data.action === 'API_CALL' &&
    typeof data.method === 'string' &&
    ALLOWED_CIP30_METHODS.has(data.method)
  ) {
    const args = Array.isArray(data.args) ? data.args.slice(0, 4) : [];
    if (
      (data.method === 'signTx' || data.method === 'submitTx') &&
      typeof args[0] === 'string' &&
      args[0].length > MAX_CIP30_TX_HEX_LENGTH
    ) {
      reply({ ok: false, code: 1, info: 'CIP30_PAYLOAD_TOO_LARGE' });
      return;
    }
    bgReq = {
      type: 'CIP30_API_CALL',
      method: data.method,
      args,
    };
  } else {
    reply({ ok: false, code: -1, info: 'INVALID_CIP30_BRIDGE_ACTION' });
    return;
  }

  const needsKeepAlive =
    data.action === 'ENABLE' ||
    (data.action === 'API_CALL' && data.method === 'signTx');

  let keepAlivePort: chrome.runtime.Port | null = null;
  let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  if (needsKeepAlive && typeof chrome.runtime.connect === 'function') {
    try {
      keepAlivePort = chrome.runtime.connect({ name: 'vi-cardano-keepalive' });
      heartbeatTimer = setInterval(() => {
        try {
          keepAlivePort?.postMessage({ type: 'HEARTBEAT' });
        } catch {
          // Ignore closed port
        }
      }, 20_000);
    } catch {
      keepAlivePort = null;
    }
  }

  const cleanupKeepAlive = () => {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    try {
      keepAlivePort?.disconnect();
    } catch {
      // Ignore already disconnected port
    }
    keepAlivePort = null;
  };

  chrome.runtime.sendMessage<
    unknown,
    { ok?: boolean; value?: unknown; code?: number; info?: string; error?: string }
  >(bgReq, (res) => {
    cleanupKeepAlive();
    if (chrome.runtime.lastError) {
      reply({
        ok: false,
        code: -1,
        info: chrome.runtime.lastError.message ?? 'EXTENSION_RUNTIME_ERROR',
      });
      return;
    }
    if (!res?.ok) {
      reply({
        ok: false,
        code: res?.code ?? -1,
        info: res?.info ?? res?.error ?? 'CIP30_REQUEST_FAILED',
      });
      return;
    }
    reply({ ok: true, value: res.value });
  });
});
