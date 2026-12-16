(() => {
  const BRIDGE_CHANNEL = 'VI_CARDANO_CIP30_BRIDGE';
  const ICON_SVG_DATA_URI =
    'data:image/svg+xml;utf8,' +
    encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0f172a"/><text x="32" y="42" text-anchor="middle" font-family="system-ui,sans-serif" font-size="28" font-weight="800" fill="#38bdf8">V</text></svg>'
    );

  interface Cip30Error extends Error {
    code: number;
    info: string;
  }

  function makeCip30Error(code: number, info: string): Cip30Error {
    const err = new Error(info) as Cip30Error;
    err.code = code;
    err.info = info;
    return err;
  }

  const pending = new Map<
    string,
    {
      resolve: (val: unknown) => void;
      reject: (err: Error) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();
  const BRIDGE_TIMEOUT_MS = 310_000;

  window.addEventListener('message', (event: MessageEvent) => {
    if (event.source !== window) return;
    const data = event.data as
      | {
          channel?: string;
          direction?: string;
          requestId?: string;
          ok?: boolean;
          value?: unknown;
          code?: number;
          info?: string;
        }
      | undefined;
    if (!data || data.channel !== BRIDGE_CHANNEL || data.direction !== 'EXT_TO_PAGE') {
      return;
    }
    if (typeof data.requestId !== 'string' || !data.requestId) return;
    const entry = pending.get(data.requestId);
    if (!entry) return;
    pending.delete(data.requestId);
    clearTimeout(entry.timer);

    if (data.ok) {
      entry.resolve(data.value);
    } else {
      entry.reject(
        makeCip30Error(
          typeof data.code === 'number' ? data.code : -1,
          data.info || 'CIP-30 request rejected'
        )
      );
    }
  });

  function sendBridgeRequest(payload: Record<string, unknown>): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const requestId =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `${Date.now()}-${Math.random().toString(16).slice(2)}`;

      const timer = setTimeout(() => {
        if (pending.delete(requestId)) {
          reject(makeCip30Error(-1, 'CIP30_BRIDGE_TIMEOUT: Yêu cầu không có phản hồi.'));
        }
      }, BRIDGE_TIMEOUT_MS);

      pending.set(requestId, { resolve, reject, timer });
      window.postMessage(
        {
          channel: BRIDGE_CHANNEL,
          direction: 'PAGE_TO_EXT',
          requestId,
          ...payload,
        },
        window.location.origin
      );
    });
  }

  function callApi(method: string, args: unknown[] = []): Promise<unknown> {
    return sendBridgeRequest({
      action: 'API_CALL',
      method,
      args,
    });
  }

  function createCip30Api() {
    const experimental = Object.freeze({
      getCollateral: (params?: { amount?: string }) =>
        callApi('getCollateral', [params ?? null]),
    });
    return Object.freeze({
      getNetworkId: () => callApi('getNetworkId'),
      getUtxos: (amount?: string, paginate?: { page: number; limit: number }) =>
        callApi('getUtxos', [amount ?? null, paginate ?? null]),
      getCollateral: (params?: { amount?: string }) =>
        callApi('getCollateral', [params ?? null]),
      getBalance: () => callApi('getBalance'),
      getUsedAddresses: () => callApi('getUsedAddresses'),
      getUnusedAddresses: () => callApi('getUnusedAddresses'),
      getChangeAddress: () => callApi('getChangeAddress'),
      getRewardAddresses: () => callApi('getRewardAddresses'),
      signTx: (tx: string, partialSign = false) =>
        callApi('signTx', [tx, Boolean(partialSign)]),
      signData: (addr: string, payload: string) =>
        callApi('signData', [addr, payload]),
      submitTx: (tx: string) => callApi('submitTx', [tx]),
      experimental,
    });
  }

  const g = globalThis as unknown as {
    cardano?: Record<string, unknown>;
  };
  if (!g.cardano || typeof g.cardano !== 'object') {
    g.cardano = {};
  }

  if (!g.cardano.vicardano) {
    const provider = Object.freeze({
      name: 'Vi_Cardano (Watch-Only)',
      icon: ICON_SVG_DATA_URI,
      apiVersion: '0.1.0',
      supportedExtensions: Object.freeze([]),
      isEnabled: () => sendBridgeRequest({ action: 'IS_ENABLED' }),
      enable: async () => {
        await sendBridgeRequest({ action: 'ENABLE' });
        return createCip30Api();
      },
    });
    try {
      Object.defineProperty(g.cardano, 'vicardano', {
        value: provider,
        writable: false,
        configurable: false,
        enumerable: true,
      });
    } catch {
      g.cardano.vicardano = provider;
    }
  }
})();
