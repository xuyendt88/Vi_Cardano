import type { CardanoNetwork } from '../core/address.ts';
import type { ProtocolParamsInput, UtxoInputItem } from '../core/transaction.ts';
import type { StakingAccountInfo } from '../screens/StakingScreen.tsx';

export interface CardanoNodeConfig {
  network: CardanoNetwork;
  /**
   * URL gốc của REST API (mặc định dùng Koios mainnet hoặc preprod).
   */
  baseUrl?: string;
  /**
   * Danh sách URL submit CBOR dự phòng nếu cổng chính gặp lỗi kết nối/socket.
   */
  fallbackSubmitUrls?: string[];
  /**
   * Tuỳ chọn Bearer token / API key nếu dùng node hoặc gateway riêng.
   */
  apiKey?: string;
  timeoutMs?: number;
}

export interface SubmitTxResponse {
  txHash: string;
  submittedAtIso: string;
}

export interface HotWalletSnapshot {
  currentSlot: number;
  recommendedTtlSlot: number;
  protocolParams: ProtocolParamsInput;
  utxos: UtxoInputItem[];
  stakingInfo?: StakingAccountInfo;
}

const DEFAULT_KOIOS_URLS: Record<CardanoNetwork, string> = {
  mainnet: 'https://api.koios.rest/api/v1',
  testnet: 'https://preprod.koios.rest/api/v1',
};

const DEFAULT_FALLBACK_SUBMIT_URLS: Record<CardanoNetwork, string[]> = {
  mainnet: [],
  testnet: ['https://submit-api.preprod.world.dev.cardano.org/api/submit/tx'],
};

export function assertSafeNodeUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`INVALID_NODE_URL: URL node không hợp lệ (${rawUrl}).`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('CREDENTIALS_IN_URL_FORBIDDEN: Không được nhúng user/password vào URL node.');
  }

  if (parsed.protocol === 'https:') {
    return trimmed;
  }

  const host = parsed.hostname.toLowerCase();
  const isLocalhost =
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '10.0.2.2' ||
    host === '[::1]' ||
    host === '::1';

  if (parsed.protocol === 'http:' && isLocalhost) {
    return trimmed;
  }

  throw new Error(
    `INSECURE_NODE_URL: Chỉ cho phép HTTPS cho endpoint từ xa (nhận được ${trimmed}).`
  );
}

function resolveBaseUrl(config: CardanoNodeConfig): string {
  const raw = config.baseUrl?.trim() || DEFAULT_KOIOS_URLS[config.network];
  return assertSafeNodeUrl(raw);
}

function resolveSubmitEndpoints(config: CardanoNodeConfig): string[] {
  const primary = `${resolveBaseUrl(config)}/submittx`;
  const fallbacks =
    config.fallbackSubmitUrls ?? DEFAULT_FALLBACK_SUBMIT_URLS[config.network] ?? [];
  const all = [
    primary,
    ...fallbacks
      .map((u) => u.trim())
      .filter(Boolean)
      .map((u) => assertSafeNodeUrl(u)),
  ];
  return Array.from(new Set(all));
}

async function requestJson<T>(
  config: CardanoNodeConfig,
  method: 'GET' | 'POST',
  path: string,
  body?: unknown
): Promise<T> {
  const url = `${resolveBaseUrl(config)}${path}`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), config.timeoutMs ?? 15000);

  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (method === 'POST') {
    headers['Content-Type'] = 'application/json';
  }
  if (config.apiKey && config.apiKey.trim().length > 0) {
    headers.Authorization = `Bearer ${config.apiKey.trim()}`;
  }

  try {
    const res = await fetch(url, {
      method,
      headers,
      body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined,
      signal: controller.signal,
    });

    const text = await res.text();
    if (!res.ok) {
      throw new Error(`HTTP_${res.status} (${path}): ${text.slice(0, 300)}`);
    }

    return text ? (JSON.parse(text) as T) : ({} as T);
  } finally {
    clearTimeout(timeoutId);
  }
}

async function postJson<T>(
  config: CardanoNodeConfig,
  path: string,
  body: unknown
): Promise<T> {
  return requestJson<T>(config, 'POST', path, body);
}

async function getJson<T>(config: CardanoNodeConfig, path: string): Promise<T> {
  return requestJson<T>(config, 'GET', path);
}

interface KoiosAssetItem {
  policy_id?: string;
  asset_name?: string;
  quantity?: string;
}

interface KoiosUtxoRow {
  tx_hash?: string;
  tx_index?: number;
  address?: string;
  value?: string | number;
  asset_list?: KoiosAssetItem[];
}

interface KoiosAddressInfoRow {
  utxo_set?: KoiosUtxoRow[];
}

/**
 * Giải mã mảng kết quả /address_info của Koios thành danh sách UTXO chuẩn hóa (loại trùng outRef).
 */
function parseKoiosAddressInfoRows(
  rows: KoiosAddressInfoRow[],
  fallbackAddr = ''
): UtxoInputItem[] {
  if (!Array.isArray(rows) || rows.length === 0) {
    return [];
  }

  const seenOutRefs = new Set<string>();
  const utxoList: UtxoInputItem[] = [];
  for (const row of rows) {
    const rawUtxos = row?.utxo_set;
    if (!Array.isArray(rawUtxos)) continue;

    for (const u of rawUtxos) {
      if (!u.tx_hash || typeof u.tx_index !== 'number' || u.value === undefined) {
        continue;
      }

      const coinLovelace = String(u.value).trim();
      if (!/^\d+$/.test(coinLovelace)) {
        continue;
      }

      const txHashHex = u.tx_hash.trim().toLowerCase();
      const outRefKey = `${txHashHex}:${u.tx_index}`;
      if (seenOutRefs.has(outRefKey)) {
        continue;
      }
      seenOutRefs.add(outRefKey);

      const assets =
        Array.isArray(u.asset_list) && u.asset_list.length > 0
          ? u.asset_list
              .filter(
                (a) =>
                  typeof a.policy_id === 'string' &&
                  typeof a.asset_name === 'string' &&
                  a.quantity !== undefined &&
                  /^\d+$/.test(String(a.quantity).trim())
              )
              .map((a) => ({
                policyIdHex: a.policy_id!.trim().toLowerCase(),
                assetNameHex: a.asset_name!.trim().toLowerCase(),
                amount: String(a.quantity).trim(),
              }))
          : undefined;

      utxoList.push({
        txHashHex,
        index: u.tx_index,
        address: (u.address && u.address.trim()) || fallbackAddr,
        coinLovelace,
        assets,
      });
    }
  }

  return utxoList;
}

/**
 * Truy vấn danh sách UTXO khả dụng của nhiều địa chỉ Cardano (hỗ trợ đa địa chỉ 0/x & 1/y).
 */
export async function fetchAddressesUtxos(
  config: CardanoNodeConfig,
  addresses: string[]
): Promise<UtxoInputItem[]> {
  const uniqueAddrs = Array.from(
    new Set(addresses.map((a) => a.trim()).filter(Boolean))
  );
  if (uniqueAddrs.length === 0) {
    return [];
  }

  const chunkSize = 25;
  const aggregated: UtxoInputItem[] = [];
  const seenOutRefs = new Set<string>();

  for (let i = 0; i < uniqueAddrs.length; i += chunkSize) {
    const batch = uniqueAddrs.slice(i, i + chunkSize);
    const rows = await postJson<KoiosAddressInfoRow[]>(config, '/address_info', {
      _addresses: batch,
    });
    const parsed = parseKoiosAddressInfoRows(rows, batch[0] ?? '');
    for (const u of parsed) {
      const key = `${u.txHashHex}:${u.index}`;
      if (!seenOutRefs.has(key)) {
        seenOutRefs.add(key);
        aggregated.push(u);
      }
    }
  }

  return aggregated;
}

/**
 * Truy vấn danh sách UTXO khả dụng của một địa chỉ Cardano.
 */
export async function fetchAddressUtxos(
  config: CardanoNodeConfig,
  address: string
): Promise<UtxoInputItem[]> {
  const cleanAddr = address.trim();
  if (!cleanAddr) {
    return [];
  }
  return fetchAddressesUtxos(config, [cleanAddr]);
}

interface KoiosTipRow {
  abs_slot?: number | string;
  epoch_no?: number;
}

/**
 * Lấy slot hiện tại của chain để tính TTL Slot hợp lệ (ví dụ currentSlot + 7200 ~ 2 giờ).
 */
export async function fetchCurrentSlot(config: CardanoNodeConfig): Promise<number> {
  const rows = await getJson<KoiosTipRow[]>(config, '/tip');
  if (!Array.isArray(rows) || rows.length === 0) {
    throw new Error('INVALID_TIP_RESPONSE: Không lấy được slot hiện tại từ node/API.');
  }

  const rawSlot = rows[0]?.abs_slot;
  const slotNum = typeof rawSlot === 'number' ? rawSlot : Number(rawSlot);
  if (!Number.isFinite(slotNum) || slotNum < 0) {
    throw new Error('INVALID_TIP_RESPONSE: Giá trị abs_slot không hợp lệ.');
  }

  return Math.floor(slotNum);
}

interface KoiosEpochParamsRow {
  min_fee_a?: number | string;
  min_fee_b?: number | string;
  pool_deposit?: string | number;
  key_deposit?: string | number;
  max_val_size?: number | string;
  max_tx_size?: number | string;
  coins_per_utxo_size?: string | number;
}

/**
 * Lấy tham số giao thức mới nhất từ epoch hiện tại.
 */
export async function fetchProtocolParams(
  config: CardanoNodeConfig
): Promise<ProtocolParamsInput> {
  const rows = await getJson<KoiosEpochParamsRow[]>(config, '/epoch_params');
  if (!Array.isArray(rows) || rows.length === 0) {
    throw new Error('EMPTY_EPOCH_PARAMS: Không nhận được thông số giao thức.');
  }

  const latest = rows[0];
  const parsedMaxVal = Number(latest.max_val_size);
  const parsedMaxTx = Number(latest.max_tx_size);

  return {
    minFeeA: String(latest.min_fee_a ?? '44').trim(),
    minFeeB: String(latest.min_fee_b ?? '155381').trim(),
    poolDepositLovelace: String(latest.pool_deposit ?? '500000000').trim(),
    keyDepositLovelace: String(latest.key_deposit ?? '2000000').trim(),
    maxValueSize: Number.isFinite(parsedMaxVal) && parsedMaxVal > 0 ? parsedMaxVal : 5000,
    maxTxSize: Number.isFinite(parsedMaxTx) && parsedMaxTx > 0 ? parsedMaxTx : 16384,
    coinsPerUtxoByte: String(latest.coins_per_utxo_size ?? '4310').trim(),
  };
}

interface KoiosAccountInfoRow {
  status?: string;
  delegated_pool?: string | null;
  rewards_available?: string | number | null;
}

/**
 * Truy vấn trạng thái đăng ký stake key, pool đang ủy thác và reward khả dụng.
 */
export async function fetchStakingAccountInfo(
  config: CardanoNodeConfig,
  stakeAddress: string
): Promise<StakingAccountInfo> {
  const cleanStakeAddr = stakeAddress.trim();
  if (!cleanStakeAddr) {
    return {
      isRegistered: false,
      delegatedPoolId: undefined,
      availableRewardsLovelace: '0',
    };
  }

  const rows = await postJson<KoiosAccountInfoRow[]>(config, '/account_info', {
    _stake_addresses: [cleanStakeAddr],
  });

  if (!Array.isArray(rows) || rows.length === 0) {
    return {
      isRegistered: false,
      delegatedPoolId: undefined,
      availableRewardsLovelace: '0',
    };
  }

  const info = rows[0];
  const isRegistered = info.status === 'registered' || Boolean(info.delegated_pool);
  const rawRewards = info.rewards_available;
  const rewardsStr =
    rawRewards !== null && rawRewards !== undefined && /^\d+$/.test(String(rawRewards).trim())
      ? String(rawRewards).trim()
      : '0';

  return {
    isRegistered,
    delegatedPoolId: info.delegated_pool ?? undefined,
    availableRewardsLovelace: rewardsStr,
  };
}

/**
 * Tải nhanh dữ liệu ngữ cảnh cho Ví Nóng (UTXO, Protocol Params, TTL Slot) và tuỳ chọn Staking.
 */
export async function fetchHotWalletSnapshot(
  config: CardanoNodeConfig,
  paymentAddress: string,
  options?: {
    stakeAddress?: string;
    ttlOffsetSlots?: number;
    addresses?: string[];
  }
): Promise<HotWalletSnapshot> {
  const ttlOffset = options?.ttlOffsetSlots ?? 7200;
  const targetAddresses =
    options?.addresses && options.addresses.length > 0
      ? Array.from(
          new Set([paymentAddress, ...options.addresses].map((a) => a.trim()).filter(Boolean))
        )
      : [paymentAddress.trim()].filter(Boolean);

  const [currentSlot, protocolParams, utxos, stakingInfo] = await Promise.all([
    fetchCurrentSlot(config),
    fetchProtocolParams(config),
    fetchAddressesUtxos(config, targetAddresses),
    options?.stakeAddress
      ? fetchStakingAccountInfo(config, options.stakeAddress)
      : Promise.resolve(undefined),
  ]);

  return {
    currentSlot,
    recommendedTtlSlot: currentSlot + ttlOffset,
    protocolParams,
    utxos,
    stakingInfo,
  };
}

function isRetryableSubmitError(status: number, bodyText: string): boolean {
  if (status >= 500 || status === 404 || status === 408 || status === 429) {
    return true;
  }
  return (
    bodyText.includes('TxCmdTxSubmitConnectionError') ||
    bodyText.includes('Network.Socket.connect')
  );
}

/**
 * Gửi giao dịch đã ký (Signed Tx hex/CBOR) lên mạng lưới Cardano (có tự động thử endpoint dự phòng).
 */
export async function submitSignedTransaction(
  config: CardanoNodeConfig,
  signedTxHex: string
): Promise<SubmitTxResponse> {
  const cleanHex = signedTxHex.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(cleanHex) || cleanHex.length % 2 !== 0) {
    throw new Error('INVALID_SIGNED_TX_HEX: Chuỗi giao dịch đã ký không hợp lệ.');
  }

  const txBytes = new Uint8Array(cleanHex.length / 2);
  for (let i = 0; i < cleanHex.length; i += 2) {
    txBytes[i / 2] = parseInt(cleanHex.slice(i, i + 2), 16);
  }

  const endpoints = resolveSubmitEndpoints(config);
  const errors: string[] = [];

  for (let idx = 0; idx < endpoints.length; idx++) {
    const url = endpoints[idx];
    const isPrimary = idx === 0;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), config.timeoutMs ?? 20000);

    const headers: Record<string, string> = {
      'Content-Type': 'application/cbor',
      Accept: 'application/json',
    };
    if (isPrimary && config.apiKey && config.apiKey.trim().length > 0) {
      headers.Authorization = `Bearer ${config.apiKey.trim()}`;
    }

    try {
      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: txBytes,
        signal: controller.signal,
      });

      const text = await res.text();
      if (!res.ok) {
        const errMsg = `SUBMIT_TX_FAILED (${res.status} @ ${url}): ${text.slice(0, 300)}`;
        if (idx < endpoints.length - 1 && isRetryableSubmitError(res.status, text)) {
          errors.push(errMsg);
          continue;
        }
        throw new Error(errMsg);
      }

      let txHash = '';
      try {
        const parsed = JSON.parse(text);
        if (typeof parsed === 'string') {
          txHash = parsed;
        } else if (Array.isArray(parsed) && typeof parsed[0] === 'string') {
          txHash = parsed[0];
        } else if (parsed && typeof parsed.txHash === 'string') {
          txHash = parsed.txHash;
        }
      } catch {
        txHash = text.replace(/^"+|"+$/g, '').trim();
      }

      if (!/^[0-9a-f]{64}$/i.test(txHash)) {
        throw new Error(`SUBMIT_TX_INVALID_RESPONSE: Node trả về txHash không hợp lệ (${String(txHash).slice(0, 80)}).`);
      }

      return {
        txHash: txHash.toLowerCase(),
        submittedAtIso: new Date().toISOString(),
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (idx < endpoints.length - 1 && !msg.startsWith('SUBMIT_TX_FAILED')) {
        errors.push(`SUBMIT_NETWORK_ERROR (@ ${url}): ${msg}`);
        continue;
      }
      if (errors.length > 0) {
        throw new Error(`${errors.join(' | ')} | ${msg}`);
      }
      throw err;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  throw new Error(errors.join(' | ') || 'SUBMIT_TX_FAILED: Không có endpoint submit khả dụng.');
}