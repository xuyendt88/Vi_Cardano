import { decodeBech32, inspectCardanoAddressBech32 } from './bech32Address.ts';
import {
  bech32AddressToHex,
  encodeBalanceValueCborHex,
  encodeUtxosToCip30HexList,
  extractWitnessSetHexFromSignedTx,
  inspectExtensionSignedQr,
  inspectRawTxForCip30,
  selectUtxosForCip30Amount,
  verifySignedTxWitnessesWebCrypto,
  type Cip30OwnWalletContext,
  type Cip30RawTxInspection,
} from './cardanoTxCbor.ts';
import { deriveAccountAddressPoolPure, parseAccountXpubInputPure } from './xpubDerive.ts';
import {
  createAsyncMutex,
  createProfilePinRecord,
  needsPinRehash,
  verifyProfilePin,
  type StoredProfilePinRecord,
} from './profileLock.ts';
import type { RawTxQrPayload } from '../../src/core/transaction.ts';
import {
  assertSafeNodeUrl,
  fetchAddressesUtxos,
  submitSignedTransaction,
} from '../../src/services/cardanoNode.ts';

export interface WatchOnlyProfile {
  network: 'mainnet' | 'testnet';
  baseAddress: string;
  stakeAddress: string;
  accountXpub?: string;
  customNodeUrl?: string;
}

export interface ApprovedOriginEntry {
  origin: string;
  approvedAtIso: string;
}

export interface ProfileLockStatus {
  hasPin: boolean;
  isUnlocked: boolean;
  unlockExpiresAtMs?: number;
  failedAttempts: number;
  lockoutUntilMs?: number;
}

export interface PendingApprovalState {
  id: string;
  kind: 'ENABLE' | 'SIGN_TX';
  origin: string;
  network: 'mainnet' | 'testnet';
  createdAtIso: string;
  rawTxPayload?: RawTxQrPayload;
  txInspection?: Cip30RawTxInspection;
}

type InternalUiRequest =
  | { type: 'PING' }
  | { type: 'GET_WATCH_PROFILE' }
  | { type: 'SET_WATCH_PROFILE'; profile: WatchOnlyProfile; pin?: string }
  | { type: 'GET_PROFILE_LOCK_STATUS' }
  | { type: 'SET_PROFILE_PIN'; currentPin?: string; newPin: string }
  | { type: 'UNLOCK_PROFILE'; pin: string }
  | { type: 'LOCK_PROFILE' }
  | { type: 'CLEAR_PROFILE_PIN'; currentPin: string }
  | { type: 'GET_APPROVED_ORIGINS' }
  | { type: 'REVOKE_ORIGIN'; origin: string }
  | { type: 'GET_PENDING_APPROVAL' }
  | {
      type: 'RESOLVE_PENDING_APPROVAL';
      id: string;
      approved: boolean;
      signedQrJson?: string;
      reason?: string;
    };

type ContentBridgeRequest =
  | { type: 'CIP30_IS_ENABLED' }
  | { type: 'CIP30_ENABLE' }
  | {
      type: 'CIP30_API_CALL';
      method: string;
      args?: unknown[];
    };

const STORAGE_KEY_PROFILE = 'vi_cardano_watch_profile_v1';
const STORAGE_KEY_ORIGINS = 'vi_cardano_approved_origins_v1';
const STORAGE_KEY_PENDING = 'vi_cardano_pending_approval_v1';
const STORAGE_KEY_PROFILE_PIN = 'vi_cardano_profile_pin_v1';
const STORAGE_KEY_UNLOCK_UNTIL = 'vi_cardano_profile_unlock_until_v1';
const PENDING_APPROVAL_TTL_MS = 5 * 60 * 1000;
const PROFILE_UNLOCK_TTL_MS = 10 * 60 * 1000;

const FORBIDDEN_SECRET_KEYS = new Set([
  'mnemonic',
  'seed',
  'seedphrase',
  'privatekey',
  'rootkey',
  'signingkey',
  'passphrase',
  'spendsecretkey',
  'shieldedspendkey',
  'zsk',
  'secretkey',
  'entropyhex',
]);

let activeApprovalMeta: PendingApprovalState | null = null;
let activeApprovalResolver:
  | ((result: { ok: boolean; value?: unknown; code?: number; info?: string }) => void)
  | null = null;
let activeApprovalTimeout: ReturnType<typeof setTimeout> | null = null;
let approvalSlotReserved = false;
const lastRejectedOriginAt = new Map<string, number>();
const withPinMutex = createAsyncMutex();
const withApprovalMutex = createAsyncMutex();

function containsForbiddenSecretField(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object') return false;
  if (Array.isArray(obj)) {
    return obj.some((item) => containsForbiddenSecretField(item));
  }
  for (const [key, val] of Object.entries(obj as Record<string, unknown>)) {
    if (FORBIDDEN_SECRET_KEYS.has(key.trim().toLowerCase())) return true;
    if (val && typeof val === 'object' && containsForbiddenSecretField(val)) {
      return true;
    }
  }
  return false;
}

function resolveProfileWatchContext(profile: WatchOnlyProfile): {
  watchAddresses: string[];
  ownContext: Cip30OwnWalletContext;
  pathByAddress: Record<string, { role: 0 | 1; addressIndex: number }>;
} {
  if (profile.accountXpub) {
    const pool = deriveAccountAddressPoolPure(profile.accountXpub, profile.network, 20);
    const watchAddresses = Array.from(
      new Set([profile.baseAddress, ...pool.addresses].filter(Boolean))
    );
    return {
      watchAddresses,
      pathByAddress: pool.pathByAddress,
      ownContext: {
        ownedAddresses: watchAddresses,
        ownedPaymentKeyHashes: pool.paymentKeyHashes,
        expectedStakeKeyHashHex: pool.stakeKeyHashHex,
        pathByAddress: pool.pathByAddress,
      },
    };
  }

  const decodedBase = decodeBech32(profile.baseAddress);
  const baseCheck = inspectCardanoAddressBech32(profile.baseAddress, profile.network);
  const payHashes: string[] = [];
  if (decodedBase && decodedBase.bytes.length === 57) {
    payHashes.push(
      Array.from(decodedBase.bytes.slice(1, 29))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
    );
  }
  return {
    watchAddresses: [profile.baseAddress].filter(Boolean),
    pathByAddress: {},
    ownContext: {
      ownedAddresses: [profile.baseAddress],
      ownedPaymentKeyHashes: payHashes,
      expectedStakeKeyHashHex: baseCheck.stakeKeyHashHex,
    },
  };
}

function getSessionArea(): chrome.storage.StorageArea {
  return chrome.storage.session ?? chrome.storage.local;
}

async function setPendingApproval(state: PendingApprovalState | null): Promise<void> {
  activeApprovalMeta = state;
  const area = getSessionArea();
  if (state) {
    await area.set({ [STORAGE_KEY_PENDING]: state });
  } else if (area.remove) {
    await area.remove(STORAGE_KEY_PENDING);
  } else {
    await area.set({ [STORAGE_KEY_PENDING]: null });
  }
}

async function getPendingApproval(): Promise<PendingApprovalState | null> {
  let pending = activeApprovalMeta;
  if (!pending) {
    const res = await getSessionArea().get([STORAGE_KEY_PENDING]);
    pending = (res[STORAGE_KEY_PENDING] as PendingApprovalState | undefined) ?? null;
  }
  if (!pending) return null;

  const createdMs = Date.parse(pending.createdAtIso);
  if (!Number.isFinite(createdMs) || Date.now() - createdMs > PENDING_APPROVAL_TTL_MS) {
    clearPendingResolver();
    await setPendingApproval(null);
    return null;
  }

  return pending;
}

function extractSenderOrigin(sender: chrome.runtime.MessageSender): string | null {
  const rawUrl = sender.origin || sender.url || sender.tab?.url;
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    if (
      parsed.protocol !== 'https:' &&
      !(
        parsed.protocol === 'http:' &&
        (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
      )
    ) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

async function loadWatchProfile(): Promise<WatchOnlyProfile | null> {
  const res = await chrome.storage.local.get([STORAGE_KEY_PROFILE]);
  return (res[STORAGE_KEY_PROFILE] as WatchOnlyProfile | undefined) ?? null;
}

async function loadProfilePinRecord(): Promise<StoredProfilePinRecord | null> {
  const res = await chrome.storage.local.get([STORAGE_KEY_PROFILE_PIN]);
  return (res[STORAGE_KEY_PROFILE_PIN] as StoredProfilePinRecord | undefined) ?? null;
}

async function saveProfilePinRecord(record: StoredProfilePinRecord | null): Promise<void> {
  if (record) {
    await chrome.storage.local.set({ [STORAGE_KEY_PROFILE_PIN]: record });
  } else if (chrome.storage.local.remove) {
    await chrome.storage.local.remove(STORAGE_KEY_PROFILE_PIN);
  } else {
    await chrome.storage.local.set({ [STORAGE_KEY_PROFILE_PIN]: null });
  }
}

async function getSessionUnlockUntil(): Promise<number> {
  const res = await getSessionArea().get([STORAGE_KEY_UNLOCK_UNTIL]);
  const val = Number(res[STORAGE_KEY_UNLOCK_UNTIL] ?? 0);
  return Number.isFinite(val) ? val : 0;
}

async function setSessionUnlockUntil(untilMs: number | null): Promise<void> {
  const area = getSessionArea();
  if (untilMs && untilMs > Date.now()) {
    await area.set({ [STORAGE_KEY_UNLOCK_UNTIL]: untilMs });
  } else if (area.remove) {
    await area.remove(STORAGE_KEY_UNLOCK_UNTIL);
  } else {
    await area.set({ [STORAGE_KEY_UNLOCK_UNTIL]: 0 });
  }
}

async function getProfileLockStatus(): Promise<ProfileLockStatus> {
  const record = await loadProfilePinRecord();
  if (!record) {
    return {
      hasPin: false,
      isUnlocked: true,
      failedAttempts: 0,
    };
  }
  const now = Date.now();
  const unlockUntil = await getSessionUnlockUntil();
  const isUnlocked = unlockUntil > now;
  if (!isUnlocked && unlockUntil > 0) {
    await setSessionUnlockUntil(null);
  }
  return {
    hasPin: true,
    isUnlocked,
    unlockExpiresAtMs: isUnlocked ? unlockUntil : undefined,
    failedAttempts: record.failedAttempts || 0,
    lockoutUntilMs:
      record.lockoutUntilMs && record.lockoutUntilMs > now
        ? record.lockoutUntilMs
        : undefined,
  };
}

function isSameWatchProfile(a: WatchOnlyProfile | null, b: WatchOnlyProfile): boolean {
  if (!a) return false;
  return (
    a.network === b.network &&
    a.baseAddress === b.baseAddress &&
    a.stakeAddress === b.stakeAddress &&
    (a.accountXpub ?? '') === (b.accountXpub ?? '') &&
    (a.customNodeUrl ?? '') === (b.customNodeUrl ?? '')
  );
}

async function authorizeProfileMutation(
  inlinePin?: string
): Promise<{ authorized: boolean; error?: string }> {
  return withPinMutex(async () => {
    const record = await loadProfilePinRecord();
    if (!record) {
      return { authorized: true };
    }

    const now = Date.now();
    const unlockUntil = await getSessionUnlockUntil();
    if (unlockUntil > now && !inlinePin) {
      return { authorized: true };
    }

    const check = await verifyProfilePin(inlinePin ?? '', record, now);
    if (check.updatedRecord !== record) {
      await saveProfilePinRecord(check.updatedRecord);
    }
    if (!check.ok) {
      return { authorized: false, error: check.reason };
    }

    if (needsPinRehash(check.updatedRecord)) {
      const upgraded = await createProfilePinRecord(inlinePin ?? '');
      await saveProfilePinRecord(upgraded);
    }

    await setSessionUnlockUntil(now + PROFILE_UNLOCK_TTL_MS);
    return { authorized: true };
  });
}

async function loadApprovedOrigins(): Promise<ApprovedOriginEntry[]> {
  const res = await chrome.storage.local.get([STORAGE_KEY_ORIGINS]);
  const list = res[STORAGE_KEY_ORIGINS];
  return Array.isArray(list) ? (list as ApprovedOriginEntry[]) : [];
}

async function saveApprovedOrigin(origin: string): Promise<void> {
  const list = await loadApprovedOrigins();
  if (!list.some((item) => item.origin === origin)) {
    list.push({ origin, approvedAtIso: new Date().toISOString() });
    await chrome.storage.local.set({ [STORAGE_KEY_ORIGINS]: list });
  }
}

async function revokeApprovedOrigin(origin: string): Promise<ApprovedOriginEntry[]> {
  const list = await loadApprovedOrigins();
  const next = list.filter((item) => item.origin !== origin);
  await chrome.storage.local.set({ [STORAGE_KEY_ORIGINS]: next });
  return next;
}

async function openApprovalWindow(): Promise<void> {
  try {
    if (chrome.windows && typeof chrome.windows.create === 'function') {
      await chrome.windows.create({
        url: chrome.runtime.getURL('popup.html?approval=1'),
        type: 'popup',
        width: 425,
        height: 660,
        focused: true,
      });
    }
  } catch {
    // Fallback: user can open the extension popup directly to see pending approval
  }
}

function clearPendingResolver(): void {
  if (activeApprovalTimeout) {
    clearTimeout(activeApprovalTimeout);
    activeApprovalTimeout = null;
  }
  activeApprovalResolver = null;
  approvalSlotReserved = false;
}

async function tryAcquireApprovalSlot(): Promise<boolean> {
  return withApprovalMutex(async () => {
    if (approvalSlotReserved || activeApprovalResolver) {
      return false;
    }
    const existing = await getPendingApproval();
    if (existing) {
      return false;
    }
    approvalSlotReserved = true;
    return true;
  });
}

function startPendingApproval(
  meta: PendingApprovalState
): Promise<{ ok: boolean; value?: unknown; code?: number; info?: string }> {
  return new Promise((resolve) => {
    activeApprovalMeta = meta;
    activeApprovalResolver = resolve;
    activeApprovalTimeout = setTimeout(() => {
      const resolver = activeApprovalResolver;
      clearPendingResolver();
      void setPendingApproval(null);
      resolver?.({
        ok: false,
        code: 2,
        info: 'Yêu cầu xác nhận dApp đã hết hạn (timeout 5 phút).',
      });
    }, PENDING_APPROVAL_TTL_MS);

    void setPendingApproval(meta)
      .then(() => {
        void openApprovalWindow();
      })
      .catch(() => {
        const resolver = activeApprovalResolver;
        clearPendingResolver();
        resolver?.({
          ok: false,
          code: -1,
          info: 'INTERNAL_STORAGE_ERROR: Không thể lưu trạng thái phê duyệt.',
        });
      });
  });
}

chrome.runtime.onInstalled.addListener((details) => {
  void details;
});

// Giữ Service Worker MV3 không ngủ giữa chừng trong lúc người dùng đang quét QR 1 ↔ QR 2 trên Ví Lạnh
const keepAlivePorts = new Set<chrome.runtime.Port>();
if (chrome.runtime.onConnect && typeof chrome.runtime.onConnect.addListener === 'function') {
  chrome.runtime.onConnect.addListener((port) => {
    if (port.name !== 'vi-cardano-keepalive') return;
    keepAlivePorts.add(port);
    port.onMessage.addListener((msg) => {
      if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'HEARTBEAT') {
        try {
          port.postMessage({ ok: true, pongAt: Date.now() });
        } catch {
          // Port may have already closed
        }
      }
    });
    port.onDisconnect.addListener(() => {
      keepAlivePorts.delete(port);
    });
  });
}

function isTrustedExtensionPopupSender(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id && sender.id !== chrome.runtime.id) {
    return false;
  }
  const popupUrl =
    typeof chrome.runtime?.getURL === 'function'
      ? chrome.runtime.getURL('popup.html')
      : '';
  if (!sender.tab) {
    return !sender.url || !popupUrl || sender.url.startsWith(popupUrl);
  }
  if (!popupUrl) {
    return false;
  }
  const parsedPopupUrl = new URL(popupUrl);
  const expectedOrigin = `${parsedPopupUrl.protocol}//${parsedPopupUrl.host}`;
  const effectiveUrl =
    typeof sender.url === 'string' && sender.url
      ? sender.url
      : typeof sender.tab.url === 'string'
        ? sender.tab.url
        : '';
  const senderUrlOk = effectiveUrl.startsWith(popupUrl);
  const senderOriginOk = !sender.origin || sender.origin === expectedOrigin;
  return senderUrlOk && senderOriginOk;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Chỉ chấp nhận message từ chính extension này
  if (sender.id && sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: 'UNAUTHORIZED_SENDER' });
    return false;
  }

  const req = message as (InternalUiRequest | ContentBridgeRequest) | undefined;
  if (!req || typeof req.type !== 'string') {
    sendResponse({ ok: false, error: 'INVALID_REQUEST' });
    return false;
  }

  const isExtensionPage = isTrustedExtensionPopupSender(sender);

  // =========================================================================
  // 1) Internal Extension Popup RPCs (CHỈ từ popup.html, KHÔNG từ tab/content)
  // =========================================================================
  if (
    req.type === 'PING' ||
    req.type === 'GET_WATCH_PROFILE' ||
    req.type === 'SET_WATCH_PROFILE' ||
    req.type === 'GET_PROFILE_LOCK_STATUS' ||
    req.type === 'SET_PROFILE_PIN' ||
    req.type === 'UNLOCK_PROFILE' ||
    req.type === 'LOCK_PROFILE' ||
    req.type === 'CLEAR_PROFILE_PIN' ||
    req.type === 'GET_APPROVED_ORIGINS' ||
    req.type === 'REVOKE_ORIGIN' ||
    req.type === 'GET_PENDING_APPROVAL' ||
    req.type === 'RESOLVE_PENDING_APPROVAL'
  ) {
    if (!isExtensionPage) {
      sendResponse({ ok: false, error: 'FORBIDDEN_TAB_CALL' });
      return false;
    }

    if (req.type === 'PING') {
      sendResponse({
        ok: true,
        mode: 'WATCH_ONLY',
        hasPrivateKeys: false,
        manifestVersion: 3,
        timestampIso: new Date().toISOString(),
      });
      return false;
    }

    if (req.type === 'GET_WATCH_PROFILE') {
      void loadWatchProfile().then((profile) => {
        sendResponse({ ok: true, profile });
      });
      return true;
    }

    if (req.type === 'SET_WATCH_PROFILE') {
      if (containsForbiddenSecretField(req.profile)) {
        sendResponse({
          ok: false,
          error: 'SECURITY_POLICY_VIOLATION: Watch-only extension không được lưu secret/seed.',
        });
        return false;
      }

      const network: 'mainnet' | 'testnet' =
        req.profile?.network === 'mainnet' ? 'mainnet' : 'testnet';
      let baseAddress = String(req.profile?.baseAddress ?? '').trim();
      let stakeAddress = String(req.profile?.stakeAddress ?? '').trim();
      let accountXpub = String(req.profile?.accountXpub ?? '').trim();
      let customNodeUrl = String(req.profile?.customNodeUrl ?? '').trim();

      if (accountXpub) {
        try {
          const parsedXpub = parseAccountXpubInputPure(accountXpub);
          accountXpub = parsedXpub.xPubBech32;
          const pool = deriveAccountAddressPoolPure(accountXpub, network, 1);
          if (!baseAddress) baseAddress = pool.primaryBaseAddress;
          if (!stakeAddress) stakeAddress = pool.stakeAddress;
        } catch (err) {
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'INVALID_ACCOUNT_XPUB',
          });
          return false;
        }
      }

      if (baseAddress) {
        const baseCheck = inspectCardanoAddressBech32(baseAddress, network);
        if (!baseCheck.valid) {
          sendResponse({
            ok: false,
            error: `INVALID_BASE_ADDRESS: ${baseCheck.reason ?? 'Địa chỉ không hợp lệ.'}`,
          });
          return false;
        }
        if (!stakeAddress && baseCheck.derivedStakeAddress) {
          stakeAddress = baseCheck.derivedStakeAddress;
        }
      }

      if (stakeAddress) {
        const stakeCheck = inspectCardanoAddressBech32(stakeAddress, network);
        if (!stakeCheck.valid || stakeCheck.kind !== 'REWARD') {
          sendResponse({
            ok: false,
            error: `INVALID_STAKE_ADDRESS: ${stakeCheck.reason ?? 'Stake address không hợp lệ.'}`,
          });
          return false;
        }
      }

      if (customNodeUrl) {
        try {
          customNodeUrl = assertSafeNodeUrl(customNodeUrl);
        } catch (err) {
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'INSECURE_NODE_URL',
          });
          return false;
        }
      }

      const sanitized: WatchOnlyProfile = {
        network,
        baseAddress,
        stakeAddress,
        accountXpub: accountXpub || undefined,
        customNodeUrl: customNodeUrl || undefined,
      };

      void (async () => {
        const existingProfile = await loadWatchProfile();
        if (!isSameWatchProfile(existingProfile, sanitized)) {
          const auth = await authorizeProfileMutation(
            typeof req.pin === 'string' ? req.pin : undefined
          );
          if (!auth.authorized) {
            sendResponse({
              ok: false,
              error:
                auth.error ??
                'PIN_REQUIRED: Hồ sơ đang khóa — hãy mở khóa bằng PIN trước khi sửa Watch-Only Profile.',
            });
            return;
          }
        }
        await chrome.storage.local.set({ [STORAGE_KEY_PROFILE]: sanitized });
        sendResponse({ ok: true, profile: sanitized });
      })();
      return true;
    }

    if (req.type === 'GET_PROFILE_LOCK_STATUS') {
      void getProfileLockStatus().then((lockStatus) => {
        sendResponse({ ok: true, lockStatus });
      });
      return true;
    }

    if (req.type === 'SET_PROFILE_PIN') {
      void withPinMutex(async () => {
        try {
          const existing = await loadProfilePinRecord();
          if (existing) {
            const check = await verifyProfilePin(String(req.currentPin ?? ''), existing);
            if (check.updatedRecord !== existing) {
              await saveProfilePinRecord(check.updatedRecord);
            }
            if (!check.ok) {
              sendResponse({ ok: false, error: check.reason ?? 'INVALID_CURRENT_PIN' });
              return;
            }
          }
          const nextRecord = await createProfilePinRecord(String(req.newPin ?? ''));
          await saveProfilePinRecord(nextRecord);
          await setSessionUnlockUntil(Date.now() + PROFILE_UNLOCK_TTL_MS);
          const lockStatus = await getProfileLockStatus();
          sendResponse({ ok: true, lockStatus });
        } catch (err) {
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'SET_PROFILE_PIN_FAILED',
          });
        }
      });
      return true;
    }

    if (req.type === 'UNLOCK_PROFILE') {
      void withPinMutex(async () => {
        const record = await loadProfilePinRecord();
        if (!record) {
          const lockStatus = await getProfileLockStatus();
          sendResponse({ ok: true, lockStatus });
          return;
        }
        const rawPin = String(req.pin ?? '');
        const check = await verifyProfilePin(rawPin, record);
        if (check.updatedRecord !== record) {
          await saveProfilePinRecord(check.updatedRecord);
        }
        if (!check.ok) {
          const lockStatus = await getProfileLockStatus();
          sendResponse({
            ok: false,
            error: check.reason ?? 'INVALID_PROFILE_PIN',
            lockStatus,
          });
          return;
        }
        if (needsPinRehash(check.updatedRecord)) {
          const upgraded = await createProfilePinRecord(rawPin);
          await saveProfilePinRecord(upgraded);
        }
        await setSessionUnlockUntil(Date.now() + PROFILE_UNLOCK_TTL_MS);
        const lockStatus = await getProfileLockStatus();
        sendResponse({ ok: true, lockStatus });
      });
      return true;
    }

    if (req.type === 'LOCK_PROFILE') {
      void withPinMutex(async () => {
        await setSessionUnlockUntil(null);
        const lockStatus = await getProfileLockStatus();
        sendResponse({ ok: true, lockStatus });
      });
      return true;
    }

    if (req.type === 'CLEAR_PROFILE_PIN') {
      void withPinMutex(async () => {
        const record = await loadProfilePinRecord();
        if (record) {
          const check = await verifyProfilePin(String(req.currentPin ?? ''), record);
          if (check.updatedRecord !== record) {
            await saveProfilePinRecord(check.updatedRecord);
          }
          if (!check.ok) {
            sendResponse({ ok: false, error: check.reason ?? 'INVALID_CURRENT_PIN' });
            return;
          }
        }
        await saveProfilePinRecord(null);
        await setSessionUnlockUntil(null);
        const lockStatus = await getProfileLockStatus();
        sendResponse({ ok: true, lockStatus });
      });
      return true;
    }

    if (req.type === 'GET_APPROVED_ORIGINS') {
      void loadApprovedOrigins().then((origins) => {
        sendResponse({ ok: true, origins });
      });
      return true;
    }

    if (req.type === 'REVOKE_ORIGIN') {
      void revokeApprovedOrigin(String(req.origin ?? '')).then((origins) => {
        sendResponse({ ok: true, origins });
      });
      return true;
    }

    if (req.type === 'GET_PENDING_APPROVAL') {
      void getPendingApproval().then((pending) => {
        sendResponse({ ok: true, pending });
      });
      return true;
    }

    if (req.type === 'RESOLVE_PENDING_APPROVAL') {
      void (async () => {
        const pending = await getPendingApproval();
        if (!pending || pending.id !== req.id) {
          sendResponse({ ok: false, error: 'PENDING_REQUEST_NOT_FOUND' });
          return;
        }

        const resolver = activeApprovalResolver;

        if (!req.approved) {
          lastRejectedOriginAt.set(pending.origin, Date.now());
          clearPendingResolver();
          await setPendingApproval(null);
          resolver?.({
            ok: false,
            code: 2,
            info: req.reason || 'Người dùng đã từ chối yêu cầu dApp.',
          });
          sendResponse({ ok: true });
          return;
        }

        if (pending.kind === 'ENABLE') {
          await saveApprovedOrigin(pending.origin);
          clearPendingResolver();
          await setPendingApproval(null);
          resolver?.({ ok: true, value: true });
          sendResponse({ ok: true });
          return;
        }

        // pending.kind === 'SIGN_TX'
        if (!pending.txInspection?.canColdWalletSign || !pending.rawTxPayload) {
          sendResponse({
            ok: false,
            error:
              pending.txInspection?.coldWalletBlockReasons?.[0] ??
              'SECURITY_POLICY_VIOLATION: Giao dịch bị chặn chống ký mù, không được phép phát QR hoặc ký.',
          });
          return;
        }

        const signedQrJson = String(req.signedQrJson ?? '').trim();
        const check = inspectExtensionSignedQr(signedQrJson, {
          expectedNetwork: pending.network,
          expectedTxBodyHashHex: pending.rawTxPayload?.txBodyHashHex,
        });
        if (!check.valid || !check.signedTxHex) {
          sendResponse({
            ok: false,
            error: check.reason ?? 'QR 2 không hợp lệ hoặc không khớp Tx Hash.',
          });
          return;
        }

        try {
          const sigCheck = await verifySignedTxWitnessesWebCrypto(check.signedTxHex);
          if (!sigCheck.valid) {
            sendResponse({
              ok: false,
              error: sigCheck.reason ?? 'Chữ ký Ed25519 của QR 2 không hợp lệ.',
            });
            return;
          }
          const { witnessSetHex } = extractWitnessSetHexFromSignedTx(
            check.signedTxHex,
            pending.rawTxPayload?.txBodyHashHex,
            pending.network
          );
          clearPendingResolver();
          await setPendingApproval(null);
          resolver?.({ ok: true, value: witnessSetHex });
          sendResponse({ ok: true });
        } catch (err) {
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'WITNESS_EXTRACT_FAILED',
          });
        }
      })();
      return true;
    }
  }

  // =========================================================================
  // 2) CIP-30 Bridge RPCs (từ contentScript.ts với sender.origin xác thực)
  // =========================================================================
  const senderOrigin = extractSenderOrigin(sender);
  if (!senderOrigin) {
    sendResponse({
      ok: false,
      code: -3,
      info: 'ORIGIN_NOT_ALLOWED: Chỉ hỗ trợ HTTPS hoặc http://localhost.',
    });
    return false;
  }

  if (req.type === 'CIP30_IS_ENABLED') {
    void loadApprovedOrigins().then((list) => {
      const enabled = list.some((item) => item.origin === senderOrigin);
      sendResponse({ ok: true, value: enabled });
    });
    return true;
  }

  if (req.type === 'CIP30_ENABLE') {
    void (async () => {
      const profile = await loadWatchProfile();
      if (!profile?.baseAddress) {
        sendResponse({
          ok: false,
          code: -4,
          info: 'Chưa cấu hình Base Address Watch-Only trong popup Vi_Cardano.',
        });
        return;
      }

      const approved = await loadApprovedOrigins();
      if (approved.some((item) => item.origin === senderOrigin)) {
        sendResponse({ ok: true, value: true });
        return;
      }

      // Chống spam popup sau khi từ chối
      const lastReject = lastRejectedOriginAt.get(senderOrigin) ?? 0;
      if (Date.now() - lastReject < 1500) {
        sendResponse({
          ok: false,
          code: 2,
          info: 'RATE_LIMITED: Vui lòng chờ trước khi gửi lại yêu cầu kết nối.',
        });
        return;
      }

      const acquired = await tryAcquireApprovalSlot();
      if (!acquired) {
        sendResponse({
          ok: false,
          code: 2,
          info: 'Đang có một yêu cầu dApp khác chờ xử lý trong Vi_Cardano.',
        });
        return;
      }

      const result = await startPendingApproval({
        id: `${Date.now()}-${Math.random().toString(16).slice(2, 10)}`,
        kind: 'ENABLE',
        origin: senderOrigin,
        network: profile.network,
        createdAtIso: new Date().toISOString(),
      });
      sendResponse(result);
    })();
    return true;
  }

  if (req.type === 'CIP30_API_CALL') {
    void (async () => {
      const approved = await loadApprovedOrigins();
      if (!approved.some((item) => item.origin === senderOrigin)) {
        sendResponse({
          ok: false,
          code: -4,
          info: 'Origin chưa được cấp quyền CIP-30. Hãy gọi enable() trước.',
        });
        return;
      }

      const profile = await loadWatchProfile();
      if (!profile?.baseAddress) {
        sendResponse({
          ok: false,
          code: -4,
          info: 'Chưa cấu hình địa chỉ Watch-Only trong Vi_Cardano.',
        });
        return;
      }

      const method = req.method;
      const args = Array.isArray(req.args) ? req.args : [];
      const nodeCfg = {
        network: profile.network,
        baseUrl: profile.customNodeUrl,
      };

      try {
        if (method === 'getNetworkId') {
          sendResponse({ ok: true, value: profile.network === 'mainnet' ? 1 : 0 });
          return;
        }
        if (method === 'getUsedAddresses') {
          sendResponse({ ok: true, value: [bech32AddressToHex(profile.baseAddress)] });
          return;
        }
        if (method === 'getUnusedAddresses') {
          sendResponse({ ok: true, value: [] });
          return;
        }
        if (method === 'getChangeAddress') {
          if (profile.accountXpub) {
            const pool = deriveAccountAddressPoolPure(profile.accountXpub, profile.network, 1);
            const changeZero = pool.addresses[1] || profile.baseAddress;
            sendResponse({ ok: true, value: bech32AddressToHex(changeZero) });
            return;
          }
          sendResponse({ ok: true, value: bech32AddressToHex(profile.baseAddress) });
          return;
        }
        if (method === 'getRewardAddresses') {
          sendResponse({
            ok: true,
            value: profile.stakeAddress
              ? [bech32AddressToHex(profile.stakeAddress)]
              : [],
          });
          return;
        }
        if (method === 'getCollateral') {
          sendResponse({ ok: true, value: [] });
          return;
        }
        if (method === 'getBalance') {
          const { watchAddresses } = resolveProfileWatchContext(profile);
          const utxos = await fetchAddressesUtxos(nodeCfg, watchAddresses);
          sendResponse({ ok: true, value: encodeBalanceValueCborHex(utxos) });
          return;
        }
        if (method === 'getUtxos') {
          const { watchAddresses } = resolveProfileWatchContext(profile);
          const utxos = await fetchAddressesUtxos(nodeCfg, watchAddresses);
          const selected = selectUtxosForCip30Amount(utxos, args[0]);
          if (selected === null) {
            sendResponse({ ok: true, value: null });
            return;
          }
          let encoded = encodeUtxosToCip30HexList(selected);
          const paginate = args[1] as { page?: number; limit?: number } | undefined;
          if (
            paginate &&
            typeof paginate.page === 'number' &&
            typeof paginate.limit === 'number' &&
            paginate.limit > 0
          ) {
            const start = paginate.page * paginate.limit;
            encoded = encoded.slice(start, start + paginate.limit);
          }
          sendResponse({ ok: true, value: encoded });
          return;
        }
        if (method === 'signData') {
          sendResponse({
            ok: false,
            code: 3,
            info: 'Vi_Cardano Watch-Only (A4) chưa hỗ trợ ký thông điệp CIP-8 trên Ví Lạnh.',
          });
          return;
        }
        if (method === 'signTx') {
          const txHex = typeof args[0] === 'string' ? args[0].trim() : '';
          if (!txHex) {
            sendResponse({ ok: false, code: 1, info: 'Thiếu txHex để ký.' });
            return;
          }

          const acquired = await tryAcquireApprovalSlot();
          if (!acquired) {
            sendResponse({
              ok: false,
              code: 2,
              info: 'Đang có yêu cầu ký khác đang chờ trong Vi_Cardano.',
            });
            return;
          }

          try {
            const { watchAddresses, ownContext, pathByAddress } =
              resolveProfileWatchContext(profile);
            const inspection = inspectRawTxForCip30(txHex, profile.network, ownContext);

            const requiredWitnessPaths: Array<{ role: 0 | 1 | 2; addressIndex: number }> = [];
            const seenPaths = new Set<string>();
            const pushPath = (role: 0 | 1 | 2, addressIndex: number) => {
              const key = `${role}/${addressIndex}`;
              if (!seenPaths.has(key)) {
                seenPaths.add(key);
                requiredWitnessPaths.push({ role, addressIndex });
              }
            };

            if (
              inspection.canColdWalletSign &&
              profile.accountXpub &&
              inspection.inputRefs &&
              inspection.inputRefs.length > 0
            ) {
              try {
                const utxos = await fetchAddressesUtxos(nodeCfg, watchAddresses);
                const addrByOutRef = new Map<string, string>();
                for (const u of utxos) {
                  addrByOutRef.set(`${u.txHashHex.toLowerCase()}:${u.index}`, u.address);
                }
                for (const ref of inspection.inputRefs) {
                  const addr = addrByOutRef.get(
                    `${ref.txHashHex.toLowerCase()}:${ref.index}`
                  );
                  const mapped = addr ? pathByAddress[addr] : undefined;
                  if (mapped) {
                    pushPath(mapped.role, mapped.addressIndex);
                  }
                }
              } catch {
                // Nếu node tạm lỗi khi dApp gọi signTx offline test, giữ hành vi ký mặc định an toàn
              }
            }

            if (
              inspection.canColdWalletSign &&
              (inspection.hasWithdrawals ||
                inspection.certificates.some((c) => c.type !== 'STAKE_REGISTRATION'))
            ) {
              pushPath(2, 0);
            }

            const rawTxPayload: RawTxQrPayload | undefined = inspection.canColdWalletSign
              ? {
                  kind: 'CARDANO_RAW_TX',
                  network: profile.network,
                  rawTxHex: inspection.rawTxHex,
                  txBodyHashHex: inspection.txBodyHashHex,
                  feeLovelace: inspection.feeLovelace,
                  ttlSlot: inspection.ttlSlot ?? 0,
                  createdAtIso: new Date().toISOString(),
                  ...(requiredWitnessPaths.length > 0 ? { requiredWitnessPaths } : {}),
                }
              : undefined;

            const result = await startPendingApproval({
              id: `${Date.now()}-${Math.random().toString(16).slice(2, 10)}`,
              kind: 'SIGN_TX',
              origin: senderOrigin,
              network: profile.network,
              createdAtIso: new Date().toISOString(),
              rawTxPayload,
              txInspection: inspection,
            });
            sendResponse(result);
            return;
          } catch (err) {
            clearPendingResolver();
            throw err;
          }
        }
        if (method === 'submitTx') {
          const signedHex = typeof args[0] === 'string' ? args[0].trim() : '';
          if (!signedHex) {
            sendResponse({ ok: false, code: 1, info: 'Thiếu signedTx hex.' });
            return;
          }
          // Xác minh toán học chữ ký Ed25519 qua WebCrypto & kiểm tra đúng mạng trước khi phát sóng
          const sigCheck = await verifySignedTxWitnessesWebCrypto(signedHex);
          if (!sigCheck.valid) {
            sendResponse({
              ok: false,
              code: 1,
              info: sigCheck.reason ?? 'Chữ ký Ed25519 của giao dịch không hợp lệ.',
            });
            return;
          }
          extractWitnessSetHexFromSignedTx(signedHex, undefined, profile.network);
          const submitted = await submitSignedTransaction(nodeCfg, signedHex);
          sendResponse({ ok: true, value: submitted.txHash });
          return;
        }

        sendResponse({ ok: false, code: -1, info: `UNSUPPORTED_CIP30_METHOD: ${method}` });
      } catch (err) {
        sendResponse({
          ok: false,
          code: -1,
          info: err instanceof Error ? err.message : 'CIP30_EXECUTION_ERROR',
        });
      }
    })();
    return true;
  }

  sendResponse({ ok: false, error: 'UNSUPPORTED_MESSAGE_TYPE' });
  return false;
});
