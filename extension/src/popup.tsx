import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  CardanoNetwork,
  inspectCardanoAddressBech32,
} from './bech32Address';
import type {
  ApprovedOriginEntry,
  PendingApprovalState,
  ProfileLockStatus,
  WatchOnlyProfile,
} from './background';
import {
  ExtensionStakingAction,
  buildExtensionRawTransaction,
  inspectExtensionSignedQr,
  normalizeDRepTargetPure,
  normalizePoolKeyHashHex,
  verifySignedTxWitnessesWebCrypto,
} from './cardanoTxCbor';
import { deriveAccountAddressPoolPure } from './xpubDerive';
import { ExtensionQrView } from './qrSvg';
import {
  MultiPartQrAssembler,
  isMultiPartQrFrame,
} from '../../src/security/multiPartQr';
import type {
  ProtocolParamsInput,
  RawTxQrPayload,
  UtxoAssetItem,
} from '../../src/core/transaction';
import {
  fetchHotWalletSnapshot,
  submitSignedTransaction,
  type HotWalletSnapshot,
} from '../../src/services/cardanoNode';
import {
  localizeNotice,
  setWalletLanguage,
  tr,
  useWalletLanguage,
  type WalletLanguage,
} from '../../src/i18n/walletI18n';
import {
  computeAddressVisualFingerprint,
  detectAddressPoisoningLookalike,
} from '../../src/security/addressVisualGuard';

type PopupTab = 'WALLET' | 'TRANSFER' | 'STAKING' | 'BROADCAST';
type StakingMode = 'REGISTER' | 'DELEGATE' | 'VOTE_DELEGATE' | 'WITHDRAW' | 'DEREGISTER';

interface AggregatedAsset {
  policyIdHex: string;
  assetNameHex: string;
  displayName: string;
  totalAmount: string;
}

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue?: string }>>;
}

const DEFAULT_PROTOCOL_PARAMS: ProtocolParamsInput = {
  minFeeA: '44',
  minFeeB: '155381',
  poolDepositLovelace: '500000000',
  keyDepositLovelace: '2000000',
  maxValueSize: 5000,
  maxTxSize: 16384,
  coinsPerUtxoByte: '4310',
};

function formatLovelaceToAda(lovelaceStr?: string): string {
  if (!lovelaceStr || !/^\d+$/.test(lovelaceStr)) return '0';
  const val = BigInt(lovelaceStr);
  const whole = val / 1_000_000n;
  const frac = (val % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

function adaStringToLovelaceStr(adaStr: string): string {
  const cleaned = adaStr.trim();
  if (!/^\d+(\.\d{1,6})?$/.test(cleaned)) {
    throw new Error('Số ADA không hợp lệ (tối đa 6 chữ số thập phân).');
  }
  const [whole, frac = ''] = cleaned.split('.');
  const lovelace = BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, '0'));
  if (lovelace <= 0n) {
    throw new Error('Số ADA phải lớn hơn 0.');
  }
  return lovelace.toString();
}

function decodeAssetNameHex(hex: string): string {
  if (!hex) return '(empty)';
  try {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
    }
    const isAscii = bytes.every((b) => b >= 0x20 && b <= 0x7e);
    if (isAscii) {
      return new TextDecoder().decode(bytes);
    }
  } catch {
    // fallback hex
  }
  return `0x${hex}`;
}

function AddressHighlightHtml({ address }: { address: string }) {
  const fp = computeAddressVisualFingerprint(address);
  if (!fp.cleanAddress) return null;
  const tagBadge = (
    <span
      style={{
        display: 'inline-block',
        marginLeft: 5,
        padding: '0 5px',
        borderRadius: 999,
        fontSize: 9,
        fontWeight: 800,
        fontFamily: 'monospace',
        background: fp.badgeBg,
        border: `1px solid ${fp.badgeBorder}`,
        color: fp.badgeText,
      }}
    >
      #{fp.tag4}
    </span>
  );
  if (!fp.isLong) {
    return (
      <>
        <span style={{ color: '#fde68a', fontWeight: 700, fontFamily: 'monospace' }}>{fp.head}</span>
        {tagBadge}
      </>
    );
  }
  return (
    <span style={{ fontFamily: 'monospace', wordBreak: 'break-all', fontSize: 10 }}>
      <span style={{ color: '#fde68a', fontWeight: 800, background: '#451a03', padding: '0 2px', borderRadius: 3 }}>
        {fp.head}
      </span>
      <span style={{ color: '#94a3b8' }}>{fp.beforeMid}</span>
      <span style={{ color: '#bae6fd', fontWeight: 800, background: '#0c4a6e', padding: '0 2px', borderRadius: 3 }}>
        {fp.mid}
      </span>
      <span style={{ color: '#94a3b8' }}>{fp.afterMid}</span>
      <span style={{ color: '#fde68a', fontWeight: 800, background: '#451a03', padding: '0 2px', borderRadius: 3 }}>
        {fp.tail}
      </span>
      {tagBadge}
    </span>
  );
}

function sendBgMessage<TReq, TRes>(req: TReq): Promise<TRes> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage<TReq, TRes>(req, (res) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message ?? 'RUNTIME_ERROR'));
        return;
      }
      resolve(res);
    });
  });
}

function createQrDetector(): BarcodeDetectorLike | null {
  const g = globalThis as unknown as {
    BarcodeDetector?: new (opts: { formats: string[] }) => BarcodeDetectorLike;
  };
  if (typeof g.BarcodeDetector === 'function') {
    try {
      return new g.BarcodeDetector({ formats: ['qr_code'] });
    } catch {
      return null;
    }
  }
  return null;
}

const PopupApp: React.FC = () => {
  const [lang, setLang] = useWalletLanguage();
  const [activeTab, setActiveTab] = useState<PopupTab>('WALLET');
  const [network, setNetwork] = useState<CardanoNetwork>('testnet');
  const [baseAddress, setBaseAddress] = useState<string>('');
  const [stakeAddress, setStakeAddress] = useState<string>('');
  const [accountXpub, setAccountXpub] = useState<string>('');
  const [customNodeUrl, setCustomNodeUrl] = useState<string>('');
  const [apiKey, setApiKey] = useState<string>('');
  const [showNodeConfig, setShowNodeConfig] = useState<boolean>(false);

  // Profile PIN Lock & Anti-Tamper Overwrite Guard
  const [savedProfile, setSavedProfile] = useState<WatchOnlyProfile | null>(null);
  const [lockStatus, setLockStatus] = useState<ProfileLockStatus | null>(null);
  const [pinUnlockInput, setPinUnlockInput] = useState<string>('');
  const [pinCurrentInput, setPinCurrentInput] = useState<string>('');
  const [pinNewInput, setPinNewInput] = useState<string>('');
  const [pinConfirmInput, setPinConfirmInput] = useState<string>('');
  const [pinStatusMsg, setPinStatusMsg] = useState<string>('');
  const [pinErrorMsg, setPinErrorMsg] = useState<string>('');
  const [overwriteConfirmed, setOverwriteConfirmed] = useState<boolean>(false);

  const [snapshot, setSnapshot] = useState<HotWalletSnapshot | null>(null);
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [statusMsg, setStatusMsg] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string>('');
  const [swStatus, setSwStatus] = useState<string>('Đang kiểm tra MV3...');

  // Tab Transfer state
  const [recipientAddr, setRecipientAddr] = useState<string>('');
  const [sendAdaInput, setSendAdaInput] = useState<string>('');
  const [selectedTokenKey, setSelectedTokenKey] = useState<string>('');
  const [sendTokenQtyInput, setSendTokenQtyInput] = useState<string>('');
  const [ttlSlotInput, setTtlSlotInput] = useState<string>('');

  // Tab Staking state
  const [stakingMode, setStakingMode] = useState<StakingMode>('DELEGATE');
  const [poolIdInput, setPoolIdInput] = useState<string>('');
  const [drepTargetInput, setDrepTargetInput] = useState<string>('ABSTAIN');
  const [withdrawAdaInput, setWithdrawAdaInput] = useState<string>('');

  // Shared QR1 -> QR2 -> Broadcast flow state
  const [rawTxPayload, setRawTxPayload] = useState<RawTxQrPayload | null>(null);
  const [txBuildError, setTxBuildError] = useState<string>('');
  const [copiedQr1, setCopiedQr1] = useState<boolean>(false);

  const [qr2Input, setQr2Input] = useState<string>('');
  const [qr2Status, setQr2Status] = useState<string>('');
  const [qr2Error, setQr2Error] = useState<string>('');
  const [verifiedSignedTxHex, setVerifiedSignedTxHex] = useState<string>('');
  const [verifiedTxHash, setVerifiedTxHash] = useState<string>('');
  const [verifiedWitnessCount, setVerifiedWitnessCount] = useState<number>(0);

  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [submittedTxHash, setSubmittedTxHash] = useState<string>('');
  const [submitError, setSubmitError] = useState<string>('');

  // CIP-30 dApp approval & Origin Binding state
  const [pendingApproval, setPendingApproval] = useState<PendingApprovalState | null>(null);
  const [approvedOrigins, setApprovedOrigins] = useState<ApprovedOriginEntry[]>([]);
  const [dappQr2Input, setDappQr2Input] = useState<string>('');
  const [dappQr2Status, setDappQr2Status] = useState<string>('');
  const [dappApprovalError, setDappApprovalError] = useState<string>('');
  const [dappCopiedQr1, setDappCopiedQr1] = useState<boolean>(false);
  const [dappWebcamActive, setDappWebcamActive] = useState<boolean>(false);

  // Webcam scanner state
  const [webcamActive, setWebcamActive] = useState<boolean>(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const assemblerRef = useRef<MultiPartQrAssembler>(new MultiPartQrAssembler());
  const dappVideoRef = useRef<HTMLVideoElement | null>(null);
  const dappStreamRef = useRef<MediaStream | null>(null);
  const dappAssemblerRef = useRef<MultiPartQrAssembler>(new MultiPartQrAssembler());

  const clearTxFlow = useCallback(() => {
    setRawTxPayload(null);
    setTxBuildError('');
    setCopiedQr1(false);
    setQr2Status('');
    setQr2Error('');
    setVerifiedSignedTxHex('');
    setVerifiedTxHash('');
    setVerifiedWitnessCount(0);
    setSubmittedTxHash('');
    setSubmitError('');
    assemblerRef.current.reset();
  }, []);

  const stopWebcam = useCallback(() => {
    setWebcamActive(false);
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
  }, []);

  const stopDappWebcam = useCallback(() => {
    setDappWebcamActive(false);
    if (dappStreamRef.current) {
      dappStreamRef.current.getTracks().forEach((t) => t.stop());
      dappStreamRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      stopWebcam();
      stopDappWebcam();
    };
  }, [stopWebcam, stopDappWebcam]);

  // Giữ MV3 Service Worker hoạt động suốt quá trình cửa sổ phê duyệt dApp đang mở
  useEffect(() => {
    if (!pendingApproval || typeof chrome.runtime.connect !== 'function') {
      return;
    }
    let port: chrome.runtime.Port | null = null;
    let timer: ReturnType<typeof setInterval> | null = null;
    try {
      port = chrome.runtime.connect({ name: 'vi-cardano-keepalive' });
      timer = setInterval(() => {
        try {
          port?.postMessage({ type: 'HEARTBEAT' });
        } catch {
          // ignore closed port
        }
      }, 20_000);
    } catch {
      port = null;
    }
    return () => {
      if (timer) clearInterval(timer);
      try {
        port?.disconnect();
      } catch {
        // ignore
      }
    };
  }, [pendingApproval]);

  const refreshCip30State = useCallback(() => {
    void sendBgMessage<
      { type: 'GET_PENDING_APPROVAL' },
      { ok: boolean; pending?: PendingApprovalState | null }
    >({ type: 'GET_PENDING_APPROVAL' })
      .then((res) => {
        if (res?.ok) {
          setPendingApproval(res.pending ?? null);
        }
      })
      .catch(() => {});

    void sendBgMessage<
      { type: 'GET_APPROVED_ORIGINS' },
      { ok: boolean; origins?: ApprovedOriginEntry[] }
    >({ type: 'GET_APPROVED_ORIGINS' })
      .then((res) => {
        if (res?.ok && Array.isArray(res.origins)) {
          setApprovedOrigins(res.origins);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    void sendBgMessage<
      { type: 'PING' },
      { ok: boolean; mode?: string; hasPrivateKeys?: boolean }
    >({ type: 'PING' })
      .then((res) => {
        if (res?.ok) {
          setSwStatus(`MV3 OK • ${res.mode} • hasPrivateKeys=${String(res.hasPrivateKeys)}`);
        } else {
          setSwStatus('MV3 chưa sẵn sàng');
        }
      })
      .catch(() => setSwStatus('Lỗi kết nối MV3'));

    void sendBgMessage<
      { type: 'GET_WATCH_PROFILE' },
      { ok: boolean; profile?: WatchOnlyProfile | null }
    >({ type: 'GET_WATCH_PROFILE' })
      .then((res) => {
        if (res?.ok && res.profile) {
          setSavedProfile(res.profile);
          setNetwork(res.profile.network);
          setBaseAddress(res.profile.baseAddress);
          setStakeAddress(res.profile.stakeAddress);
          setAccountXpub(res.profile.accountXpub ?? '');
          setCustomNodeUrl(res.profile.customNodeUrl ?? '');
        }
      })
      .catch(() => {});

    void sendBgMessage<
      { type: 'GET_PROFILE_LOCK_STATUS' },
      { ok: boolean; lockStatus?: ProfileLockStatus }
    >({ type: 'GET_PROFILE_LOCK_STATUS' })
      .then((res) => {
        if (res?.ok && res.lockStatus) {
          setLockStatus(res.lockStatus);
        }
      })
      .catch(() => {});

    refreshCip30State();
  }, [refreshCip30State]);

  const xpubInspection = useMemo(() => {
    if (!accountXpub.trim()) return null;
    try {
      const pool = deriveAccountAddressPoolPure(accountXpub, network, 20);
      return { valid: true as const, pool };
    } catch (err) {
      return {
        valid: false as const,
        reason: err instanceof Error ? err.message : 'Account xPub không hợp lệ.',
      };
    }
  }, [accountXpub, network]);

  const baseInspection = useMemo(() => {
    if (!baseAddress.trim()) return null;
    return inspectCardanoAddressBech32(baseAddress, network);
  }, [baseAddress, network]);

  const recipientInspection = useMemo(() => {
    if (!recipientAddr.trim()) return null;
    return inspectCardanoAddressBech32(recipientAddr, network);
  }, [recipientAddr, network]);

  const recipientPoisonWarning = useMemo(() => {
    if (!recipientAddr.trim()) return null;
    const known = [
      baseAddress,
      stakeAddress,
      ...(xpubInspection?.valid ? xpubInspection.pool.addresses : []),
      ...(snapshot?.utxos.map((u) => u.address) ?? []),
    ].filter(Boolean);
    const res = detectAddressPoisoningLookalike(recipientAddr, known);
    return res.isSuspiciousLookalike ? res : null;
  }, [recipientAddr, baseAddress, stakeAddress, xpubInspection, snapshot]);

  const poolValidation = useMemo(() => {
    if (!poolIdInput.trim()) return null;
    try {
      const hex = normalizePoolKeyHashHex(poolIdInput);
      return { valid: true, hex };
    } catch (err) {
      return {
        valid: false,
        reason: err instanceof Error ? err.message : 'Pool ID không hợp lệ.',
      };
    }
  }, [poolIdInput]);

  const drepValidation = useMemo(() => {
    if (!drepTargetInput.trim()) return null;
    try {
      const norm = normalizeDRepTargetPure(drepTargetInput);
      return { valid: true as const, ...norm };
    } catch (err) {
      return {
        valid: false as const,
        reason: err instanceof Error ? err.message : 'DRep target không hợp lệ.',
      };
    }
  }, [drepTargetInput]);

  const effectiveStakeAddress = useMemo(() => {
    if (stakeAddress.trim()) return stakeAddress.trim();
    return baseInspection?.valid ? baseInspection.derivedStakeAddress ?? '' : '';
  }, [stakeAddress, baseInspection]);

  const totalAda = useMemo(() => {
    if (!snapshot) return '0';
    let sum = 0n;
    for (const u of snapshot.utxos) {
      if (/^\d+$/.test(u.coinLovelace)) {
        sum += BigInt(u.coinLovelace);
      }
    }
    return formatLovelaceToAda(sum.toString());
  }, [snapshot]);

  const aggregatedAssets = useMemo<AggregatedAsset[]>(() => {
    if (!snapshot) return [];
    const map = new Map<string, { policyIdHex: string; assetNameHex: string; amount: bigint }>();
    for (const u of snapshot.utxos) {
      if (!u.assets) continue;
      for (const a of u.assets) {
        const key = `${a.policyIdHex}:${a.assetNameHex}`;
        const prev = map.get(key);
        const qty = /^\d+$/.test(a.amount) ? BigInt(a.amount) : 0n;
        if (prev) {
          prev.amount += qty;
        } else {
          map.set(key, {
            policyIdHex: a.policyIdHex,
            assetNameHex: a.assetNameHex,
            amount: qty,
          });
        }
      }
    }
    return Array.from(map.values()).map((item) => ({
      policyIdHex: item.policyIdHex,
      assetNameHex: item.assetNameHex,
      displayName: decodeAssetNameHex(item.assetNameHex),
      totalAmount: item.amount.toString(),
    }));
  }, [snapshot]);

  const handleBaseAddressChange = (val: string) => {
    setBaseAddress(val);
    setErrorMsg('');
    setOverwriteConfirmed(false);
    clearTxFlow();
    const check = inspectCardanoAddressBech32(val, network);
    if (check.valid && check.derivedStakeAddress) {
      setStakeAddress(check.derivedStakeAddress);
    }
  };

  const handleAccountXpubChange = (val: string) => {
    setAccountXpub(val);
    setErrorMsg('');
    setOverwriteConfirmed(false);
    clearTxFlow();
    if (!val.trim()) return;
    try {
      const pool = deriveAccountAddressPoolPure(val, network, 1);
      setBaseAddress(pool.primaryBaseAddress);
      setStakeAddress(pool.stakeAddress);
    } catch {
      // Wait for user to finish pasting/typing
    }
  };

  const isProfileLocked = Boolean(lockStatus?.hasPin && !lockStatus.isUnlocked);

  const criticalOverwrite = useMemo(() => {
    if (!savedProfile) return null;
    const xpubChanged =
      Boolean((savedProfile.accountXpub ?? '').trim()) &&
      (savedProfile.accountXpub ?? '').trim() !== accountXpub.trim();
    const nodeChanged =
      (savedProfile.customNodeUrl ?? '').trim() !== customNodeUrl.trim() &&
      Boolean((savedProfile.customNodeUrl ?? '').trim() || customNodeUrl.trim());
    if (!xpubChanged && !nodeChanged) return null;
    return {
      xpubChanged,
      nodeChanged,
      oldXpub: savedProfile.accountXpub ?? '',
      newXpub: accountXpub.trim(),
      oldNode: savedProfile.customNodeUrl || '(Mặc định Koios)',
      newNode: customNodeUrl.trim() || '(Mặc định Koios)',
    };
  }, [savedProfile, accountXpub, customNodeUrl]);

  const handleUnlockProfile = async () => {
    setPinErrorMsg('');
    setPinStatusMsg('');
    const res = await sendBgMessage<
      { type: 'UNLOCK_PROFILE'; pin: string },
      { ok: boolean; error?: string; lockStatus?: ProfileLockStatus }
    >({ type: 'UNLOCK_PROFILE', pin: pinUnlockInput });
    if (res?.lockStatus) setLockStatus(res.lockStatus);
    if (!res?.ok) {
      setPinErrorMsg(res?.error ?? 'Mã PIN không đúng.');
      return;
    }
    setPinUnlockInput('');
    setPinStatusMsg('Đã mở khóa chỉnh sửa hồ sơ (tự khóa lại sau 10 phút).');
  };

  const handleLockProfileNow = async () => {
    setPinErrorMsg('');
    setPinStatusMsg('');
    const res = await sendBgMessage<
      { type: 'LOCK_PROFILE' },
      { ok: boolean; lockStatus?: ProfileLockStatus }
    >({ type: 'LOCK_PROFILE' });
    if (res?.lockStatus) setLockStatus(res.lockStatus);
    if (savedProfile) {
      setNetwork(savedProfile.network);
      setBaseAddress(savedProfile.baseAddress);
      setStakeAddress(savedProfile.stakeAddress);
      setAccountXpub(savedProfile.accountXpub ?? '');
      setCustomNodeUrl(savedProfile.customNodeUrl ?? '');
      setOverwriteConfirmed(false);
    }
    setPinStatusMsg('Đã khóa hồ sơ Watch-Only.');
  };

  const handleSetProfilePin = async () => {
    setPinErrorMsg('');
    setPinStatusMsg('');
    if (pinNewInput !== pinConfirmInput) {
      setPinErrorMsg('Xác nhận PIN mới không khớp.');
      return;
    }
    const res = await sendBgMessage<
      { type: 'SET_PROFILE_PIN'; currentPin?: string; newPin: string },
      { ok: boolean; error?: string; lockStatus?: ProfileLockStatus }
    >({
      type: 'SET_PROFILE_PIN',
      currentPin: lockStatus?.hasPin ? pinCurrentInput : undefined,
      newPin: pinNewInput,
    });
    if (!res?.ok) {
      setPinErrorMsg(res?.error ?? 'Không thể đặt PIN.');
      return;
    }
    if (res.lockStatus) setLockStatus(res.lockStatus);
    setPinCurrentInput('');
    setPinNewInput('');
    setPinConfirmInput('');
    setPinStatusMsg('Đã lưu mã PIN bảo vệ hồ sơ bằng PBKDF2-SHA256!');
  };

  const handleClearProfilePin = async () => {
    setPinErrorMsg('');
    setPinStatusMsg('');
    const res = await sendBgMessage<
      { type: 'CLEAR_PROFILE_PIN'; currentPin: string },
      { ok: boolean; error?: string; lockStatus?: ProfileLockStatus }
    >({
      type: 'CLEAR_PROFILE_PIN',
      currentPin: pinCurrentInput,
    });
    if (!res?.ok) {
      setPinErrorMsg(res?.error ?? 'Không thể gỡ PIN.');
      return;
    }
    if (res.lockStatus) setLockStatus(res.lockStatus);
    setPinCurrentInput('');
    setPinStatusMsg('Đã gỡ mã PIN khỏi hồ sơ Watch-Only.');
  };

  const handleNetworkSwitch = (next: CardanoNetwork) => {
    if (next === network) return;
    setNetwork(next);
    setSnapshot(null);
    setStatusMsg('');
    setErrorMsg('');
    setTtlSlotInput('');
    clearTxFlow();
    stopWebcam();
    if (accountXpub.trim()) {
      try {
        const pool = deriveAccountAddressPoolPure(accountXpub, next, 1);
        setBaseAddress(pool.primaryBaseAddress);
        setStakeAddress(pool.stakeAddress);
      } catch {
        // ignore invalid xpub
      }
    }
  };

  const handleSaveAndSync = useCallback(async () => {
    try {
      setErrorMsg('');
      const cleanBase = baseAddress.trim();
      const baseCheck = inspectCardanoAddressBech32(cleanBase, network);
      if (!baseCheck.valid) {
        throw new Error(baseCheck.reason ?? 'Base Address không hợp lệ.');
      }

      const cleanStake = effectiveStakeAddress.trim();
      if (cleanStake) {
        const stakeCheck = inspectCardanoAddressBech32(cleanStake, network);
        if (!stakeCheck.valid || stakeCheck.kind !== 'REWARD') {
          throw new Error(stakeCheck.reason ?? 'Stake Address không hợp lệ.');
        }
      }

      if (criticalOverwrite && !overwriteConfirmed) {
        throw new Error(
          'Vui lòng tích xác nhận thay đổi Account xPub / URL Node bên dưới trước khi lưu.'
        );
      }

      const trimmedNodeUrl = customNodeUrl.trim();
      if (trimmedNodeUrl && typeof chrome !== 'undefined' && chrome.permissions?.request) {
        let nodeOriginPattern: string;
        try {
          const parsedNode = new URL(trimmedNodeUrl);
          const isHttps = parsedNode.protocol === 'https:';
          const isLoopback =
            parsedNode.protocol === 'http:' &&
            (parsedNode.hostname === 'localhost' || parsedNode.hostname === '127.0.0.1');
          if (!isHttps && !isLoopback) {
            throw new Error(
              'Custom Node URL chỉ chấp nhận https:// (hoặc http://localhost / http://127.0.0.1 khi phát triển).'
            );
          }
          nodeOriginPattern = `${parsedNode.origin}/*`;
        } catch (urlErr) {
          throw urlErr instanceof Error
            ? urlErr
            : new Error('Custom Node URL không đúng định dạng URL.');
        }

        const alreadyGranted = chrome.permissions.contains
          ? await chrome.permissions.contains({ origins: [nodeOriginPattern] })
          : false;
        if (!alreadyGranted) {
          const granted = await chrome.permissions.request({
            origins: [nodeOriginPattern],
          });
          if (!granted) {
            throw new Error(
              `Trình duyệt chưa được cấp quyền truy cập tới ${nodeOriginPattern}. Vui lòng chấp thuận quyền mạng cho Custom Node.`
            );
          }
        }
      }

      setIsSyncing(true);
      setStatusMsg('Đang lưu cấu hình & đồng bộ dữ liệu từ Node...');

      const saveRes = await sendBgMessage<
        { type: 'SET_WATCH_PROFILE'; profile: WatchOnlyProfile },
        { ok: boolean; profile?: WatchOnlyProfile; error?: string }
      >({
        type: 'SET_WATCH_PROFILE',
        profile: {
          network,
          baseAddress: cleanBase,
          stakeAddress: cleanStake,
          accountXpub: accountXpub.trim() || undefined,
          customNodeUrl: customNodeUrl.trim() || undefined,
        },
      });

      if (!saveRes?.ok) {
        throw new Error(saveRes?.error ?? 'Không thể lưu cấu hình Watch-Only.');
      }
      if (saveRes.profile) {
        setSavedProfile(saveRes.profile);
        setOverwriteConfirmed(false);
      }

      const watchAddresses = xpubInspection?.valid
        ? xpubInspection.pool.addresses
        : undefined;

      const fetched = await fetchHotWalletSnapshot(
        {
          network,
          baseUrl: customNodeUrl.trim() || undefined,
          apiKey: apiKey.trim() || undefined,
        },
        cleanBase,
        {
          stakeAddress: cleanStake || undefined,
          addresses: watchAddresses,
        }
      );

      setSnapshot(fetched);
      setTtlSlotInput(String(fetched.recommendedTtlSlot));
      if (
        !withdrawAdaInput.trim() &&
        fetched.stakingInfo?.availableRewardsLovelace &&
        /^\d+$/.test(fetched.stakingInfo.availableRewardsLovelace) &&
        BigInt(fetched.stakingInfo.availableRewardsLovelace) > 0n
      ) {
        setWithdrawAdaInput(formatLovelaceToAda(fetched.stakingInfo.availableRewardsLovelace));
      }
      setStatusMsg(
        `Đã đồng bộ ${fetched.utxos.length} UTXO${
          watchAddresses ? ` (trên ${watchAddresses.length} địa chỉ)` : ''
        } • Slot ${fetched.currentSlot}`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Đồng bộ thất bại.');
      setStatusMsg('');
    } finally {
      setIsSyncing(false);
    }
  }, [
    accountXpub,
    xpubInspection,
    baseAddress,
    effectiveStakeAddress,
    network,
    customNodeUrl,
    apiKey,
    withdrawAdaInput,
    criticalOverwrite,
    overwriteConfirmed,
  ]);

  const qr1JsonString = useMemo(() => {
    return rawTxPayload ? JSON.stringify(rawTxPayload) : '';
  }, [rawTxPayload]);

  const handleBuildTransferQr1 = () => {
    try {
      setTxBuildError('');
      clearTxFlow();
      if (!snapshot || snapshot.utxos.length === 0) {
        throw new Error('Chưa có UTXO khả dụng. Hãy vào tab Ví bấm "Lưu & Đồng bộ Node" trước.');
      }
      const ttl = Number(ttlSlotInput.trim() || snapshot.recommendedTtlSlot);
      const amountLovelace = adaStringToLovelaceStr(sendAdaInput);

      const assetsToSend: UtxoAssetItem[] = [];
      if (selectedTokenKey) {
        const pickedAsset = aggregatedAssets.find(
          (a) => `${a.policyIdHex}:${a.assetNameHex}` === selectedTokenKey
        );
        if (!pickedAsset) {
          throw new Error('Token vừa chọn không còn tồn tại trong UTXO.');
        }
        const cleanQty = sendTokenQtyInput.trim();
        if (!/^\d+$/.test(cleanQty) || BigInt(cleanQty) <= 0n) {
          throw new Error('Số lượng Native Token gửi phải là số nguyên dương.');
        }
        if (BigInt(cleanQty) > BigInt(pickedAsset.totalAmount)) {
          throw new Error(
            `Không đủ ${pickedAsset.displayName} (${cleanQty} > ${pickedAsset.totalAmount}).`
          );
        }
        assetsToSend.push({
          policyIdHex: pickedAsset.policyIdHex,
          assetNameHex: pickedAsset.assetNameHex,
          amount: cleanQty,
        });
      }

      const effectiveChangeAddr = xpubInspection?.valid
        ? xpubInspection.pool.addresses[20] || baseAddress.trim()
        : baseAddress.trim();
      const effectivePathMap = xpubInspection?.valid
        ? xpubInspection.pool.pathByAddress
        : undefined;

      const built = buildExtensionRawTransaction({
        network,
        changeAddress: effectiveChangeAddr,
        utxos: snapshot.utxos,
        outputs: [
          {
            recipientAddress: recipientAddr.trim(),
            amountLovelace,
            ...(assetsToSend.length > 0 ? { assets: assetsToSend } : {}),
          },
        ],
        protocolParams: snapshot.protocolParams ?? DEFAULT_PROTOCOL_PARAMS,
        ttlSlot: ttl,
        addressPathMap: effectivePathMap,
      });
      setRawTxPayload(built);
    } catch (err) {
      setTxBuildError(err instanceof Error ? err.message : 'Không thể dựng Raw Tx.');
    }
  };

  const handleBuildStakingQr1 = () => {
    try {
      setTxBuildError('');
      clearTxFlow();
      if (!snapshot || snapshot.utxos.length === 0) {
        throw new Error('Chưa có UTXO khả dụng. Hãy vào tab Ví bấm "Lưu & Đồng bộ Node" trước.');
      }
      if (!baseInspection?.valid || !baseInspection.stakeKeyHashHex) {
        throw new Error('Base Address chưa có Stake Key Hash hợp lệ.');
      }
      const ttl = Number(ttlSlotInput.trim() || snapshot.recommendedTtlSlot);
      let stakingAction: ExtensionStakingAction;

      if (stakingMode === 'REGISTER') {
        stakingAction = {
          kind: 'REGISTER',
          stakeKeyHashHex: baseInspection.stakeKeyHashHex,
        };
      } else if (stakingMode === 'DEREGISTER') {
        stakingAction = {
          kind: 'DEREGISTER',
          stakeKeyHashHex: baseInspection.stakeKeyHashHex,
        };
      } else if (stakingMode === 'DELEGATE') {
        stakingAction = {
          kind: 'DELEGATE',
          stakeKeyHashHex: baseInspection.stakeKeyHashHex,
          poolIdOrHashHex: poolIdInput.trim(),
        };
      } else if (stakingMode === 'VOTE_DELEGATE') {
        stakingAction = {
          kind: 'VOTE_DELEGATE',
          stakeKeyHashHex: baseInspection.stakeKeyHashHex,
          drepTarget: drepTargetInput.trim(),
        };
      } else {
        const rewardAddr = effectiveStakeAddress.trim();
        if (!rewardAddr) {
          throw new Error('Chưa có Stake / Reward Address để rút thưởng.');
        }
        stakingAction = {
          kind: 'WITHDRAW',
          rewardAddressBech32: rewardAddr,
          amountLovelace: adaStringToLovelaceStr(withdrawAdaInput),
        };
      }

      const effectiveChangeAddr = xpubInspection?.valid
        ? xpubInspection.pool.addresses[20] || baseAddress.trim()
        : baseAddress.trim();
      const effectivePathMap = xpubInspection?.valid
        ? xpubInspection.pool.pathByAddress
        : undefined;

      const built = buildExtensionRawTransaction({
        network,
        changeAddress: effectiveChangeAddr,
        utxos: snapshot.utxos,
        outputs: [],
        protocolParams: snapshot.protocolParams ?? DEFAULT_PROTOCOL_PARAMS,
        ttlSlot: ttl,
        stakingAction,
        addressPathMap: effectivePathMap,
      });
      setRawTxPayload(built);
    } catch (err) {
      setTxBuildError(
        err instanceof Error ? err.message : 'Không thể dựng Raw Tx Staking.'
      );
    }
  };

  const processQr2Text = useCallback(
    (rawText: string) => {
      setQr2Error('');
      const trimmed = rawText.trim();
      if (!trimmed) {
        setQr2Error('Dữ liệu QR 2 đang trống.');
        return false;
      }

      let finalJson = trimmed;
      if (isMultiPartQrFrame(trimmed)) {
        const res = assemblerRef.current.addFrame(trimmed);
        if (res.status === 'ERROR') {
          setQr2Error(res.error ?? 'Khung Animated QR không hợp lệ.');
          return false;
        }
        if (res.status === 'INCOMPLETE') {
          setQr2Status(
            `Đã nhận ${res.receivedCount}/${res.totalParts} khung Animated QR — quét tiếp khung còn lại...`
          );
          return false;
        }
        finalJson = res.completePayload ?? '';
      }

      const check = inspectExtensionSignedQr(finalJson, {
        expectedNetwork: network,
        expectedTxBodyHashHex: rawTxPayload?.txBodyHashHex,
      });

      if (!check.valid || !check.signedTxHex || !check.txHashHex) {
        setQr2Error(check.reason ?? 'Mã QR 2 không hợp lệ.');
        setQr2Status('');
        return false;
      }

      setVerifiedSignedTxHex(check.signedTxHex);
      setVerifiedTxHash(check.txHashHex);
      setVerifiedWitnessCount(check.witnessCount ?? 0);
      setQr2Status(
        `Đã xác thực QR 2 (${check.witnessCount} witness) — sẵn sàng phát sóng!`
      );
      stopWebcam();
      return true;
    },
    [network, rawTxPayload?.txBodyHashHex, stopWebcam]
  );

  const handleQr2ImageUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      setQr2Error('');
      const detector = createQrDetector();
      if (!detector) {
        throw new Error(
          'Trình duyệt hiện tại không bật BarcodeDetector API — hãy dán trực tiếp chuỗi JSON QR 2.'
        );
      }
      const bitmap = await createImageBitmap(file);
      const codes = await detector.detect(bitmap);
      bitmap.close();
      if (!codes.length || !codes[0].rawValue) {
        throw new Error('Không tìm thấy mã QR hợp lệ trong ảnh vừa chọn.');
      }
      setQr2Input(codes[0].rawValue);
      processQr2Text(codes[0].rawValue);
    } catch (err) {
      setQr2Error(err instanceof Error ? err.message : 'Không đọc được ảnh QR 2.');
    }
  };

  const handleToggleWebcam = async () => {
    if (webcamActive) {
      stopWebcam();
      return;
    }
    try {
      setQr2Error('');
      const detector = createQrDetector();
      if (!detector) {
        throw new Error('Trình duyệt chưa hỗ trợ BarcodeDetector API.');
      }
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      streamRef.current = stream;
      setWebcamActive(true);
      setQr2Status('Đang bật camera — đưa mã QR 2 trên Ví Lạnh vào khung...');

      setTimeout(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play();
        }
      }, 60);

      const scanLoop = async () => {
        if (!streamRef.current) return;
        if (videoRef.current && videoRef.current.readyState >= 2) {
          try {
            const codes = await detector.detect(videoRef.current);
            if (codes.length > 0 && codes[0].rawValue) {
              const done = processQr2Text(codes[0].rawValue);
              if (done) return;
            }
          } catch {
            // ignore transient frame error
          }
        }
        if (streamRef.current) {
          setTimeout(() => void scanLoop(), 350);
        }
      };
      setTimeout(() => void scanLoop(), 400);
    } catch (err) {
      stopWebcam();
      setQr2Error(
        err instanceof Error
          ? `Không mở được webcam trong popup (${err.message}). Bạn có thể tải ảnh QR hoặc dán chuỗi JSON.`
          : 'Không mở được webcam.'
      );
    }
  };

  const handleBroadcastSignedTx = async () => {
    try {
      setSubmitError('');
      if (!verifiedSignedTxHex) {
        throw new Error('Chưa có giao dịch đã ký hợp lệ.');
      }
      setIsSubmitting(true);
      const sigCheck = await verifySignedTxWitnessesWebCrypto(verifiedSignedTxHex);
      if (!sigCheck.valid) {
        throw new Error(sigCheck.reason ?? 'Chữ ký Ed25519 của QR 2 không hợp lệ.');
      }
      const res = await submitSignedTransaction(
        {
          network,
          baseUrl: customNodeUrl.trim() || undefined,
          apiKey: apiKey.trim() || undefined,
        },
        verifiedSignedTxHex
      );
      setSubmittedTxHash(res.txHash || verifiedTxHash);
      setQr2Status(`Đã phát sóng thành công lúc ${res.submittedAtIso}!`);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Phát sóng thất bại.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const processDappQr2Text = useCallback(
    (rawText: string) => {
      if (!pendingApproval) return false;
      setDappApprovalError('');
      const trimmed = rawText.trim();
      if (!trimmed) {
        setDappQr2Status('');
        return false;
      }

      let finalJson = trimmed;
      if (isMultiPartQrFrame(trimmed)) {
        const res = dappAssemblerRef.current.addFrame(trimmed);
        if (res.status === 'ERROR') {
          setDappApprovalError(res.error ?? 'Khung Animated QR 2 không hợp lệ.');
          setDappQr2Status('');
          return false;
        }
        if (res.status === 'INCOMPLETE') {
          setDappQr2Status(
            `Đã ghép ${res.receivedCount}/${res.totalParts} khung Animated QR 2 — quét tiếp khung còn lại...`
          );
          return false;
        }
        finalJson = res.completePayload ?? '';
      }

      setDappQr2Input(finalJson);
      const check = inspectExtensionSignedQr(finalJson, {
        expectedNetwork: pendingApproval.network,
        expectedTxBodyHashHex: pendingApproval.rawTxPayload?.txBodyHashHex,
      });
      if (!check.valid) {
        setDappApprovalError(check.reason ?? 'QR 2 không hợp lệ hoặc không khớp Tx Hash.');
        setDappQr2Status('');
        return false;
      }

      setDappQr2Status(
        `Đã xác thực QR 2 (${check.witnessCount ?? 1} witness) — sẵn sàng trả về dApp!`
      );
      stopDappWebcam();
      return true;
    },
    [pendingApproval, stopDappWebcam]
  );

  const handleResolveDappApproval = async (approved: boolean) => {
    if (!pendingApproval) return;
    try {
      setDappApprovalError('');
      const res = await sendBgMessage<
        {
          type: 'RESOLVE_PENDING_APPROVAL';
          id: string;
          approved: boolean;
          signedQrJson?: string;
        },
        { ok: boolean; error?: string }
      >({
        type: 'RESOLVE_PENDING_APPROVAL',
        id: pendingApproval.id,
        approved,
        signedQrJson:
          approved && pendingApproval.kind === 'SIGN_TX'
            ? dappQr2Input.trim()
            : undefined,
      });

      if (!res?.ok) {
        setDappApprovalError(res?.error ?? 'Không thể xác nhận yêu cầu dApp.');
        return;
      }

      stopDappWebcam();
      dappAssemblerRef.current.reset();
      setPendingApproval(null);
      setDappQr2Input('');
      setDappQr2Status('');
      refreshCip30State();

      if (window.location.search.includes('approval=1')) {
        window.close();
      }
    } catch (err) {
      setDappApprovalError(
        err instanceof Error ? err.message : 'Lỗi xử lý yêu cầu dApp.'
      );
    }
  };

  const handleDappQr2ImageUpload = async (
    e: React.ChangeEvent<HTMLInputElement>
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      setDappApprovalError('');
      const detector = createQrDetector();
      if (!detector) {
        throw new Error('Trình duyệt không bật BarcodeDetector API.');
      }
      const bitmap = await createImageBitmap(file);
      const codes = await detector.detect(bitmap);
      bitmap.close();
      if (!codes.length || !codes[0].rawValue) {
        throw new Error('Không tìm thấy mã QR hợp lệ trong ảnh.');
      }
      processDappQr2Text(codes[0].rawValue);
    } catch (err) {
      setDappApprovalError(
        err instanceof Error ? err.message : 'Không đọc được ảnh QR 2.'
      );
    }
  };

  const handleToggleDappWebcam = async () => {
    if (dappWebcamActive) {
      stopDappWebcam();
      return;
    }
    try {
      setDappApprovalError('');
      const detector = createQrDetector();
      if (!detector) {
        throw new Error('Trình duyệt chưa hỗ trợ BarcodeDetector API.');
      }
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      dappStreamRef.current = stream;
      setDappWebcamActive(true);
      setDappQr2Status('Đang bật camera dApp — đưa mã QR 2 trên Ví Lạnh vào khung...');

      setTimeout(() => {
        if (dappVideoRef.current) {
          dappVideoRef.current.srcObject = stream;
          void dappVideoRef.current.play();
        }
      }, 60);

      const scanLoop = async () => {
        if (!dappStreamRef.current) return;
        if (dappVideoRef.current && dappVideoRef.current.readyState >= 2) {
          try {
            const codes = await detector.detect(dappVideoRef.current);
            if (codes.length > 0 && codes[0].rawValue) {
              const done = processDappQr2Text(codes[0].rawValue);
              if (done) return;
            }
          } catch {
            // ignore transient frame error
          }
        }
        if (dappStreamRef.current) {
          setTimeout(() => void scanLoop(), 350);
        }
      };
      setTimeout(() => void scanLoop(), 400);
    } catch (err) {
      stopDappWebcam();
      setDappApprovalError(
        err instanceof Error
          ? `Không mở được webcam (${err.message}). Bạn có thể tải ảnh QR hoặc dán JSON.`
          : 'Không mở được webcam.'
      );
    }
  };

  const handleRevokeOrigin = async (origin: string) => {
    const res = await sendBgMessage<
      { type: 'REVOKE_ORIGIN'; origin: string },
      { ok: boolean; origins?: ApprovedOriginEntry[] }
    >({ type: 'REVOKE_ORIGIN', origin });
    if (res?.ok && Array.isArray(res.origins)) {
      setApprovedOrigins(res.origins);
    }
  };

  const cardStyle: React.CSSProperties = {
    background: '#0f172a',
    border: '1px solid #1e293b',
    borderRadius: 10,
    padding: 10,
    display: 'flex',
    flexDirection: 'column',
    gap: 6,
  };

  const inputStyle: React.CSSProperties = {
    width: '100%',
    background: '#020617',
    color: '#f8fafc',
    border: '1px solid #334155',
    borderRadius: 6,
    padding: '7px 8px',
    fontSize: 11,
    fontFamily: 'monospace',
  };

  const tabBtnStyle = (tab: PopupTab): React.CSSProperties => ({
    flex: 1,
    padding: '6px 4px',
    borderRadius: 6,
    border: '1px solid #334155',
    background: activeTab === tab ? '#0369a1' : '#1e293b',
    color: '#f8fafc',
    fontSize: 11,
    fontWeight: 700,
    cursor: 'pointer',
    whiteSpace: 'nowrap',
  });

  const handleLanguageSwitch = useCallback(
    (nextLang: WalletLanguage) => {
      setLang(nextLang);
      try {
        void chrome?.storage?.local?.set?.({ vi_cardano_lang: nextLang });
      } catch {
        // ignore storage errors
      }
    },
    [setLang]
  );

  useEffect(() => {
    try {
      void chrome?.storage?.local?.get?.('vi_cardano_lang')?.then((res) => {
        const stored = res?.vi_cardano_lang;
        if (stored === 'vi' || stored === 'en') {
          setWalletLanguage(stored);
        }
      });
    } catch {
      // ignore storage errors
    }
  }, []);

  const explorerBaseUrl =
    network === 'mainnet'
      ? 'https://cardanoscan.io/transaction/'
      : 'https://preprod.cardanoscan.io/transaction/';

  return (
    <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
      {/* Header */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          borderBottom: '1px solid #1e293b',
          paddingBottom: 8,
          gap: 6,
          flexWrap: 'wrap',
        }}
      >
        <div>
          <div style={{ fontSize: 14, fontWeight: 700, color: '#f8fafc' }}>
            Vi_Cardano Watch-Only
          </div>
          <div style={{ fontSize: 10, color: '#94a3b8' }}>
            {tr(
              lang,
              'Chế độ chỉ xem • Anti-Blind-Signing & Animated QR',
              'Watch-Only • Anti-Blind-Signing & Animated QR'
            )}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
          <button
            type="button"
            onClick={() => handleNetworkSwitch('testnet')}
            style={{
              padding: '4px 8px',
              borderRadius: 6,
              border: '1px solid #334155',
              background: network === 'testnet' ? '#0f766e' : '#1e293b',
              color: '#fff',
              fontSize: 10,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            Preprod
          </button>
          <button
            type="button"
            onClick={() => handleNetworkSwitch('mainnet')}
            style={{
              padding: '4px 8px',
              borderRadius: 6,
              border: '1px solid #334155',
              background: network === 'mainnet' ? '#0f766e' : '#1e293b',
              color: '#fff',
              fontSize: 10,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            Mainnet
          </button>
          <button
            type="button"
            onClick={() => handleLanguageSwitch('vi')}
            style={{
              padding: '4px 6px',
              borderRadius: 6,
              border: '1px solid #334155',
              background: lang === 'vi' ? '#4338ca' : '#1e293b',
              color: '#fff',
              fontSize: 10,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            VI
          </button>
          <button
            type="button"
            onClick={() => handleLanguageSwitch('en')}
            style={{
              padding: '4px 6px',
              borderRadius: 6,
              border: '1px solid #334155',
              background: lang === 'en' ? '#4338ca' : '#1e293b',
              color: '#fff',
              fontSize: 10,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            EN
          </button>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div style={{ display: 'flex', gap: 4 }}>
        <button type="button" style={tabBtnStyle('WALLET')} onClick={() => setActiveTab('WALLET')}>
          {tr(lang, 'Ví', 'Wallet')}
        </button>
        <button type="button" style={tabBtnStyle('TRANSFER')} onClick={() => setActiveTab('TRANSFER')}>
          {tr(lang, 'Chuyển ADA', 'Transfer')}
        </button>
        <button type="button" style={tabBtnStyle('STAKING')} onClick={() => setActiveTab('STAKING')}>
          Staking
        </button>
        <button type="button" style={tabBtnStyle('BROADCAST')} onClick={() => setActiveTab('BROADCAST')}>
          {tr(lang, 'QR 2 & Gửi', 'QR 2 & Send')}
        </button>
      </div>

      {/* CIP-30 PENDING DAPP APPROVAL BANNER */}
      {pendingApproval && (
        <div
          style={{
            background: '#0f172a',
            border: '2px solid #0284c7',
            borderRadius: 10,
            padding: 10,
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <div style={{ fontSize: 12, fontWeight: 800, color: '#38bdf8' }}>
            {pendingApproval.kind === 'ENABLE'
              ? tr(lang, 'Yêu cầu kết nối dApp (CIP-30)', 'dApp Connection Request (CIP-30)')
              : tr(lang, 'Yêu cầu ký giao dịch dApp (CIP-30)', 'dApp Sign Tx Request (CIP-30)')}
          </div>
          <div style={{ fontSize: 11, color: '#e2e8f0', wordBreak: 'break-all' }}>
            {tr(lang, 'Trang web (Origin):', 'Website (Origin):')}{' '}
            <strong style={{ color: '#fde68a' }}>{pendingApproval.origin}</strong>
            <br />
            {tr(lang, 'Mạng:', 'Network:')} <strong>{pendingApproval.network.toUpperCase()}</strong>
          </div>

          {pendingApproval.kind === 'ENABLE' ? (
            <>
              <div style={{ fontSize: 10, color: '#cbd5e1', lineHeight: 1.45 }}>
                {tr(
                  lang,
                  '• dApp sẽ xem được địa chỉ công khai, số dư và danh sách UTXO (chỉ đọc).',
                  '• The dApp will be able to read your public addresses, balance, and UTXOs (read-only).'
                )}
                <br />
                {tr(
                  lang,
                  '• dApp không bao giờ tự ký được giao dịch — mọi giao dịch vẫn phải xuất QR 1 qua Ví Lạnh.',
                  '• The dApp can never sign automatically — every transaction requires QR 1 → Cold Wallet signing.'
                )}
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  onClick={() => void handleResolveDappApproval(false)}
                  style={{
                    flex: 1,
                    padding: '8px 10px',
                    borderRadius: 6,
                    border: '1px solid #ef4444',
                    background: '#7f1d1d',
                    color: '#fff',
                    fontSize: 11,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  {tr(lang, 'Từ chối', 'Reject')}
                </button>
                <button
                  type="button"
                  onClick={() => void handleResolveDappApproval(true)}
                  style={{
                    flex: 1,
                    padding: '8px 10px',
                    borderRadius: 6,
                    border: '1px solid #22c55e',
                    background: '#15803d',
                    color: '#fff',
                    fontSize: 11,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  {tr(lang, 'Cho phép Origin', 'Allow Origin')}
                </button>
              </div>
            </>
          ) : (
            <>
              {pendingApproval.txInspection && (
                <div
                  style={{
                    background: '#020617',
                    border: '1px solid #334155',
                    borderRadius: 6,
                    padding: 8,
                    fontSize: 10,
                    color: '#e2e8f0',
                    lineHeight: 1.45,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 4,
                  }}
                >
                  <div>
                    • Inputs: {pendingApproval.txInspection.inputCount} • {tr(lang, 'Phí:', 'Fee:')}{' '}
                    {formatLovelaceToAda(pendingApproval.txInspection.feeLovelace)}{' '}
                    {pendingApproval.network === 'mainnet' ? 'ADA' : 'tADA'} • TTL:{' '}
                    {pendingApproval.txInspection.ttlSlot ?? 'N/A'}
                  </div>
                  {pendingApproval.txInspection.outputs.map((o, idx) => (
                    <div key={`${o.addressBech32}-${idx}`} style={{ wordBreak: 'break-all' }}>
                      • Output #{idx + 1}: <strong>{formatLovelaceToAda(o.lovelace)} ADA</strong> →{' '}
                      {o.addressBech32.slice(0, 22)}...{o.addressBech32.slice(-10)}
                      {o.isAddressMangling ? (
                        <span style={{ color: '#f87171', fontWeight: 800 }}>
                          {' '}
                          {tr(lang, '[NGUY HIỂM: ADDRESS MANGLING!]', '[DANGER: ADDRESS MANGLING!]')}
                        </span>
                      ) : o.isOwnAddress ? (
                        <span style={{ color: '#4ade80', fontWeight: 700 }}>
                          {' '}
                          [{tr(lang, 'Tiền thối về ví bạn', 'Change to your wallet')}
                          {o.derivationLabel ? ` • ${o.derivationLabel}` : ''}]
                        </span>
                      ) : (
                        <span style={{ color: '#fbbf24', fontWeight: 600 }}>
                          {' '}
                          {tr(lang, '[Bên ngoài]', '[External]')}
                        </span>
                      )}
                      {o.networkMismatch ? (
                        <span style={{ color: '#f87171', fontWeight: 700 }}>
                          {' '}
                          {tr(lang, '[SAI MẠNG!]', '[WRONG NETWORK!]')}
                        </span>
                      ) : null}
                      {o.assets?.length > 0 && (
                        <div style={{ paddingLeft: 10, color: '#7dd3fc', fontSize: 9 }}>
                          {o.assets.map((a, aIdx) => (
                            <div key={`${a.policyIdHex}-${a.assetNameHex}-${aIdx}`}>
                              + {a.amount} × {a.assetNameDisplay} (Policy: {a.policyIdHex.slice(0, 10)}...)
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                  {pendingApproval.txInspection.certificates?.length > 0 && (
                    <div style={{ color: '#bae6fd' }}>
                      • Certificates ({pendingApproval.txInspection.certificates.length}):{' '}
                      {pendingApproval.txInspection.certificates
                        .map((c) =>
                          c.type === 'STAKE_DELEGATION'
                            ? `${tr(lang, 'Ủy thác Pool', 'Delegate Pool')} ${c.poolIdBech32?.slice(0, 14) ?? ''}...`
                            : c.type === 'VOTE_DELEGATION'
                            ? `${tr(lang, 'Ủy quyền DRep', 'Vote DRep')} (${
                                c.drepTargetType === 'ABSTAIN'
                                  ? 'Abstain'
                                  : c.drepTargetType === 'NO_CONFIDENCE'
                                  ? 'No Confidence'
                                  : c.drepBech32?.slice(0, 14) ?? ''
                              })`
                            : c.type
                        )
                        .join(', ')}
                    </div>
                  )}
                  {pendingApproval.txInspection.withdrawals?.length > 0 && (
                    <div style={{ color: '#86efac' }}>
                      • {tr(lang, 'Rút thưởng Staking:', 'Withdraw Rewards:')}{' '}
                      {pendingApproval.txInspection.withdrawals
                        .map((w) => `${formatLovelaceToAda(w.amountLovelace)} ADA`)
                        .join(', ')}
                    </div>
                  )}
                  {pendingApproval.txInspection.mintAssets?.length > 0 && (
                    <div style={{ color: '#fca5a5' }}>
                      • Mint/Burn:{' '}
                      {pendingApproval.txInspection.mintAssets
                        .map((m) => `${m.amount} × ${m.assetNameDisplay}`)
                        .join(', ')}
                    </div>
                  )}
                  {pendingApproval.txInspection.warnings.length > 0 && (
                    <div style={{ color: '#fbbf24', marginTop: 2 }}>
                      {pendingApproval.txInspection.warnings.map((w, i) => (
                        <div key={`cw-${i}`}>⚠ {localizeNotice(lang, w)}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {pendingApproval.txInspection && !pendingApproval.txInspection.canColdWalletSign ? (
                <div
                  style={{
                    background: '#450a0a',
                    border: '1px solid #ef4444',
                    borderRadius: 6,
                    padding: 8,
                    fontSize: 11,
                    color: '#fecaca',
                    lineHeight: 1.45,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 6,
                  }}
                >
                  <div style={{ fontWeight: 800, color: '#fca5a5' }}>
                    {tr(
                      lang,
                      'BỊ CHẶN CHỐNG KÝ MÙ (Anti-Blind-Signing)',
                      'BLOCKED BY ANTI-BLIND-SIGNING'
                    )}
                  </div>
                  <div>
                    {tr(
                      lang,
                      'Giao dịch chứa thành phần mà Ví Lạnh không thể hiển thị minh bạch 100%, nên Extension đã khóa xuất Mã QR 1:',
                      'This transaction contains components that Cold Wallet cannot transparently verify, so QR 1 export is locked:'
                    )}
                  </div>
                  {pendingApproval.txInspection.coldWalletBlockReasons.map((r, idx) => (
                    <div key={`blk-${idx}`}>• {localizeNotice(lang, r)}</div>
                  ))}
                  <button
                    type="button"
                    onClick={() => void handleResolveDappApproval(false)}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 6,
                      border: '1px solid #ef4444',
                      background: '#991b1b',
                      color: '#fff',
                      fontSize: 11,
                      fontWeight: 700,
                      cursor: 'pointer',
                    }}
                  >
                    {tr(lang, 'Từ chối giao dịch (An toàn)', 'Reject Transaction (Safe)')}
                  </button>
                </div>
              ) : (
                <>
                  {pendingApproval.rawTxPayload && (
                    <>
                      <ExtensionQrView
                        payload={JSON.stringify(pendingApproval.rawTxPayload)}
                        label={tr(
                          lang,
                          'Mã QR 1 (dApp Tx) — Quét bằng Ví Lạnh',
                          'QR 1 (dApp Tx) — Scan with Cold Wallet'
                        )}
                        size={200}
                      />
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard
                            ?.writeText(JSON.stringify(pendingApproval.rawTxPayload))
                            .then(() => {
                              setDappCopiedQr1(true);
                              setTimeout(() => setDappCopiedQr1(false), 2000);
                            });
                        }}
                        style={{
                          padding: '6px 8px',
                          borderRadius: 6,
                          border: '1px solid #475569',
                          background: '#1e293b',
                          color: '#e2e8f0',
                          fontSize: 11,
                          fontWeight: 600,
                          cursor: 'pointer',
                        }}
                      >
                        {dappCopiedQr1
                          ? tr(lang, 'Đã copy JSON QR 1 (dApp)', 'Copied QR 1 JSON (dApp)')
                          : tr(lang, 'Copy JSON QR 1 (dApp)', 'Copy QR 1 JSON (dApp)')}
                      </button>
                    </>
                  )}

                  <label style={{ fontSize: 11, color: '#cbd5e1' }}>
                    {tr(
                      lang,
                      'Dán, tải ảnh hoặc quét Webcam QR 2 (hỗ trợ Animated Multi-Part QR):',
                      'Paste, upload image, or scan QR 2 via Webcam (Animated Multi-Part QR supported):'
                    )}
                  </label>
                  <textarea
                    rows={3}
                    style={{ ...inputStyle, resize: 'vertical' }}
                    value={dappQr2Input}
                    onChange={(e) => {
                      const val = e.target.value;
                      setDappQr2Input(val);
                      if (isMultiPartQrFrame(val) || val.trim().startsWith('{')) {
                        processDappQr2Text(val);
                      }
                    }}
                    placeholder={tr(
                      lang,
                      '{"kind":"CARDANO_SIGNED_TX",...} hoặc VICARDANO_QR_V1|...',
                      '{"kind":"CARDANO_SIGNED_TX",...} or VICARDANO_QR_V1|...'
                    )}
                    spellCheck={false}
                  />

                  <div style={{ display: 'flex', gap: 6 }}>
                    <label
                      style={{
                        flex: 1,
                        padding: '6px 8px',
                        borderRadius: 6,
                        border: '1px solid #475569',
                        background: '#1e293b',
                        color: '#e2e8f0',
                        fontSize: 11,
                        fontWeight: 600,
                        textAlign: 'center',
                        cursor: 'pointer',
                      }}
                    >
                      {tr(lang, 'Chọn ảnh QR 2', 'Upload QR 2 Image')}
                      <input
                        type="file"
                        accept="image/*"
                        onChange={(e) => void handleDappQr2ImageUpload(e)}
                        style={{ display: 'none' }}
                      />
                    </label>
                    <button
                      type="button"
                      onClick={() => void handleToggleDappWebcam()}
                      style={{
                        flex: 1,
                        padding: '6px 8px',
                        borderRadius: 6,
                        border: '1px solid #0284c7',
                        background: dappWebcamActive ? '#7f1d1d' : '#0c4a6e',
                        color: '#e0f2fe',
                        fontSize: 11,
                        fontWeight: 600,
                        cursor: 'pointer',
                      }}
                    >
                      {dappWebcamActive
                        ? tr(lang, 'Tắt Webcam', 'Stop Webcam')
                        : tr(lang, 'Quét Webcam', 'Scan Webcam')}
                    </button>
                  </div>

                  {dappWebcamActive && (
                    <video
                      ref={dappVideoRef}
                      muted
                      playsInline
                      style={{
                        width: '100%',
                        maxHeight: 160,
                        borderRadius: 6,
                        background: '#000',
                        objectFit: 'cover',
                      }}
                    />
                  )}

                  {dappQr2Status && (
                    <div style={{ fontSize: 10, color: '#4ade80' }}>
                      {localizeNotice(lang, dappQr2Status)}
                    </div>
                  )}

                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      onClick={() => void handleResolveDappApproval(false)}
                      style={{
                        flex: 1,
                        padding: '8px 10px',
                        borderRadius: 6,
                        border: '1px solid #ef4444',
                        background: '#7f1d1d',
                        color: '#fff',
                        fontSize: 11,
                        fontWeight: 700,
                        cursor: 'pointer',
                      }}
                    >
                      {tr(lang, 'Từ chối ký', 'Reject')}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleResolveDappApproval(true)}
                      style={{
                        flex: 1,
                        padding: '8px 10px',
                        borderRadius: 6,
                        border: '1px solid #22c55e',
                        background: '#15803d',
                        color: '#fff',
                        fontSize: 11,
                        fontWeight: 700,
                        cursor: 'pointer',
                      }}
                    >
                      {tr(lang, 'Trả Witness về dApp', 'Return Witness to dApp')}
                    </button>
                  </div>
                </>
              )}
            </>
          )}

          {dappApprovalError && (
            <div style={{ fontSize: 11, color: '#fca5a5' }}>
              {localizeNotice(lang, dappApprovalError)}
            </div>
          )}
        </div>
      )}

      {/* TAB 1: WALLET & SYNC */}
      {activeTab === 'WALLET' && (
        <>
          <div style={cardStyle}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 4 }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: '#38bdf8' }}>
                {tr(lang, 'Địa chỉ Watch-Only', 'Watch-Only Address')} ({network === 'mainnet' ? 'Mainnet' : 'Preprod'})
              </span>
              <div style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
                <span
                  style={{
                    fontSize: 9,
                    fontWeight: 700,
                    padding: '2px 6px',
                    borderRadius: 999,
                    background: isProfileLocked ? '#7f1d1d' : lockStatus?.hasPin ? '#14532d' : '#1e293b',
                    color: isProfileLocked ? '#fecaca' : lockStatus?.hasPin ? '#86efac' : '#94a3b8',
                    border: '1px solid #334155',
                  }}
                >
                  {isProfileLocked
                    ? tr(lang, '🔒 KHÓA PIN', '🔒 PIN LOCKED')
                    : lockStatus?.hasPin
                    ? tr(lang, '🔓 ĐÃ MỞ', '🔓 UNLOCKED')
                    : tr(lang, 'CHƯA ĐẶT PIN', 'NO PIN')}
                </span>
                <span
                  style={{
                    fontSize: 9,
                    fontWeight: 700,
                    padding: '2px 6px',
                    borderRadius: 999,
                    background: '#451a03',
                    color: '#fde68a',
                    border: '1px solid #b45309',
                  }}
                >
                  0% PRIVATE KEY
                </span>
              </div>
            </div>

            <label style={{ fontSize: 11, color: '#cbd5e1' }}>
              {tr(
                lang,
                'Account xPub từ Ví Lạnh (tùy chọn chống Change-Hijack, 0% Private Key)',
                'Account xPub from Cold Wallet (optional Anti-Change-Hijack, 0% Private Key)'
              )}
            </label>
            <input
              style={{ ...inputStyle, opacity: isProfileLocked ? 0.65 : 1 }}
              value={accountXpub}
              disabled={isProfileLocked}
              onChange={(e) => handleAccountXpubChange(e.target.value)}
              placeholder={tr(
                lang,
                'xpub1... hoặc JSON {"kind":"CARDANO_XPUB_ACCOUNT",...}',
                'xpub1... or JSON {"kind":"CARDANO_XPUB_ACCOUNT",...}'
              )}
              spellCheck={false}
            />
            {xpubInspection && (
              <div style={{ fontSize: 10, color: xpubInspection.valid ? '#4ade80' : '#f87171' }}>
                {xpubInspection.valid
                  ? tr(
                      lang,
                      `xPub hợp lệ • Đã bảo vệ ${xpubInspection.pool.addresses.length} địa chỉ (role 0 & 1)`,
                      `Valid xPub • Protected ${xpubInspection.pool.addresses.length} addresses (role 0 & 1)`
                    )
                  : localizeNotice(lang, xpubInspection.reason ?? '')}
              </div>
            )}

            <label style={{ fontSize: 11, color: '#cbd5e1' }}>
              Base Address ({network === 'mainnet' ? 'addr1...' : 'addr_test1...'})
            </label>
            <input
              style={{ ...inputStyle, opacity: isProfileLocked ? 0.65 : 1 }}
              value={baseAddress}
              disabled={isProfileLocked}
              onChange={(e) => handleBaseAddressChange(e.target.value)}
              placeholder={network === 'mainnet' ? 'addr1...' : 'addr_test1...'}
              spellCheck={false}
            />

            {baseInspection && (
              <div style={{ fontSize: 10, color: baseInspection.valid ? '#4ade80' : '#f87171', display: 'flex', flexDirection: 'column', gap: 2 }}>
                <div>
                  {baseInspection.valid
                    ? `${tr(lang, 'Hợp lệ', 'Valid')} (${baseInspection.kind})${
                        baseInspection.stakeKeyHashHex
                          ? ` • StakeHash: ${baseInspection.stakeKeyHashHex.slice(0, 14)}...`
                          : ''
                      }`
                    : localizeNotice(lang, baseInspection.reason ?? '')}
                </div>
                {baseInspection.valid && (
                  <div>
                    {tr(lang, 'Đối chiếu 6 ký tự đầu/cuối:', 'Verify first/last 6 chars:')}{' '}
                    <AddressHighlightHtml address={baseAddress} />
                  </div>
                )}
              </div>
            )}

            <label style={{ fontSize: 11, color: '#cbd5e1' }}>
              {tr(lang, 'Stake Address (tự trích xuất hoặc nhập tay)', 'Stake Address (auto-extracted or manual)')}
            </label>
            <input
              style={{ ...inputStyle, opacity: isProfileLocked ? 0.65 : 1 }}
              value={stakeAddress}
              disabled={isProfileLocked}
              onChange={(e) => {
                setStakeAddress(e.target.value);
                setOverwriteConfirmed(false);
              }}
              placeholder={network === 'mainnet' ? 'stake1...' : 'stake_test1...'}
              spellCheck={false}
            />

            <button
              type="button"
              onClick={() => setShowNodeConfig((p) => !p)}
              style={{
                alignSelf: 'flex-start',
                background: 'transparent',
                border: 'none',
                padding: 0,
                color: '#7dd3fc',
                fontSize: 10,
                cursor: 'pointer',
                textDecoration: 'underline',
              }}
            >
              {showNodeConfig
                ? tr(lang, 'Ẩn cấu hình Node riêng', 'Hide Custom Node Config')
                : tr(lang, 'Tùy chỉnh Node HTTPS riêng', 'Custom HTTPS Node Settings')}
            </button>

            {showNodeConfig && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <input
                  style={{ ...inputStyle, opacity: isProfileLocked ? 0.65 : 1 }}
                  value={customNodeUrl}
                  disabled={isProfileLocked}
                  onChange={(e) => {
                    setCustomNodeUrl(e.target.value);
                    setOverwriteConfirmed(false);
                  }}
                  placeholder={tr(
                    lang,
                    'https://preprod.koios.rest/api/v1 (trống = mặc định)',
                    'https://preprod.koios.rest/api/v1 (empty = default)'
                  )}
                  spellCheck={false}
                />
                <input
                  style={inputStyle}
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={tr(lang, 'Bearer API Key (không lưu xuống đĩa)', 'Bearer API Key (memory-only)')}
                />
              </div>
            )}

            {criticalOverwrite && !isProfileLocked && (
              <div
                style={{
                  background: '#451a03',
                  border: '1px solid #d97706',
                  borderRadius: 8,
                  padding: 8,
                  fontSize: 10,
                  color: '#fde68a',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 4,
                }}
              >
                <div style={{ fontWeight: 700, color: '#fbbf24' }}>
                  {tr(
                    lang,
                    'CẢNH BÁO: Bạn đang ghi đè cấu hình bảo mật Watch-Only!',
                    'WARNING: You are overwriting Watch-Only security settings!'
                  )}
                </div>
                {criticalOverwrite.xpubChanged && (
                  <div>
                    • {tr(lang, 'xPub cũ:', 'Old xPub:')} {criticalOverwrite.oldXpub.slice(0, 12)}...{criticalOverwrite.oldXpub.slice(-8)}
                    <br />• {tr(lang, 'xPub mới:', 'New xPub:')}{' '}
                    {criticalOverwrite.newXpub
                      ? `${criticalOverwrite.newXpub.slice(0, 12)}...${criticalOverwrite.newXpub.slice(-8)}`
                      : tr(lang, '(Đã xóa xPub)', '(Cleared xPub)')}
                  </div>
                )}
                {criticalOverwrite.nodeChanged && (
                  <div>
                    • {tr(lang, 'Node cũ:', 'Old Node:')} {criticalOverwrite.oldNode}
                    <br />• {tr(lang, 'Node mới:', 'New Node:')} {criticalOverwrite.newNode}
                  </div>
                )}
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', color: '#fff' }}>
                  <input
                    type="checkbox"
                    checked={overwriteConfirmed}
                    onChange={(e) => setOverwriteConfirmed(e.target.checked)}
                  />
                  {tr(
                    lang,
                    'Tôi xác nhận đã đối chiếu đúng xPub / URL Node mới',
                    'I confirm I verified the new xPub / Node URL'
                  )}
                </label>
              </div>
            )}

            <button
              type="button"
              onClick={() => void handleSaveAndSync()}
              disabled={isSyncing}
              style={{
                marginTop: 2,
                padding: '8px 12px',
                borderRadius: 8,
                border: '1px solid #0284c7',
                background: isSyncing ? '#334155' : '#0369a1',
                color: '#fff',
                fontSize: 12,
                fontWeight: 700,
                cursor: isSyncing ? 'wait' : 'pointer',
              }}
            >
              {isSyncing
                ? tr(lang, 'Đang đồng bộ Koios...', 'Syncing Koios...')
                : tr(lang, 'Lưu & Đồng bộ Node', 'Save & Sync Node')}
            </button>

            {statusMsg && <div style={{ fontSize: 11, color: '#86efac' }}>{localizeNotice(lang, statusMsg)}</div>}
            {errorMsg && <div style={{ fontSize: 11, color: '#fca5a5' }}>{localizeNotice(lang, errorMsg)}</div>}
          </div>

          {snapshot && (
            <div style={cardStyle}>
              <div style={{ fontSize: 12, fontWeight: 700, color: '#4ade80' }}>
                {tr(lang, 'Số dư & Trạng thái On-Chain', 'Balance & On-Chain Status')}
              </div>
              <div style={{ fontSize: 18, fontWeight: 800, color: '#f8fafc' }}>
                {totalAda} {network === 'mainnet' ? 'ADA' : 'tADA'}
              </div>
              <div style={{ fontSize: 11, color: '#94a3b8' }}>
                UTXOs: {snapshot.utxos.length} • Slot: {snapshot.currentSlot} ({tr(lang, 'TTL gợi ý:', 'Suggested TTL:')}{' '}
                {snapshot.recommendedTtlSlot})
              </div>

              {aggregatedAssets.length > 0 && (
                <div
                  style={{
                    borderTop: '1px solid #1e293b',
                    paddingTop: 6,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 4,
                  }}
                >
                  <div style={{ fontSize: 11, fontWeight: 700, color: '#7dd3fc' }}>
                    Native Assets ({aggregatedAssets.length}):
                  </div>
                  {aggregatedAssets.slice(0, 6).map((a) => (
                    <div
                      key={`${a.policyIdHex}:${a.assetNameHex}`}
                      style={{ fontSize: 11, color: '#e2e8f0' }}
                    >
                      • {a.totalAmount} × {a.displayName}{' '}
                      <span style={{ color: '#64748b' }}>({a.policyIdHex.slice(0, 10)}...)</span>
                    </div>
                  ))}
                </div>
              )}

              {snapshot.stakingInfo && (
                <div
                  style={{
                    borderTop: '1px solid #1e293b',
                    paddingTop: 6,
                    fontSize: 11,
                    color: '#cbd5e1',
                    lineHeight: 1.5,
                  }}
                >
                  <div>
                    • Stake Key:{' '}
                    <strong style={{ color: snapshot.stakingInfo.isRegistered ? '#4ade80' : '#fbbf24' }}>
                      {snapshot.stakingInfo.isRegistered
                        ? tr(lang, 'Đã đăng ký', 'Registered')
                        : tr(lang, 'Chưa đăng ký', 'Not registered')}
                    </strong>
                  </div>
                  <div>
                    • {tr(lang, 'Pool hiện tại:', 'Current Pool:')}{' '}
                    {snapshot.stakingInfo.delegatedPoolId
                      ? `${snapshot.stakingInfo.delegatedPoolId.slice(0, 18)}...`
                      : tr(lang, 'Chưa ủy thác', 'Not delegated')}
                  </div>
                  <div>
                    • {tr(lang, 'Reward khả dụng:', 'Available Rewards:')}{' '}
                    {formatLovelaceToAda(snapshot.stakingInfo.availableRewardsLovelace)}{' '}
                    {network === 'mainnet' ? 'ADA' : 'tADA'}
                  </div>
                </div>
              )}
            </div>
          )}

          <div style={cardStyle}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: '#fbbf24' }}>
                {tr(
                  lang,
                  'Khóa bảo vệ hồ sơ (PIN PBKDF2-SHA256)',
                  'Profile Lock Protection (PIN PBKDF2-SHA256)'
                )}
              </span>
              {lockStatus?.hasPin && lockStatus.isUnlocked && (
                <button
                  type="button"
                  onClick={() => void handleLockProfileNow()}
                  style={{
                    padding: '3px 8px',
                    borderRadius: 6,
                    border: '1px solid #d97706',
                    background: '#451a03',
                    color: '#fde68a',
                    fontSize: 10,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  {tr(lang, '🔒 Khóa ngay', '🔒 Lock Now')}
                </button>
              )}
            </div>
            <div style={{ fontSize: 10, color: '#94a3b8', lineHeight: 1.4 }}>
              {tr(
                lang,
                'Chặn sửa ngầm Account xPub, Base Address và Custom Node URL khi chưa nhập PIN.',
                'Prevents unauthorized edits to Account xPub, Base Address, and Custom Node URL without PIN.'
              )}
            </div>

            {isProfileLocked ? (
              <div style={{ display: 'flex', gap: 6 }}>
                <input
                  style={{ ...inputStyle, flex: 1 }}
                  type="password"
                  value={pinUnlockInput}
                  onChange={(e) => setPinUnlockInput(e.target.value)}
                  placeholder={tr(lang, 'Nhập mã PIN để mở khóa chỉnh sửa...', 'Enter PIN to unlock editing...')}
                />
                <button
                  type="button"
                  onClick={() => void handleUnlockProfile()}
                  style={{
                    padding: '6px 10px',
                    borderRadius: 6,
                    border: '1px solid #0284c7',
                    background: '#0369a1',
                    color: '#fff',
                    fontSize: 11,
                    fontWeight: 700,
                    cursor: 'pointer',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {tr(lang, 'Mở khóa', 'Unlock')}
                </button>
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {lockStatus?.hasPin && (
                  <input
                    style={inputStyle}
                    type="password"
                    value={pinCurrentInput}
                    onChange={(e) => setPinCurrentInput(e.target.value)}
                    placeholder={tr(
                      lang,
                      'PIN hiện tại (bắt buộc khi đổi hoặc gỡ PIN)',
                      'Current PIN (required to change or remove PIN)'
                    )}
                  />
                )}
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    style={{ ...inputStyle, flex: 1 }}
                    type="password"
                    value={pinNewInput}
                    onChange={(e) => setPinNewInput(e.target.value)}
                    placeholder={
                      lockStatus?.hasPin
                        ? tr(lang, 'PIN mới (>= 6 ký tự)', 'New PIN (>= 6 chars)')
                        : tr(lang, 'Đặt PIN mới (>= 6 ký tự)', 'Set PIN (>= 6 chars)')
                    }
                  />
                  <input
                    style={{ ...inputStyle, flex: 1 }}
                    type="password"
                    value={pinConfirmInput}
                    onChange={(e) => setPinConfirmInput(e.target.value)}
                    placeholder={tr(lang, 'Nhập lại PIN', 'Confirm PIN')}
                  />
                </div>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    type="button"
                    onClick={() => void handleSetProfilePin()}
                    style={{
                      flex: 1,
                      padding: '6px 10px',
                      borderRadius: 6,
                      border: '1px solid #22c55e',
                      background: '#15803d',
                      color: '#fff',
                      fontSize: 11,
                      fontWeight: 700,
                      cursor: 'pointer',
                    }}
                  >
                    {lockStatus?.hasPin
                      ? tr(lang, 'Đổi PIN', 'Change PIN')
                      : tr(lang, 'Bật khóa PIN', 'Enable PIN Lock')}
                  </button>
                  {lockStatus?.hasPin && (
                    <button
                      type="button"
                      onClick={() => void handleClearProfilePin()}
                      style={{
                        padding: '6px 10px',
                        borderRadius: 6,
                        border: '1px solid #ef4444',
                        background: '#7f1d1d',
                        color: '#fecaca',
                        fontSize: 11,
                        fontWeight: 600,
                        cursor: 'pointer',
                      }}
                    >
                      {tr(lang, 'Gỡ PIN', 'Remove PIN')}
                    </button>
                  )}
                </div>
              </div>
            )}

            {pinStatusMsg && <div style={{ fontSize: 10, color: '#86efac' }}>{localizeNotice(lang, pinStatusMsg)}</div>}
            {pinErrorMsg && <div style={{ fontSize: 10, color: '#fca5a5' }}>{localizeNotice(lang, pinErrorMsg)}</div>}
          </div>

          <div style={cardStyle}>
            <div style={{ fontSize: 12, fontWeight: 700, color: '#7dd3fc' }}>
              {tr(lang, 'dApp đã cấp quyền CIP-30', 'Authorized CIP-30 dApps')} ({approvedOrigins.length})
            </div>
            {approvedOrigins.length === 0 ? (
              <div style={{ fontSize: 10, color: '#94a3b8' }}>
                {tr(
                  lang,
                  'Chưa có trang web/dApp nào được cấp quyền kết nối.',
                  'No websites or dApps have been authorized yet.'
                )}
              </div>
            ) : (
              approvedOrigins.map((item) => (
                <div
                  key={item.origin}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 6,
                    background: '#020617',
                    border: '1px solid #1e293b',
                    borderRadius: 6,
                    padding: '6px 8px',
                  }}
                >
                  <div style={{ fontSize: 10, color: '#e2e8f0', wordBreak: 'break-all' }}>
                    {item.origin}
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRevokeOrigin(item.origin)}
                    style={{
                      padding: '3px 7px',
                      borderRadius: 4,
                      border: '1px solid #ef4444',
                      background: '#7f1d1d',
                      color: '#fecaca',
                      fontSize: 10,
                      fontWeight: 600,
                      cursor: 'pointer',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {tr(lang, 'Ngắt', 'Revoke')}
                  </button>
                </div>
              ))
            )}
          </div>
        </>
      )}

      {/* TAB 2: TRANSFER ADA */}
      {activeTab === 'TRANSFER' && (
        <div style={cardStyle}>
          <div style={{ fontSize: 12, fontWeight: 700, color: '#38bdf8' }}>
            {tr(lang, 'Dựng Giao Dịch Chuyển', 'Build Transfer Transaction')} {network === 'mainnet' ? 'ADA' : 'tADA'} (QR 1)
          </div>

          <label style={{ fontSize: 11, color: '#cbd5e1' }}>
            {tr(lang, 'Địa chỉ người nhận', 'Recipient Address')}
          </label>
          <input
            style={inputStyle}
            value={recipientAddr}
            onChange={(e) => {
              setRecipientAddr(e.target.value);
              if (rawTxPayload) clearTxFlow();
            }}
            placeholder={network === 'mainnet' ? 'addr1...' : 'addr_test1...'}
            spellCheck={false}
          />
          {recipientInspection && (
            <div style={{ fontSize: 10, color: recipientInspection.valid ? '#4ade80' : '#f87171', display: 'flex', flexDirection: 'column', gap: 2 }}>
              <div>
                {recipientInspection.valid
                  ? `${tr(lang, 'Địa chỉ hợp lệ', 'Valid address')} (${recipientInspection.kind})`
                  : localizeNotice(lang, recipientInspection.reason ?? '')}
              </div>
              {recipientInspection.valid && (
                <div>
                  {tr(lang, 'Kiểm tra đầu/giữa/cuối & #TAG4:', 'Verify head/mid/tail & #TAG4:')}{' '}
                  <AddressHighlightHtml address={recipientAddr} />
                </div>
              )}
              {recipientPoisonWarning?.matchedAddress && (
                <div style={{ color: '#fca5a5', fontWeight: 800, marginTop: 2 }}>
                  ⚠{' '}
                  {tr(
                    lang,
                    `CẢNH BÁO ADDRESS POISONING: Trùng đầu/cuối với ${recipientPoisonWarning.matchedAddress.slice(0, 12)}...${recipientPoisonWarning.matchedAddress.slice(-8)} nhưng KHÁC phần giữa!`,
                    `ADDRESS POISONING ALERT: Matches ${recipientPoisonWarning.matchedAddress.slice(0, 12)}...${recipientPoisonWarning.matchedAddress.slice(-8)} at head/tail but DIFFERS in middle!`
                  )}
                </div>
              )}
            </div>
          )}

          <label style={{ fontSize: 11, color: '#cbd5e1' }}>
            {tr(lang, 'Số lượng', 'Amount')} ({network === 'mainnet' ? 'ADA' : 'tADA'})
          </label>
          <input
            style={inputStyle}
            value={sendAdaInput}
            onChange={(e) => {
              setSendAdaInput(e.target.value);
              if (rawTxPayload) clearTxFlow();
            }}
            placeholder={
              selectedTokenKey
                ? tr(lang, 'Tối thiểu ~1.3–2 ADA kèm token', 'Min ~1.3–2 ADA with token')
                : tr(lang, 'Ví dụ: 5', 'e.g. 5')
            }
          />

          {aggregatedAssets.length > 0 && (
            <>
              <label style={{ fontSize: 11, color: '#cbd5e1' }}>
                {tr(lang, 'Đính kèm Native Token / NFT (tùy chọn)', 'Attach Native Token / NFT (optional)')}
              </label>
              <select
                style={inputStyle}
                value={selectedTokenKey}
                onChange={(e) => {
                  setSelectedTokenKey(e.target.value);
                  setSendTokenQtyInput('');
                  if (rawTxPayload) clearTxFlow();
                }}
              >
                <option value="">
                  {tr(lang, '-- Chỉ chuyển ADA thuần --', '-- Send ADA only --')}
                </option>
                {aggregatedAssets.map((a) => {
                  const key = `${a.policyIdHex}:${a.assetNameHex}`;
                  return (
                    <option key={key} value={key}>
                      {a.displayName} ({tr(lang, 'Khả dụng:', 'Available:')} {a.totalAmount} • {a.policyIdHex.slice(0, 8)}...)
                    </option>
                  );
                })}
              </select>

              {selectedTokenKey && (
                <>
                  <label style={{ fontSize: 11, color: '#cbd5e1' }}>
                    {tr(lang, 'Số lượng Token gửi (số nguyên)', 'Token Quantity to Send (integer)')}
                  </label>
                  <input
                    style={inputStyle}
                    value={sendTokenQtyInput}
                    onChange={(e) => {
                      setSendTokenQtyInput(e.target.value);
                      if (rawTxPayload) clearTxFlow();
                    }}
                    placeholder={tr(lang, 'Ví dụ: 100', 'e.g. 100')}
                  />
                </>
              )}
            </>
          )}

          <label style={{ fontSize: 11, color: '#cbd5e1' }}>TTL Slot</label>
          <input
            style={inputStyle}
            value={ttlSlotInput}
            onChange={(e) => {
              setTtlSlotInput(e.target.value);
              if (rawTxPayload) clearTxFlow();
            }}
            placeholder={tr(lang, 'Đồng bộ node để tự điền', 'Sync node to auto-fill')}
          />

          <button
            type="button"
            onClick={handleBuildTransferQr1}
            style={{
              padding: '8px 12px',
              borderRadius: 8,
              border: '1px solid #0284c7',
              background: '#0369a1',
              color: '#fff',
              fontSize: 12,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            {tr(lang, 'Tạo Raw Tx & Hiện Mã QR 1', 'Build Raw Tx & Show QR 1')}
          </button>

          {txBuildError && <div style={{ fontSize: 11, color: '#fca5a5' }}>{localizeNotice(lang, txBuildError)}</div>}
        </div>
      )}

      {/* TAB 3: STAKING */}
      {activeTab === 'STAKING' && (
        <div style={cardStyle}>
          <div style={{ fontSize: 12, fontWeight: 700, color: '#38bdf8' }}>
            {tr(lang, 'Dựng Giao Dịch Staking (QR 1)', 'Build Staking Transaction (QR 1)')}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
            {(
              [
                ['REGISTER', tr(lang, 'Đăng ký Key', 'Register Key')],
                ['DELEGATE', tr(lang, 'Ủy thác Pool', 'Delegate Pool')],
                ['VOTE_DELEGATE', tr(lang, 'Ủy quyền DRep', 'Vote DRep')],
                ['WITHDRAW', tr(lang, 'Rút Reward', 'Withdraw Rewards')],
                ['DEREGISTER', tr(lang, 'Hủy Key (-2 ADA cọc)', 'Deregister (-2 ADA)')],
              ] as Array<[StakingMode, string]>
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                onClick={() => {
                  setStakingMode(mode);
                  if (rawTxPayload) clearTxFlow();
                }}
                style={{
                  padding: '6px 8px',
                  borderRadius: 6,
                  border: '1px solid #334155',
                  background: stakingMode === mode ? '#0369a1' : '#1e293b',
                  color: '#fff',
                  fontSize: 11,
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {label}
              </button>
            ))}
          </div>

          {stakingMode === 'DELEGATE' && (
            <>
              <label style={{ fontSize: 11, color: '#cbd5e1' }}>
                {tr(lang, 'Pool ID (pool1... hoặc hex 56 ký tự)', 'Pool ID (pool1... or 56 hex chars)')}
              </label>
              <input
                style={inputStyle}
                value={poolIdInput}
                onChange={(e) => {
                  setPoolIdInput(e.target.value);
                  if (rawTxPayload) clearTxFlow();
                }}
                placeholder="pool1..."
                spellCheck={false}
              />
              {poolValidation && (
                <div style={{ fontSize: 10, color: poolValidation.valid ? '#4ade80' : '#f87171' }}>
                  {poolValidation.valid
                    ? `Pool Hash: ${poolValidation.hex?.slice(0, 16)}...`
                    : poolValidation.reason}
                </div>
              )}
            </>
          )}

          {stakingMode === 'VOTE_DELEGATE' && (
            <>
              <label style={{ fontSize: 11, color: '#cbd5e1' }}>
                {tr(
                  lang,
                  'Ủy quyền biểu quyết Conway (cần thiết để rút thưởng Staking)',
                  'Conway Governance Vote Delegation (required to withdraw Staking rewards)'
                )}
              </label>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  onClick={() => {
                    setDrepTargetInput('ABSTAIN');
                    if (rawTxPayload) clearTxFlow();
                  }}
                  style={{
                    flex: 1,
                    padding: '5px 6px',
                    borderRadius: 6,
                    border: '1px solid #334155',
                    background:
                      drepTargetInput.toUpperCase() === 'ABSTAIN' ? '#0f766e' : '#1e293b',
                    color: '#fff',
                    fontSize: 10,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  {tr(lang, 'Abstain (Khuyên dùng)', 'Abstain (Recommended)')}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setDrepTargetInput('NO_CONFIDENCE');
                    if (rawTxPayload) clearTxFlow();
                  }}
                  style={{
                    flex: 1,
                    padding: '5px 6px',
                    borderRadius: 6,
                    border: '1px solid #334155',
                    background:
                      drepTargetInput.toUpperCase() === 'NO_CONFIDENCE' ? '#0f766e' : '#1e293b',
                    color: '#fff',
                    fontSize: 10,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  No Confidence
                </button>
              </div>
              <input
                style={inputStyle}
                value={drepTargetInput}
                onChange={(e) => {
                  setDrepTargetInput(e.target.value);
                  if (rawTxPayload) clearTxFlow();
                }}
                placeholder={tr(
                  lang,
                  'ABSTAIN, NO_CONFIDENCE, drep1... hoặc hex 56 ký tự',
                  'ABSTAIN, NO_CONFIDENCE, drep1... or 56-hex DRep ID'
                )}
                spellCheck={false}
              />
              {drepValidation && (
                <div style={{ fontSize: 10, color: drepValidation.valid ? '#4ade80' : '#f87171' }}>
                  {drepValidation.valid
                    ? `${tr(lang, 'Hợp lệ:', 'Valid:')} ${drepValidation.drepTargetType}${
                        drepValidation.drepBech32 ? ` • ${drepValidation.drepBech32.slice(0, 18)}...` : ''
                      }`
                    : drepValidation.reason}
                </div>
              )}
            </>
          )}

          {stakingMode === 'WITHDRAW' && (
            <>
              <label style={{ fontSize: 11, color: '#cbd5e1' }}>
                {tr(lang, 'Số reward rút (ADA)', 'Reward Amount to Withdraw (ADA)')}
              </label>
              <input
                style={inputStyle}
                value={withdrawAdaInput}
                onChange={(e) => {
                  setWithdrawAdaInput(e.target.value);
                  if (rawTxPayload) clearTxFlow();
                }}
                placeholder={tr(lang, 'Ví dụ: 12.5', 'e.g. 12.5')}
              />
            </>
          )}

          {stakingMode === 'DEREGISTER' && (
            <div
              style={{
                background: '#451a03',
                border: '1px solid #b45309',
                borderRadius: 6,
                padding: 8,
                fontSize: 10,
                color: '#fde68a',
                lineHeight: 1.45,
              }}
            >
              {tr(
                lang,
                '• Hủy đăng ký Stake Key sẽ hoàn trả ~2 ADA tiền cọc về ví.',
                '• Deregistering Stake Key refunds ~2 ADA deposit to your wallet.'
              )}
              <br />
              {tr(
                lang,
                '• Hãy rút hết reward (WITHDRAW) trước khi hủy đăng ký để tránh bỏ sót thưởng.',
                '• Withdraw all rewards (WITHDRAW) first before deregistering.'
              )}
            </div>
          )}

          <label style={{ fontSize: 11, color: '#cbd5e1' }}>TTL Slot</label>
          <input
            style={inputStyle}
            value={ttlSlotInput}
            onChange={(e) => {
              setTtlSlotInput(e.target.value);
              if (rawTxPayload) clearTxFlow();
            }}
            placeholder={tr(lang, 'Đồng bộ node để tự điền', 'Sync node to auto-fill')}
          />

          <button
            type="button"
            onClick={handleBuildStakingQr1}
            style={{
              padding: '8px 12px',
              borderRadius: 8,
              border: '1px solid #0284c7',
              background: '#0369a1',
              color: '#fff',
              fontSize: 12,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            {tr(lang, 'Tạo Raw Tx Staking & Hiện Mã QR 1', 'Build Staking Raw Tx & Show QR 1')}
          </button>

          {txBuildError && <div style={{ fontSize: 11, color: '#fca5a5' }}>{localizeNotice(lang, txBuildError)}</div>}
        </div>
      )}

      {/* Shared QR 1 Display inside TRANSFER or STAKING */}
      {(activeTab === 'TRANSFER' || activeTab === 'STAKING') && rawTxPayload && (
        <div style={cardStyle}>
          <div style={{ fontSize: 11, color: '#86efac', fontWeight: 700 }}>
            {tr(lang, 'Phí:', 'Fee:')} {formatLovelaceToAda(rawTxPayload.feeLovelace)}{' '}
            {network === 'mainnet' ? 'ADA' : 'tADA'} • Hash:{' '}
            {rawTxPayload.txBodyHashHex.slice(0, 12)}...
          </div>

          <ExtensionQrView
            payload={qr1JsonString}
            label={tr(
              lang,
              'Mã QR 1 — Đưa cho Ví Lạnh quét & ký',
              'QR 1 — Scan & Sign on Cold Wallet'
            )}
            size={212}
          />

          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(qr1JsonString).then(() => {
                  setCopiedQr1(true);
                  setTimeout(() => setCopiedQr1(false), 2000);
                });
              }}
              style={{
                flex: 1,
                padding: '7px 8px',
                borderRadius: 6,
                border: '1px solid #475569',
                background: '#1e293b',
                color: '#e2e8f0',
                fontSize: 11,
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {copiedQr1
                ? tr(lang, 'Đã copy JSON QR 1', 'Copied QR 1 JSON')
                : tr(lang, 'Copy JSON QR 1', 'Copy QR 1 JSON')}
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('BROADCAST')}
              style={{
                flex: 1,
                padding: '7px 8px',
                borderRadius: 6,
                border: '1px solid #16a34a',
                background: '#15803d',
                color: '#ffffff',
                fontSize: 11,
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              {tr(lang, 'Sang bước QR 2 →', 'Next: QR 2 →')}
            </button>
          </div>
        </div>
      )}

      {/* TAB 4: QR 2 VERIFY & BROADCAST */}
      {activeTab === 'BROADCAST' && (
        <div style={cardStyle}>
          <div style={{ fontSize: 12, fontWeight: 700, color: '#38bdf8' }}>
            {tr(lang, 'Nhận Mã QR 2 (Signed Tx) & Phát Sóng', 'Receive QR 2 (Signed Tx) & Broadcast')}
          </div>

          <div style={{ fontSize: 10, color: '#94a3b8' }}>
            {rawTxPayload
              ? `${tr(lang, 'Đang đối chiếu với QR 1 Hash:', 'Verifying against QR 1 Hash:')} ${rawTxPayload.txBodyHashHex.slice(0, 18)}...`
              : tr(
                  lang,
                  'Chưa dựng QR 1 ở phiên này (vẫn có thể xác thực độc lập QR 2 cùng mạng).',
                  'No QR 1 built in this session (still verifies QR 2 signature & network).'
                )}
          </div>

          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              onClick={() => void handleToggleWebcam()}
              style={{
                flex: 1,
                padding: '7px 8px',
                borderRadius: 6,
                border: '1px solid #0284c7',
                background: webcamActive ? '#7f1d1d' : '#1e293b',
                color: '#bae6fd',
                fontSize: 11,
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {webcamActive
                ? tr(lang, 'Tắt Webcam', 'Stop Webcam')
                : tr(lang, 'Quét QR 2 Webcam', 'Scan QR 2 Webcam')}
            </button>
            <label
              style={{
                flex: 1,
                padding: '7px 8px',
                borderRadius: 6,
                border: '1px solid #475569',
                background: '#1e293b',
                color: '#e2e8f0',
                fontSize: 11,
                fontWeight: 600,
                textAlign: 'center',
                cursor: 'pointer',
              }}
            >
              {tr(lang, 'Chọn ảnh QR 2', 'Upload QR 2 Image')}
              <input
                type="file"
                accept="image/*"
                onChange={(e) => void handleQr2ImageUpload(e)}
                style={{ display: 'none' }}
              />
            </label>
          </div>

          {webcamActive && (
            <video
              ref={videoRef}
              muted
              playsInline
              style={{
                width: '100%',
                borderRadius: 8,
                border: '1px solid #334155',
                background: '#020617',
              }}
            />
          )}

          <label style={{ fontSize: 11, color: '#cbd5e1' }}>
            {tr(
              lang,
              'Hoặc dán JSON CARDANO_SIGNED_TX / khung Animated QR:',
              'Or paste CARDANO_SIGNED_TX JSON / Animated QR frames:'
            )}
          </label>
          <textarea
            rows={4}
            style={{ ...inputStyle, resize: 'vertical' }}
            value={qr2Input}
            onChange={(e) => setQr2Input(e.target.value)}
            placeholder='{"kind":"CARDANO_SIGNED_TX",...}'
            spellCheck={false}
          />

          <button
            type="button"
            onClick={() => processQr2Text(qr2Input)}
            style={{
              padding: '7px 12px',
              borderRadius: 8,
              border: '1px solid #475569',
              background: '#334155',
              color: '#fff',
              fontSize: 11,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            {tr(lang, 'Xác thực Mã QR 2', 'Verify QR 2')}
          </button>

          {qr2Status && <div style={{ fontSize: 11, color: '#86efac' }}>{localizeNotice(lang, qr2Status)}</div>}
          {qr2Error && <div style={{ fontSize: 11, color: '#fca5a5' }}>{localizeNotice(lang, qr2Error)}</div>}

          {verifiedTxHash && (
            <div
              style={{
                background: '#020617',
                border: '1px solid #15803d',
                borderRadius: 6,
                padding: 8,
                fontSize: 10,
                color: '#a7f3d0',
                lineHeight: 1.45,
                wordBreak: 'break-all',
              }}
            >
              • Signed Tx Hash: {verifiedTxHash}
              <br />• {tr(lang, 'Số chữ ký witness:', 'Witness signatures:')} {verifiedWitnessCount}
            </div>
          )}

          <button
            type="button"
            onClick={() => void handleBroadcastSignedTx()}
            disabled={!verifiedSignedTxHex || isSubmitting}
            style={{
              padding: '9px 12px',
              borderRadius: 8,
              border: '1px solid #16a34a',
              background: !verifiedSignedTxHex || isSubmitting ? '#334155' : '#16a34a',
              color: '#fff',
              fontSize: 12,
              fontWeight: 700,
              cursor: !verifiedSignedTxHex || isSubmitting ? 'not-allowed' : 'pointer',
              opacity: !verifiedSignedTxHex ? 0.55 : 1,
            }}
          >
            {isSubmitting
              ? tr(lang, 'Đang phát sóng...', 'Broadcasting...')
              : tr(lang, 'Phát Sóng Giao Dịch Lên Cardano', 'Broadcast Transaction to Cardano')}
          </button>

          {submitError && <div style={{ fontSize: 11, color: '#fca5a5' }}>{localizeNotice(lang, submitError)}</div>}

          {submittedTxHash && (
            <div
              style={{
                background: '#052e16',
                border: '1px solid #22c55e',
                borderRadius: 6,
                padding: 8,
                fontSize: 11,
                color: '#bbf7d0',
                wordBreak: 'break-all',
              }}
            >
              {tr(lang, 'Đã gửi lên mạng thành công!', 'Transaction submitted successfully!')}
              <br />
              <a
                href={`${explorerBaseUrl}${submittedTxHash}`}
                target="_blank"
                rel="noreferrer"
                style={{ color: '#7dd3fc' }}
              >
                {tr(lang, 'Xem trên Cardanoscan', 'View on Cardanoscan')} ({submittedTxHash.slice(0, 16)}...)
              </a>
            </div>
          )}
        </div>
      )}

      {/* Footer */}
      <div style={{ fontSize: 10, color: '#64748b', textAlign: 'center' }}>
        {localizeNotice(lang, swStatus)} • CIP-30 Ready (`window.cardano.vicardano`)
      </div>
    </div>
  );
};

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(<PopupApp />);
}
