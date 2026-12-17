import React, { useMemo, useState } from 'react';
import {
  ActivityIndicator,
  Alert,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { CardanoNetwork, validateCardanoAddress } from '../core/address';
import {
  ProtocolParamsInput,
  RawTxQrPayload,
  UtxoAssetItem,
  UtxoInputItem,
  WitnessPathDescriptor,
  buildRawTransaction,
} from '../core/transaction';
import { deriveAccountAddressPoolPure } from '../../extension/src/xpubDerive';
import { AddressHighlight } from '../components/AddressHighlight';
import { detectAddressPoisoningLookalike } from '../security/addressVisualGuard';
import { copyWithAutoClear } from '../security/clipboardHygiene';
import { validateScannedQrData } from '../security/qrValidator';
import { localizeNotice, tr, useWalletLanguage } from '../i18n/walletI18n';
import {
  CardanoNodeConfig,
  fetchAddressesUtxos,
  fetchAddressUtxos,
  fetchCurrentSlot,
  fetchProtocolParams,
  submitSignedTransaction,
} from '../services/cardanoNode';

export interface HotWalletSubmitResult {
  txHash: string;
  rawOrSubmittedMessage?: string;
}

interface HotWalletScreenProps {
  network?: CardanoNetwork;
  /**
   * Cấu hình node/Koios (tuỳ chọn baseUrl, apiKey, timeoutMs).
   */
  nodeConfig?: CardanoNodeConfig;
  /**
   * Đồng bộ 2 chiều địa chỉ theo dõi, stake address & Account xPub với HotApp (tuỳ chọn).
   */
  watchAddress?: string;
  onChangeWatchAddress?: (addr: string) => void;
  stakeAddress?: string;
  onChangeStakeAddress?: (stakeAddr: string) => void;
  accountXpub?: string;
  onChangeAccountXpub?: (xpub: string) => void;
  addressPathMap?: Record<string, WitnessPathDescriptor>;
  changeAddress?: string;
  /**
   * Danh sách UTXO hiện tại lấy từ cardanoNode.ts (hoặc nhập tạm khi test trên máy).
   */
  utxos?: UtxoInputItem[];
  /**
   * Tham số giao thức Cardano (có thể lấy từ node/API hoặc dùng mặc định mainnet/testnet).
   */
  protocolParams?: ProtocolParamsInput;
  /**
   * Mở camera quét mã QR Account xPub (CARDANO_XPUB_ACCOUNT) từ Ví Lạnh.
   */
  onScanXpubQr?: (onScanned: (rawValue: string) => void) => void;
  /**
   * Mở camera quét mã QR 2 (CARDANO_SIGNED_TX) trả về từ Ví Lạnh.
   */
  onOpenQrScanner?: (onScanned: (rawValue: string) => void) => void;
  /**
   * Hiển thị mã QR 1 (CARDANO_RAW_TX) để Ví Lạnh quét.
   */
  onRenderRawQr?: (rawQrJson: string) => React.ReactNode;
  /**
   * Phát sóng giao dịch đã ký lên mạng Cardano qua cardanoNode.ts.
   */
  onSubmitSignedTx?: (
    signedTxHex: string,
    txNetwork: CardanoNetwork
  ) => Promise<HotWalletSubmitResult>;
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

function lovelaceToAdaDisplay(lovelaceStr: string): string {
  try {
    const val = BigInt(lovelaceStr);
    const whole = val / 1_000_000n;
    const frac = (val % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
    return frac ? `${whole.toString()}.${frac}` : whole.toString();
  } catch {
    return lovelaceStr;
  }
}

export const HotWalletScreen: React.FC<HotWalletScreenProps> = ({
  network = 'mainnet',
  nodeConfig,
  watchAddress: externalWatchAddress,
  onChangeWatchAddress,
  stakeAddress: externalStakeAddress,
  onChangeStakeAddress,
  accountXpub: externalAccountXpub,
  onChangeAccountXpub,
  addressPathMap: externalAddressPathMap,
  changeAddress: externalChangeAddress,
  utxos = [],
  protocolParams = DEFAULT_PROTOCOL_PARAMS,
  onScanXpubQr,
  onOpenQrScanner,
  onRenderRawQr,
  onSubmitSignedTx,
}) => {
  const [lang] = useWalletLanguage();
  const effectiveNodeConfig = useMemo<CardanoNodeConfig>(
    () => ({
      network,
      ...nodeConfig,
    }),
    [network, nodeConfig]
  );

  // Watch-only: chỉ lưu địa chỉ công khai / xPub, tuyệt đối không lưu seed/private key
  const [internalWatchAddress, setInternalWatchAddress] = useState<string>('');
  const [internalAccountXpub, setInternalAccountXpub] = useState<string>('');
  const watchAddress = externalWatchAddress ?? internalWatchAddress;
  const accountXpub = externalAccountXpub ?? internalAccountXpub;
  const [clipboardNotice, setClipboardNotice] = useState<string>('');
  const [syncedUtxos, setSyncedUtxos] = useState<UtxoInputItem[]>([]);
  const [syncedProtocolParams, setSyncedProtocolParams] =
    useState<ProtocolParamsInput | null>(null);
  const [manualUtxoJson, setManualUtxoJson] = useState<string>('');
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncStatus, setSyncStatus] = useState<string>('');

  // Thông tin tạo giao dịch thô (Raw Tx) để xuất Mã QR 1
  const [recipientAddress, setRecipientAddress] = useState<string>('');
  const [amountAdaInput, setAmountAdaInput] = useState<string>('');
  const [tokenPolicyIdInput, setTokenPolicyIdInput] = useState<string>('');
  const [tokenAssetNameHexInput, setTokenAssetNameHexInput] = useState<string>('');
  const [tokenAmountInput, setTokenAmountInput] = useState<string>('');
  const [ttlSlotInput, setTtlSlotInput] = useState<string>('99999999');

  const [rawTxPayload, setRawTxPayload] = useState<RawTxQrPayload | null>(null);

  // Nhận Mã QR 2 (Signed Tx) từ Ví Lạnh & phát sóng
  const [signedQrInput, setSignedQrInput] = useState<string>('');
  const [signedTxHex, setSignedTxHex] = useState<string>('');
  const [signedTxHash, setSignedTxHash] = useState<string>('');
  const [submitStatus, setSubmitStatus] = useState<string>('');
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);

  const clearGeneratedTxFlow = () => {
    setRawTxPayload(null);
    setSignedTxHex('');
    setSignedTxHash('');
    setSubmitStatus('');
  };

  const rawQrString = useMemo(() => {
    if (!rawTxPayload) return '';
    return JSON.stringify(rawTxPayload);
  }, [rawTxPayload]);

  const activeProtocolParams = syncedProtocolParams ?? protocolParams;

  const currentUtxoSource = useMemo<UtxoInputItem[]>(() => {
    if (syncedUtxos.length > 0) return syncedUtxos;
    return utxos;
  }, [syncedUtxos, utxos]);

  const availableAssets = useMemo(() => {
    const map = new Map<string, { policyIdHex: string; assetNameHex: string; total: bigint }>();
    for (const u of currentUtxoSource) {
      if (!u.assets) continue;
      for (const a of u.assets) {
        const key = `${a.policyIdHex}:${a.assetNameHex}`;
        const prev = map.get(key);
        const qty = /^\d+$/.test(a.amount) ? BigInt(a.amount) : 0n;
        if (prev) prev.total += qty;
        else map.set(key, { policyIdHex: a.policyIdHex, assetNameHex: a.assetNameHex, total: qty });
      }
    }
    return Array.from(map.values());
  }, [currentUtxoSource]);

  const totalWatchAda = useMemo(() => {
    let totalLovelace = 0n;
    for (const u of currentUtxoSource) {
      if (/^\d+$/.test(u.coinLovelace)) {
        totalLovelace += BigInt(u.coinLovelace);
      }
    }
    const whole = totalLovelace / 1_000_000n;
    const frac = (totalLovelace % 1_000_000n)
      .toString()
      .padStart(6, '0')
      .replace(/0+$/, '');
    return frac ? `${whole}.${frac}` : whole.toString();
  }, [currentUtxoSource]);

  const xpubDerived = useMemo(() => {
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

  const activeAddressPathMap =
    externalAddressPathMap ??
    (xpubDerived?.valid
      ? (xpubDerived.pool.pathByAddress as Record<string, WitnessPathDescriptor>)
      : undefined);

  const activeChangeAddress =
    externalChangeAddress?.trim() ||
    (xpubDerived?.valid ? xpubDerived.pool.addresses[20] : '') ||
    watchAddress.trim();

  const updateWatchAddress = (val: string) => {
    setInternalWatchAddress(val);
    onChangeWatchAddress?.(val);
    if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
  };

  const updateAccountXpub = (val: string) => {
    setInternalAccountXpub(val);
    if (onChangeAccountXpub) {
      onChangeAccountXpub(val);
    } else if (val.trim()) {
      try {
        const pool = deriveAccountAddressPoolPure(val, network, 20);
        setInternalWatchAddress(pool.primaryBaseAddress);
        onChangeWatchAddress?.(pool.primaryBaseAddress);
        onChangeStakeAddress?.(pool.stakeAddress);
      } catch {
        // Chờ nhập đủ
      }
    }
    if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
  };

  const handleScanXpubQr = () => {
    if (!onScanXpubQr) return;
    onScanXpubQr((scanned) => {
      updateAccountXpub(scanned);
    });
  };

  const handleCopyWatchAddress = async () => {
    if (!watchAddress.trim()) return;
    try {
      const res = await copyWithAutoClear(watchAddress, 60_000);
      setClipboardNotice(
        res.copied
          ? tr(lang, 'Đã copy địa chỉ ví (tự xóa clipboard sau 60 giây).', 'Wallet address copied (clipboard auto-clears in 60s).')
          : tr(lang, 'Hãy chọn trực tiếp địa chỉ để copy trên thiết bị này.', 'Select the address directly to copy on this device.')
      );
    } catch {
      setClipboardNotice(tr(lang, 'Không thể truy cập clipboard tự động.', 'Unable to access clipboard automatically.'));
    }
  };

  const handleSyncFromNode = async () => {
    try {
      const addrCheck = validateCardanoAddress(watchAddress, network);
      if (!addrCheck.valid) {
        throw new Error(
          `${tr(lang, 'Địa chỉ ví theo dõi (watch-only) không hợp lệ:', 'Invalid watch-only address:')} ${addrCheck.reason}`
        );
      }

      setIsSyncing(true);
      setSyncStatus(
        tr(lang, 'Đang tải UTXO, tham số giao thức và slot mới nhất...', 'Loading latest UTXOs, protocol parameters, and slot...')
      );

      const targetAddresses = xpubDerived?.valid
        ? Array.from(new Set([watchAddress.trim(), ...xpubDerived.pool.addresses].filter(Boolean)))
        : [watchAddress.trim()];

      const [fetchedUtxos, fetchedParams, currentSlot] = await Promise.all([
        targetAddresses.length > 1
          ? fetchAddressesUtxos(effectiveNodeConfig, targetAddresses)
          : fetchAddressUtxos(effectiveNodeConfig, watchAddress.trim()),
        fetchProtocolParams(effectiveNodeConfig),
        fetchCurrentSlot(effectiveNodeConfig),
      ]);

      setSyncedUtxos(fetchedUtxos);
      setSyncedProtocolParams(fetchedParams);
      setTtlSlotInput(String(currentSlot + 7200));
      clearGeneratedTxFlow();
      setSyncStatus(
        `Đã đồng bộ ${fetchedUtxos.length} UTXO${
          targetAddresses.length > 1 ? ` (${targetAddresses.length} địa chỉ)` : ''
        } • Slot hiện tại: ${currentSlot} (TTL gợi ý: ${currentSlot + 7200})`
      );
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : 'Không thể đồng bộ dữ liệu từ node.';
      setSyncStatus(`Lỗi đồng bộ: ${msg}`);
      Alert.alert('Lỗi đồng bộ Node', msg);
    } finally {
      setIsSyncing(false);
    }
  };

  const resolveActiveUtxos = (): UtxoInputItem[] => {
    if (currentUtxoSource.length > 0) return currentUtxoSource;
    if (!manualUtxoJson.trim()) return [];
    const parsed = JSON.parse(manualUtxoJson.trim());
    if (!Array.isArray(parsed)) {
      throw new Error('UTXO JSON phải là một mảng các UTXO.');
    }
    return parsed as UtxoInputItem[];
  };

  const adaStringToLovelaceString = (adaStr: string): string => {
    const cleaned = adaStr.trim();
    if (!/^\d+(\.\d{1,6})?$/.test(cleaned)) {
      throw new Error('Số ADA không hợp lệ (chỉ hỗ trợ tối đa 6 chữ số thập phân).');
    }
    const [wholePart, fracPart = ''] = cleaned.split('.');
    const paddedFrac = fracPart.padEnd(6, '0');
    const lovelace = BigInt(wholePart) * 1_000_000n + BigInt(paddedFrac);
    if (lovelace <= 0n) {
      throw new Error('Số ADA chuyển đi phải lớn hơn 0.');
    }
    return lovelace.toString();
  };

  const recipientPoisonWarning = useMemo(() => {
    if (!recipientAddress.trim()) return null;
    const known = [
      watchAddress,
      externalStakeAddress ?? '',
      ...(xpubDerived?.valid ? xpubDerived.pool.addresses : []),
      ...currentUtxoSource.map((u) => u.address),
    ].filter(Boolean);
    const res = detectAddressPoisoningLookalike(recipientAddress, known);
    return res.isSuspiciousLookalike ? res : null;
  }, [recipientAddress, watchAddress, externalStakeAddress, xpubDerived, currentUtxoSource]);

  const handleBuildRawTxQr = () => {
    try {
      const addrCheck = validateCardanoAddress(watchAddress, network);
      if (!addrCheck.valid) {
        throw new Error(`Địa chỉ ví theo dõi (watch-only) không hợp lệ: ${addrCheck.reason}`);
      }

      const activeUtxos = resolveActiveUtxos();
      if (activeUtxos.length === 0) {
        throw new Error('Chưa có UTXO đầu vào. Hãy đồng bộ từ node hoặc nhập UTXO test.');
      }

      const amountLovelace = adaStringToLovelaceString(amountAdaInput);
      const ttlSlot = Number(ttlSlotInput.trim());
      if (!Number.isInteger(ttlSlot) || ttlSlot <= 0) {
        throw new Error('TTL Slot phải là số nguyên dương.');
      }

      const assetsToSend: UtxoAssetItem[] = [];
      const cleanPolicy = tokenPolicyIdInput.trim().toLowerCase();
      const cleanAssetHex = tokenAssetNameHexInput.trim().toLowerCase();
      const cleanTokenAmt = tokenAmountInput.trim();
      if (cleanPolicy || cleanTokenAmt) {
        if (!/^[0-9a-f]{56}$/.test(cleanPolicy)) {
          throw new Error('Policy ID phải là chuỗi hex 56 ký tự (28 bytes).');
        }
        if (cleanAssetHex && !/^[0-9a-f]+$/.test(cleanAssetHex)) {
          throw new Error('Asset Name Hex phải là chuỗi hex hợp lệ (hoặc để trống).');
        }
        if (!/^\d+$/.test(cleanTokenAmt) || BigInt(cleanTokenAmt) <= 0n) {
          throw new Error('Số lượng Token phải là số nguyên dương.');
        }
        assetsToSend.push({
          policyIdHex: cleanPolicy,
          assetNameHex: cleanAssetHex,
          amount: cleanTokenAmt,
        });
      }

      const built = buildRawTransaction({
        network,
        changeAddress: activeChangeAddress,
        utxos: activeUtxos,
        outputs: [
          {
            recipientAddress: recipientAddress.trim(),
            amountLovelace,
            ...(assetsToSend.length > 0 ? { assets: assetsToSend } : {}),
          },
        ],
        protocolParams: activeProtocolParams,
        ttlSlot,
        addressPathMap: activeAddressPathMap,
      });

      setRawTxPayload(built);
      setSignedTxHex('');
      setSignedTxHash('');
      setSubmitStatus('');
    } catch (err) {
      Alert.alert(
        'Không thể tạo Raw Tx',
        err instanceof Error ? err.message : 'Lỗi khi dựng giao dịch thô.'
      );
    }
  };

  const handleApplySignedQrContent = (content: string) => {
    const check = validateScannedQrData(content, {
      expectedKind: 'CARDANO_SIGNED_TX',
      expectedNetwork: network,
    });

    const parsedSignedHex =
      check.parsedPayload && typeof check.parsedPayload.signedTxHex === 'string'
        ? check.parsedPayload.signedTxHex
        : '';
    const parsedTxHash =
      check.txHashHex ??
      (check.parsedPayload && typeof check.parsedPayload.txHashHex === 'string'
        ? check.parsedPayload.txHashHex
        : '');

    if (!check.valid || check.kind !== 'CARDANO_SIGNED_TX' || !parsedSignedHex) {
      Alert.alert(
        'Mã QR chữ ký không hợp lệ',
        check.valid
          ? 'Payload không phải giao dịch đã ký hợp lệ.'
          : check.reason ?? 'Mã QR chữ ký không hợp lệ.'
      );
      return;
    }

    if (
      rawTxPayload &&
      parsedTxHash &&
      parsedTxHash.trim().toLowerCase() !== rawTxPayload.txBodyHashHex.trim().toLowerCase()
    ) {
      Alert.alert(
        'Tx Hash không khớp Mã QR 1',
        `Mã QR 2 có hash ${parsedTxHash.slice(
          0,
          16
        )}..., không khớp với Tx Body Hash ${rawTxPayload.txBodyHashHex.slice(
          0,
          16
        )}... của QR 1 hiện tại.`
      );
      return;
    }

    setSignedTxHex(parsedSignedHex);
    setSignedTxHash(parsedTxHash || rawTxPayload?.txBodyHashHex || '');
    setSubmitStatus('Đã nhận chữ ký khớp hợp lệ từ Ví Lạnh, sẵn sàng phát sóng.');
  };

  const handleScanSignedQr = () => {
    if (onOpenQrScanner) {
      onOpenQrScanner((scanned) => {
        setSignedQrInput(scanned);
        handleApplySignedQrContent(scanned);
      });
    } else {
      handleApplySignedQrContent(signedQrInput);
    }
  };

  const handleBroadcastSignedTx = async () => {
    try {
      if (!signedTxHex) {
        throw new Error('Chưa có giao dịch đã ký (Signed Tx) để phát sóng.');
      }

      setIsSubmitting(true);
      setSubmitStatus('Đang gửi giao dịch lên mạng Cardano...');

      const res = onSubmitSignedTx
        ? await onSubmitSignedTx(signedTxHex, network)
        : await submitSignedTransaction(effectiveNodeConfig, signedTxHex);

      setSubmitStatus(
        `Đã phát sóng thành công! Tx Hash: ${res.txHash}${
          'rawOrSubmittedMessage' in res && res.rawOrSubmittedMessage
            ? ` (${res.rawOrSubmittedMessage})`
            : ''
        }`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Phát sóng giao dịch thất bại.';
      setSubmitStatus(`Lỗi: ${msg}`);
      Alert.alert('Lỗi phát sóng giao dịch', msg);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.title}>
        {tr(lang, 'Ví Nóng Cardano (Watch-only & Relay)', 'Cardano Hot Wallet (Watch-only & Relay)')}
      </Text>
      <Text style={styles.subtitle}>
        {tr(lang, 'Mạng:', 'Network:')} {network.toUpperCase()} •{' '}
        {tr(lang, 'Không lưu seed/private key • Trao đổi qua QR', 'Zero seed/private keys • Air-gapped QR')}
      </Text>

      {/* Khối 1: Theo dõi địa chỉ công khai (Watch-only) */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '1. Theo dõi Ví (Watch-only)', '1. Watch-Only Wallet Setup')}
        </Text>

        <Text style={styles.label}>
          {tr(lang, 'Account xPub từ Ví Lạnh (tùy chọn đa địa chỉ 0/1)', 'Account xPub from Cold Wallet (optional multi-address 0/1)')}
        </Text>
        <TextInput
          style={styles.input}
          value={accountXpub}
          onChangeText={updateAccountXpub}
          placeholder={tr(
            lang,
            'xpub1... hoặc JSON {"kind":"CARDANO_XPUB_ACCOUNT",...}',
            'xpub1... or JSON {"kind":"CARDANO_XPUB_ACCOUNT",...}'
          )}
          placeholderTextColor="#777"
          autoCapitalize="none"
        />
        {onScanXpubQr ? (
          <TouchableOpacity style={styles.btnSecondary} onPress={handleScanXpubQr}>
            <Text style={styles.btnText}>
              {tr(lang, 'Quét Mã QR Account xPub từ Ví Lạnh', 'Scan Account xPub QR from Cold Wallet')}
            </Text>
          </TouchableOpacity>
        ) : null}
        {xpubDerived ? (
          <Text style={styles.statusText}>
            {xpubDerived.valid
              ? tr(
                  lang,
                  `xPub hợp lệ • Quét ${xpubDerived.pool.addresses.length} địa chỉ (role 0 & 1) • Change: 1/0`,
                  `Valid xPub • Tracking ${xpubDerived.pool.addresses.length} addresses (role 0 & 1) • Change: 1/0`
                )
              : `${tr(lang, 'Lỗi xPub:', 'xPub Error:')} ${xpubDerived.reason}`}
          </Text>
        ) : null}

        <Text style={styles.label}>
          {tr(lang, 'Địa chỉ ví công khai (addr1... / addr_test1...)', 'Public Base Address (addr1... / addr_test1...)')}
        </Text>
        <TextInput
          style={styles.input}
          value={watchAddress}
          onChangeText={updateWatchAddress}
          placeholder="addr1..."
          placeholderTextColor="#777"
          autoCapitalize="none"
        />
        {watchAddress.trim() ? (
          <>
            <AddressHighlight
              label={tr(lang, 'Đối chiếu 6 ký tự đầu/cuối:', 'Verify first/last 6 characters:')}
              address={watchAddress}
            />
            <TouchableOpacity
              style={styles.btnSecondary}
              onPress={() => void handleCopyWatchAddress()}
            >
              <Text style={styles.btnText}>
                {tr(lang, 'Copy địa chỉ ví (tự xóa sau 60s)', 'Copy address (auto-clear in 60s)')}
              </Text>
            </TouchableOpacity>
          </>
        ) : null}
        {clipboardNotice ? <Text style={styles.statusText}>{clipboardNotice}</Text> : null}
        {externalStakeAddress ? (
          <Text style={styles.infoText}>
            {tr(lang, 'Stake Addr đồng bộ:', 'Synced Stake Addr:')} {externalStakeAddress.slice(0, 18)}...{externalStakeAddress.slice(-8)}
          </Text>
        ) : null}

        <TouchableOpacity
          style={[styles.btnSecondary, isSyncing && styles.btnDisabled]}
          onPress={handleSyncFromNode}
          disabled={isSyncing}
        >
          {isSyncing ? (
            <ActivityIndicator color="#ffffff" size="small" />
          ) : (
            <Text style={styles.btnText}>
              {tr(lang, 'Đồng bộ UTXO & Tham số từ Node', 'Sync UTXOs & Protocol Params from Node')}
            </Text>
          )}
        </TouchableOpacity>

        {syncStatus ? <Text style={styles.statusText}>{localizeNotice(lang, syncStatus)}</Text> : null}

        <Text style={styles.infoText}>
          {tr(lang, 'Số dư khả dụng:', 'Available Balance:')} {totalWatchAda} ADA ({currentUtxoSource.length} UTXO)
        </Text>

        {currentUtxoSource.length === 0 && (
          <>
            <Text style={styles.label}>
              {tr(lang, 'UTXO JSON tạm (khi chưa đồng bộ hoặc test offline)', 'Manual UTXO JSON (before sync or offline testing)')}
            </Text>
            <TextInput
              style={[styles.input, styles.multilineInput]}
              value={manualUtxoJson}
              onChangeText={(val) => {
                setManualUtxoJson(val);
                if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
              }}
              multiline
              placeholder='[{"txHashHex":"...","index":0,"address":"addr...","coinLovelace":"5000000"}]'
              placeholderTextColor="#777"
            />
          </>
        )}
      </View>

      {/* Khối 2: Tạo giao dịch thô & Xuất Mã QR 1 */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '2. Tạo Raw Tx & Xuất Mã QR 1 sang Ví Lạnh', '2. Build Raw Tx & Export QR 1 to Cold Wallet')}
        </Text>

        <Text style={styles.label}>{tr(lang, 'Địa chỉ người nhận', 'Recipient Address')}</Text>
        <TextInput
          style={styles.input}
          value={recipientAddress}
          onChangeText={(val) => {
            setRecipientAddress(val);
            if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
          }}
          placeholder="addr1..."
          placeholderTextColor="#777"
          autoCapitalize="none"
        />
        {recipientAddress.trim() ? (
          <>
            <AddressHighlight
              label={tr(
                lang,
                'Kiểm tra đầu / giữa / cuối & #TAG4 người nhận:',
                'Verify head / middle / tail & #TAG4:'
              )}
              address={recipientAddress}
            />
            {recipientPoisonWarning?.matchedAddress ? (
              <Text style={[styles.statusText, { color: '#f87171', fontWeight: '700' }]}>
                {tr(
                  lang,
                  `CẢNH BÁO ADDRESS POISONING: Địa chỉ nhận gần giống đầu/cuối với ${recipientPoisonWarning.matchedAddress.slice(0, 12)}...${recipientPoisonWarning.matchedAddress.slice(-8)} nhưng KHÁC phần giữa! Hãy kiểm tra #TAG4 và từng ký tự ở giữa.`,
                  `ADDRESS POISONING ALERT: Recipient looks like ${recipientPoisonWarning.matchedAddress.slice(0, 12)}...${recipientPoisonWarning.matchedAddress.slice(-8)} at head/tail but DIFFERS in the middle! Verify #TAG4 carefully.`
                )}
              </Text>
            ) : null}
          </>
        ) : null}

        <Text style={styles.label}>{tr(lang, 'Số lượng ADA chuyển', 'ADA Amount to Send')}</Text>
        <TextInput
          style={styles.input}
          value={amountAdaInput}
          onChangeText={(val) => {
            setAmountAdaInput(val);
            if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
          }}
          keyboardType="decimal-pad"
          placeholder={tr(lang, 'Ví dụ: 10.5 (hoặc ~1.5–2 ADA nếu kèm Token)', 'e.g. 10.5 (or ~1.5–2 ADA with Token)')}
          placeholderTextColor="#777"
        />

        <Text style={styles.label}>
          {tr(lang, 'Đính kèm Native Token / NFT (tùy chọn)', 'Attach Native Token / NFT (optional)')}
        </Text>
        {availableAssets.length > 0 && (
          <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 6 }}>
            {availableAssets.map((a) => (
              <TouchableOpacity
                key={`${a.policyIdHex}:${a.assetNameHex}`}
                style={styles.btnSecondary}
                onPress={() => {
                  setTokenPolicyIdInput(a.policyIdHex);
                  setTokenAssetNameHexInput(a.assetNameHex);
                  if (!tokenAmountInput.trim()) setTokenAmountInput('1');
                  if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
                }}
              >
                <Text style={styles.btnText}>
                  {a.policyIdHex.slice(0, 8)}... ({a.total.toString()})
                </Text>
              </TouchableOpacity>
            ))}
          </View>
        )}
        <TextInput
          style={styles.input}
          value={tokenPolicyIdInput}
          onChangeText={(val) => {
            setTokenPolicyIdInput(val);
            if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
          }}
          placeholder={tr(lang, 'Policy ID (56 hex) — để trống nếu chỉ chuyển ADA', 'Policy ID (56 hex) — leave empty for ADA only')}
          placeholderTextColor="#777"
          autoCapitalize="none"
        />
        {(tokenPolicyIdInput.trim() || tokenAmountInput.trim()) && (
          <>
            <TextInput
              style={styles.input}
              value={tokenAssetNameHexInput}
              onChangeText={(val) => {
                setTokenAssetNameHexInput(val);
                if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
              }}
              placeholder={tr(lang, 'Asset Name Hex (ví dụ: 484f534b59)', 'Asset Name Hex (e.g. 484f534b59)')}
              placeholderTextColor="#777"
              autoCapitalize="none"
            />
            <TextInput
              style={styles.input}
              value={tokenAmountInput}
              onChangeText={(val) => {
                setTokenAmountInput(val);
                if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
              }}
              keyboardType="number-pad"
              placeholder={tr(lang, 'Số lượng token (số nguyên dương)', 'Token quantity (positive integer)')}
              placeholderTextColor="#777"
            />
          </>
        )}

        <Text style={styles.label}>
          {tr(lang, 'TTL Slot (thời hạn hiệu lực giao dịch)', 'TTL Slot (transaction expiry)')}
        </Text>
        <TextInput
          style={styles.input}
          value={ttlSlotInput}
          onChangeText={(val) => {
            setTtlSlotInput(val);
            if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
          }}
          keyboardType="number-pad"
          placeholder="99999999"
          placeholderTextColor="#777"
        />

        <TouchableOpacity style={styles.btnPrimary} onPress={handleBuildRawTxQr}>
          <Text style={styles.btnText}>
            {tr(lang, 'Tạo Raw Tx & Xuất Mã QR 1', 'Build Raw Tx & Show QR 1')}
          </Text>
        </TouchableOpacity>

        {rawTxPayload && (
          <View style={styles.infoBox}>
            <Text style={styles.infoText}>
              Tx Body Hash: {rawTxPayload.txBodyHashHex}
            </Text>
            <Text style={styles.infoText}>
              {tr(lang, 'Phí ước tính:', 'Estimated Fee:')} {lovelaceToAdaDisplay(rawTxPayload.feeLovelace)} ADA
            </Text>
            {onRenderRawQr ? (
              <View style={styles.qrSlot}>{onRenderRawQr(rawQrString)}</View>
            ) : (
              <Text style={styles.monoSmall} selectable>
                {rawQrString}
              </Text>
            )}
          </View>
        )}
      </View>

      {/* Khối 3: Nhận Mã QR 2 (Signed Tx) & Phát sóng */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '3. Quét Mã QR 2 (Signed Tx) & Phát Sóng', '3. Scan QR 2 (Signed Tx) & Broadcast')}
        </Text>

        {onOpenQrScanner ? (
          <TouchableOpacity style={styles.btnSecondary} onPress={handleScanSignedQr}>
            <Text style={styles.btnText}>
              {tr(lang, 'Mở Camera Quét Mã QR 2 từ Ví Lạnh', 'Open Camera to Scan QR 2 from Cold Wallet')}
            </Text>
          </TouchableOpacity>
        ) : (
          <>
            <TextInput
              style={[styles.input, styles.multilineInput]}
              value={signedQrInput}
              onChangeText={setSignedQrInput}
              multiline
              placeholder={tr(
                lang,
                'Dán JSON CARDANO_SIGNED_TX hoặc signedTxHex đã ký từ Ví Lạnh...',
                'Paste CARDANO_SIGNED_TX JSON or signedTxHex from Cold Wallet...'
              )}
              placeholderTextColor="#777"
            />
            <TouchableOpacity style={styles.btnSecondary} onPress={handleScanSignedQr}>
              <Text style={styles.btnText}>{tr(lang, 'Xác thực Mã QR 2', 'Verify QR 2')}</Text>
            </TouchableOpacity>
          </>
        )}

        {signedTxHash ? (
          <Text style={styles.infoText}>Signed Tx Hash: {signedTxHash}</Text>
        ) : null}

        <TouchableOpacity
          style={[styles.btnSend, (!signedTxHex || isSubmitting) && styles.btnDisabled]}
          onPress={handleBroadcastSignedTx}
          disabled={!signedTxHex || isSubmitting}
        >
          <Text style={styles.btnText}>
            {isSubmitting
              ? tr(lang, 'Đang phát sóng...', 'Broadcasting...')
              : tr(lang, 'Phát Sóng Giao Dịch Lên Cardano', 'Broadcast Transaction to Cardano')}
          </Text>
        </TouchableOpacity>

        {submitStatus ? <Text style={styles.statusText}>{localizeNotice(lang, submitStatus)}</Text> : null}
      </View>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#0f172a' },
  content: { padding: 16, gap: 14, paddingBottom: 40 },
  title: { fontSize: 20, fontWeight: '700', color: '#f8fafc' },
  subtitle: { fontSize: 13, color: '#94a3b8' },
  card: {
    backgroundColor: '#1e293b',
    borderRadius: 12,
    padding: 14,
    gap: 10,
    borderWidth: 1,
    borderColor: '#334155',
  },
  cardTitle: { fontSize: 15, fontWeight: '700', color: '#38bdf8' },
  label: { fontSize: 12, color: '#cbd5e1', marginTop: 4 },
  input: {
    backgroundColor: '#0f172a',
    color: '#f8fafc',
    borderWidth: 1,
    borderColor: '#475569',
    borderRadius: 8,
    padding: 10,
    fontSize: 13,
  },
  multilineInput: { minHeight: 72, textAlignVertical: 'top' },
  btnPrimary: {
    backgroundColor: '#0284c7',
    paddingVertical: 11,
    paddingHorizontal: 14,
    borderRadius: 8,
    alignItems: 'center',
  },
  btnSecondary: {
    backgroundColor: '#334155',
    paddingVertical: 10,
    paddingHorizontal: 12,
    borderRadius: 8,
    alignItems: 'center',
  },
  btnSend: {
    backgroundColor: '#16a34a',
    paddingVertical: 12,
    paddingHorizontal: 16,
    borderRadius: 8,
    alignItems: 'center',
  },
  btnDisabled: { opacity: 0.45 },
  btnText: { color: '#ffffff', fontWeight: '600', fontSize: 13 },
  infoBox: {
    backgroundColor: '#0f172a',
    borderRadius: 8,
    padding: 10,
    gap: 4,
    borderWidth: 1,
    borderColor: '#334155',
  },
  infoText: { fontSize: 12, color: '#e2e8f0' },
  statusText: { fontSize: 12, color: '#fde68a' },
  monoSmall: { fontSize: 11, color: '#bae6fd', marginTop: 6 },
  qrSlot: { marginTop: 8, alignItems: 'center' },
});