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
  UtxoInputItem,
  buildRawTransaction,
} from '../core/transaction';
import { validateScannedQrData } from '../security/qrValidator';
import {
  CardanoNodeConfig,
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
   * Danh sách UTXO hiện tại lấy từ cardanoNode.ts (hoặc nhập tạm khi test trên máy).
   */
  utxos?: UtxoInputItem[];
  /**
   * Tham số giao thức Cardano (có thể lấy từ node/API hoặc dùng mặc định mainnet/testnet).
   */
  protocolParams?: ProtocolParamsInput;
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
  utxos = [],
  protocolParams = DEFAULT_PROTOCOL_PARAMS,
  onOpenQrScanner,
  onRenderRawQr,
  onSubmitSignedTx,
}) => {
  const effectiveNodeConfig = useMemo<CardanoNodeConfig>(
    () => ({
      network,
      ...nodeConfig,
    }),
    [network, nodeConfig]
  );

  // Watch-only: chỉ lưu địa chỉ công khai, tuyệt đối không lưu seed/private key
  const [watchAddress, setWatchAddress] = useState<string>('');
  const [syncedUtxos, setSyncedUtxos] = useState<UtxoInputItem[]>([]);
  const [syncedProtocolParams, setSyncedProtocolParams] =
    useState<ProtocolParamsInput | null>(null);
  const [manualUtxoJson, setManualUtxoJson] = useState<string>('');
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncStatus, setSyncStatus] = useState<string>('');

  // Thông tin tạo giao dịch thô (Raw Tx) để xuất Mã QR 1
  const [recipientAddress, setRecipientAddress] = useState<string>('');
  const [amountAdaInput, setAmountAdaInput] = useState<string>('');
  const [ttlSlotInput, setTtlSlotInput] = useState<string>('99999999');

  const [rawTxPayload, setRawTxPayload] = useState<RawTxQrPayload | null>(null);

  // Nhận Mã QR 2 (Signed Tx) từ Ví Lạnh & phát sóng
  const [signedQrInput, setSignedQrInput] = useState<string>('');
  const [signedTxHex, setSignedTxHex] = useState<string>('');
  const [signedTxHash, setSignedTxHash] = useState<string>('');
  const [submitStatus, setSubmitStatus] = useState<string>('');
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);

  const rawQrString = useMemo(() => {
    if (!rawTxPayload) return '';
    return JSON.stringify(rawTxPayload);
  }, [rawTxPayload]);

  const activeProtocolParams = syncedProtocolParams ?? protocolParams;

  const currentUtxoSource = useMemo<UtxoInputItem[]>(() => {
    if (syncedUtxos.length > 0) return syncedUtxos;
    return utxos;
  }, [syncedUtxos, utxos]);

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

  const handleSyncFromNode = async () => {
    try {
      const addrCheck = validateCardanoAddress(watchAddress, network);
      if (!addrCheck.valid) {
        throw new Error(
          `Địa chỉ ví theo dõi (watch-only) không hợp lệ: ${addrCheck.reason}`
        );
      }

      setIsSyncing(true);
      setSyncStatus('Đang tải UTXO, tham số giao thức và slot mới nhất...');

      const [fetchedUtxos, fetchedParams, currentSlot] = await Promise.all([
        fetchAddressUtxos(effectiveNodeConfig, watchAddress.trim()),
        fetchProtocolParams(effectiveNodeConfig),
        fetchCurrentSlot(effectiveNodeConfig),
      ]);

      setSyncedUtxos(fetchedUtxos);
      setSyncedProtocolParams(fetchedParams);
      setTtlSlotInput(String(currentSlot + 7200));
      setSyncStatus(
        `Đã đồng bộ ${fetchedUtxos.length} UTXO • Slot hiện tại: ${currentSlot} (TTL gợi ý: ${
          currentSlot + 7200
        })`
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

      const built = buildRawTransaction({
        network,
        changeAddress: watchAddress.trim(),
        utxos: activeUtxos,
        outputs: [
          {
            recipientAddress: recipientAddress.trim(),
            amountLovelace,
          },
        ],
        protocolParams: activeProtocolParams,
        ttlSlot,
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
      check.parsedPayload && typeof check.parsedPayload.txHashHex === 'string'
        ? check.parsedPayload.txHashHex
        : check.txHashHex ?? '';

    if (!check.valid || check.kind !== 'CARDANO_SIGNED_TX' || !parsedSignedHex) {
      Alert.alert(
        'Mã QR chữ ký không hợp lệ',
        check.valid
          ? 'Payload không phải giao dịch đã ký hợp lệ.'
          : check.reason ?? 'Mã QR chữ ký không hợp lệ.'
      );
      return;
    }

    setSignedTxHex(parsedSignedHex);
    setSignedTxHash(parsedTxHash);
    setSubmitStatus('Đã nhận chữ ký hợp lệ từ Ví Lạnh, sẵn sàng phát sóng.');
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
      <Text style={styles.title}>Ví Nóng Cardano (Watch-only & Relay)</Text>
      <Text style={styles.subtitle}>
        Mạng: {network.toUpperCase()} • Không lưu seed/private key • Trao đổi qua QR
      </Text>

      {/* Khối 1: Theo dõi địa chỉ công khai (Watch-only) */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>1. Theo dõi Ví (Watch-only)</Text>
        <Text style={styles.label}>Địa chỉ ví công khai (addr1... / addr_test1...)</Text>
        <TextInput
          style={styles.input}
          value={watchAddress}
          onChangeText={setWatchAddress}
          placeholder="addr1..."
          placeholderTextColor="#777"
          autoCapitalize="none"
        />

        <TouchableOpacity
          style={[styles.btnSecondary, isSyncing && styles.btnDisabled]}
          onPress={handleSyncFromNode}
          disabled={isSyncing}
        >
          {isSyncing ? (
            <ActivityIndicator color="#ffffff" size="small" />
          ) : (
            <Text style={styles.btnText}>Đồng bộ UTXO & Tham số từ Node</Text>
          )}
        </TouchableOpacity>

        {syncStatus ? <Text style={styles.statusText}>{syncStatus}</Text> : null}

        <Text style={styles.infoText}>
          Số dư khả dụng: {totalWatchAda} ADA ({currentUtxoSource.length} UTXO)
        </Text>

        {currentUtxoSource.length === 0 && (
          <>
            <Text style={styles.label}>UTXO JSON tạm (khi chưa đồng bộ hoặc test offline)</Text>
            <TextInput
              style={[styles.input, styles.multilineInput]}
              value={manualUtxoJson}
              onChangeText={setManualUtxoJson}
              multiline
              placeholder='[{"txHashHex":"...","index":0,"address":"addr...","coinLovelace":"5000000"}]'
              placeholderTextColor="#777"
            />
          </>
        )}
      </View>

      {/* Khối 2: Tạo giao dịch thô & Xuất Mã QR 1 */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>2. Tạo Raw Tx & Xuất Mã QR 1 sang Ví Lạnh</Text>

        <Text style={styles.label}>Địa chỉ người nhận</Text>
        <TextInput
          style={styles.input}
          value={recipientAddress}
          onChangeText={setRecipientAddress}
          placeholder="addr1..."
          placeholderTextColor="#777"
          autoCapitalize="none"
        />

        <Text style={styles.label}>Số lượng ADA chuyển</Text>
        <TextInput
          style={styles.input}
          value={amountAdaInput}
          onChangeText={setAmountAdaInput}
          keyboardType="decimal-pad"
          placeholder="Ví dụ: 10.5"
          placeholderTextColor="#777"
        />

        <Text style={styles.label}>TTL Slot (thời hạn hiệu lực giao dịch)</Text>
        <TextInput
          style={styles.input}
          value={ttlSlotInput}
          onChangeText={setTtlSlotInput}
          keyboardType="number-pad"
          placeholder="99999999"
          placeholderTextColor="#777"
        />

        <TouchableOpacity style={styles.btnPrimary} onPress={handleBuildRawTxQr}>
          <Text style={styles.btnText}>Tạo Raw Tx & Xuất Mã QR 1</Text>
        </TouchableOpacity>

        {rawTxPayload && (
          <View style={styles.infoBox}>
            <Text style={styles.infoText}>
              Tx Body Hash: {rawTxPayload.txBodyHashHex}
            </Text>
            <Text style={styles.infoText}>
              Phí ước tính: {lovelaceToAdaDisplay(rawTxPayload.feeLovelace)} ADA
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
        <Text style={styles.cardTitle}>3. Quét Mã QR 2 (Signed Tx) & Phát Sóng</Text>

        {onOpenQrScanner ? (
          <TouchableOpacity style={styles.btnSecondary} onPress={handleScanSignedQr}>
            <Text style={styles.btnText}>Mở Camera Quét Mã QR 2 từ Ví Lạnh</Text>
          </TouchableOpacity>
        ) : (
          <>
            <TextInput
              style={[styles.input, styles.multilineInput]}
              value={signedQrInput}
              onChangeText={setSignedQrInput}
              multiline
              placeholder="Dán JSON CARDANO_SIGNED_TX hoặc signedTxHex đã ký từ Ví Lạnh..."
              placeholderTextColor="#777"
            />
            <TouchableOpacity style={styles.btnSecondary} onPress={handleScanSignedQr}>
              <Text style={styles.btnText}>Xác thực Mã QR 2</Text>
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
            {isSubmitting ? 'Đang phát sóng...' : 'Phát Sóng Giao Dịch Lên Cardano'}
          </Text>
        </TouchableOpacity>

        {submitStatus ? <Text style={styles.statusText}>{submitStatus}</Text> : null}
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