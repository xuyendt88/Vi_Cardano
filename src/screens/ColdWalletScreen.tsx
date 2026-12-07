import React, { useMemo, useState } from 'react';
import {
  Alert,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import {
  DerivedAccountKeys,
  deriveAccountKeys,
  generateSeedPhrase,
  isValidSeedPhrase,
  mnemonicToRootKey,
  wipeDerivedKeys,
} from '../core/crypto';
import { CardanoNetwork, deriveWalletAddresses } from '../core/address';
import {
  RawTxSummary,
  SignedTxQrPayload,
  inspectRawTransactionHex,
  signRawTransactionOffline,
} from '../core/transaction';
import {
  StakingInspectionResult,
  inspectStakingFromRawTxHex,
} from '../core/staking';
import { assertAirgappedOrThrow } from '../security/networkGuard';
import { validateScannedQrData } from '../security/qrValidator';

type SeedStrength = 128 | 256;

interface ColdWalletScreenProps {
  network?: CardanoNetwork;
  /**
   * Tuỳ chọn kết nối camera QR thực tế (QRScanner.tsx).
   * Nếu chưa gắn camera, bạn vẫn có thể dán/nhập chuỗi QR JSON hoặc rawTxHex để kiểm thử.
   */
  onOpenQrScanner?: (onScanned: (rawValue: string) => void) => void;
  /**
   * Tuỳ chọn hiển thị mã QR 2 (QRDisplay.tsx) cho chuỗi JSON payload đã ký.
   */
  onRenderSignedQr?: (signedQrJson: string) => React.ReactNode;
}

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

export const ColdWalletScreen: React.FC<ColdWalletScreenProps> = ({
  network = 'mainnet',
  onOpenQrScanner,
  onRenderSignedQr,
}) => {
  const [strength, setStrength] = useState<SeedStrength>(256);
  const [accountIndexInput, setAccountIndexInput] = useState<string>('0');
  const [mnemonicInput, setMnemonicInput] = useState<string>('');
  const [seedVisible, setSeedVisible] = useState<boolean>(false);

  // Địa chỉ công khai dẫn xuất tạm để hiển thị cho người dùng chuyển sang Ví Nóng (watch-only)
  const [publicAddresses, setPublicAddresses] = useState<{
    baseAddress: string;
    stakeAddress: string;
    stakeKeyHashHex: string;
  } | null>(null);

  // Dữ liệu Raw Tx nhận từ mã QR 1 của Ví Nóng
  const [qrInputText, setQrInputText] = useState<string>('');
  const [rawTxHex, setRawTxHex] = useState<string>('');
  const [txSummary, setTxSummary] = useState<RawTxSummary | null>(null);
  const [stakingSummary, setStakingSummary] = useState<StakingInspectionResult | null>(null);

  // Kết quả ký offline để xuất mã QR 2 sang Ví Nóng
  const [signedPayload, setSignedPayload] = useState<SignedTxQrPayload | null>(null);
  const [isBusy, setIsBusy] = useState<boolean>(false);

  const parsedAccountIndex = useMemo(() => {
    const n = Number(accountIndexInput.trim());
    return Number.isInteger(n) && n >= 0 ? n : 0;
  }, [accountIndexInput]);

  const signedQrString = useMemo(() => {
    if (!signedPayload) return '';
    return JSON.stringify(signedPayload);
  }, [signedPayload]);

  const handleGenerateNewSeed = async () => {
    try {
      setIsBusy(true);
      await assertAirgappedOrThrow();
      const freshMnemonic = generateSeedPhrase(strength);
      setMnemonicInput(freshMnemonic);
      setSeedVisible(true);
      setPublicAddresses(null);
    } catch (err) {
      Alert.alert(
        'Chặn thao tác trên Ví Lạnh',
        err instanceof Error ? err.message : 'Không thể tạo seed phrase.'
      );
    } finally {
      setIsBusy(false);
    }
  };

  const handleDerivePublicAddressesOnly = async () => {
    let rootKey: ReturnType<typeof mnemonicToRootKey> | null = null;
    let derived: DerivedAccountKeys | null = null;
    try {
      setIsBusy(true);
      await assertAirgappedOrThrow();

      if (!isValidSeedPhrase(mnemonicInput)) {
        throw new Error('Seed phrase không hợp lệ hoặc sai checksum BIP-39.');
      }

      rootKey = mnemonicToRootKey(mnemonicInput);
      derived = deriveAccountKeys(rootKey, parsedAccountIndex, 0);
      const addrs = deriveWalletAddresses(derived, network);

      setPublicAddresses({
        baseAddress: addrs.baseAddress,
        stakeAddress: addrs.stakeAddress,
        stakeKeyHashHex: addrs.stakeKeyHashHex,
      });
    } catch (err) {
      Alert.alert(
        'Lỗi dẫn xuất địa chỉ',
        err instanceof Error ? err.message : 'Không thể dẫn xuất địa chỉ.'
      );
    } finally {
      if (derived) {
        wipeDerivedKeys(derived);
      }
      try {
        rootKey?.free();
      } catch {
        // Bỏ qua nếu đã giải phóng
      }
      setIsBusy(false);
    }
  };

  const processRawQrContent = (content: string) => {
    const validation = validateScannedQrData(content, {
      expectedKind: 'CARDANO_RAW_TX',
      expectedNetwork: network,
    });

    const parsedRawHex =
      validation.parsedPayload && typeof validation.parsedPayload.rawTxHex === 'string'
        ? validation.parsedPayload.rawTxHex
        : '';

    if (!validation.valid || validation.kind !== 'CARDANO_RAW_TX' || !parsedRawHex) {
      Alert.alert(
        'Mã QR không hợp lệ',
        validation.valid
          ? 'Loại mã QR hoặc dữ liệu rawTxHex không đúng.'
          : validation.reason ?? 'Mã QR không hợp lệ.'
      );
      return;
    }

    try {
      const summary = inspectRawTransactionHex(
        parsedRawHex,
        publicAddresses?.baseAddress
      );
      const staking = inspectStakingFromRawTxHex(parsedRawHex);

      setRawTxHex(parsedRawHex);
      setTxSummary(summary);
      setStakingSummary(staking);
      setSignedPayload(null);
    } catch (err) {
      Alert.alert(
        'Lỗi đọc giao dịch thô',
        err instanceof Error ? err.message : 'Không thể phân tích Raw Tx.'
      );
    }
  };

  const handleScanRawQr = async () => {
    try {
      await assertAirgappedOrThrow();
      if (onOpenQrScanner) {
        onOpenQrScanner((scannedValue) => {
          setQrInputText(scannedValue);
          processRawQrContent(scannedValue);
        });
      } else {
        processRawQrContent(qrInputText);
      }
    } catch (err) {
      Alert.alert(
        'Vi phạm Air-gapped',
        err instanceof Error ? err.message : 'Thiết bị đang không an toàn.'
      );
    }
  };

  const handleSignOffline = async () => {
    let rootKey: ReturnType<typeof mnemonicToRootKey> | null = null;
    let derived: DerivedAccountKeys | null = null;
    try {
      setIsBusy(true);
      // Kiểm tra trạng thái mạng ngay trước khi ký
      await assertAirgappedOrThrow();

      if (!rawTxHex) {
        throw new Error('Chưa có giao dịch thô (Raw Tx) để ký.');
      }
      if (!isValidSeedPhrase(mnemonicInput)) {
        throw new Error('Seed phrase chưa hợp lệ hoặc chưa được nhập/tạo trên Ví Lạnh.');
      }

      const needsStakingWitness = Boolean(stakingSummary?.requiresStakingKeyWitness);
      rootKey = mnemonicToRootKey(mnemonicInput);
      derived = deriveAccountKeys(rootKey, parsedAccountIndex, 0);

      const signed = signRawTransactionOffline(rawTxHex, derived, {
        signWithStakingKey: needsStakingWitness,
      });

      setSignedPayload(signed);
      Alert.alert(
        'Ký ngoại tuyến thành công',
        `Tx Hash: ${signed.txHashHex.slice(0, 16)}... (Số chữ ký: ${signed.witnessCount}). Hãy quét mã QR 2 sang Ví Nóng để phát sóng.`
      );
    } catch (err) {
      Alert.alert(
        'Không thể ký giao dịch',
        err instanceof Error ? err.message : 'Đã xảy ra lỗi khi ký offline.'
      );
    } finally {
      // Luôn giải phóng khóa dẫn xuất và rootKey ngay sau khi ký
      if (derived) {
        wipeDerivedKeys(derived);
      }
      try {
        rootKey?.free();
      } catch {
        // Bỏ qua nếu đã giải phóng
      }
      setIsBusy(false);
    }
  };

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.title}>Ví Lạnh Cardano (Air-gapped)</Text>
      <Text style={styles.subtitle}>
        Mạng: {network.toUpperCase()} • Ký ngoại tuyến & trao đổi dữ liệu qua mã QR
      </Text>

      {/* Khối 1: Seed Phrase & Account CIP-1852 */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>1. Seed Phrase & Nhánh CIP-1852</Text>

        <View style={styles.row}>
          <TouchableOpacity
            style={[styles.btnSecondary, strength === 128 && styles.btnActive]}
            onPress={() => setStrength(128)}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>12 từ</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.btnSecondary, strength === 256 && styles.btnActive]}
            onPress={() => setStrength(256)}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>24 từ</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={styles.btnPrimary}
            onPress={handleGenerateNewSeed}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>Sinh Seed mới</Text>
          </TouchableOpacity>
        </View>

        <Text style={styles.label}>Account Index (CIP-1852: 0, 1, 2...)</Text>
        <TextInput
          style={styles.input}
          value={accountIndexInput}
          onChangeText={setAccountIndexInput}
          keyboardType="number-pad"
          placeholder="0"
          placeholderTextColor="#777"
        />

        <Text style={styles.label}>Cụm từ khôi phục (chỉ dùng ngoại tuyến)</Text>
        <TextInput
          style={[styles.input, styles.multilineInput]}
          value={mnemonicInput}
          onChangeText={setMnemonicInput}
          multiline
          secureTextEntry={!seedVisible}
          placeholder="Nhập 12 hoặc 24 từ seed phrase hoặc bấm Sinh Seed mới..."
          placeholderTextColor="#777"
        />

        <View style={styles.row}>
          <TouchableOpacity
            style={styles.btnSecondary}
            onPress={() => setSeedVisible((prev) => !prev)}
          >
            <Text style={styles.btnText}>{seedVisible ? 'Ẩn Seed' : 'Hiện Seed'}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={styles.btnPrimary}
            onPress={handleDerivePublicAddressesOnly}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>Lấy địa chỉ công khai</Text>
          </TouchableOpacity>
        </View>

        {publicAddresses && (
          <View style={styles.infoBox}>
            <Text style={styles.infoText}>Base Addr: {publicAddresses.baseAddress}</Text>
            <Text style={styles.infoText}>Stake Addr: {publicAddresses.stakeAddress}</Text>
          </View>
        )}
      </View>

      {/* Khối 2: Nhận Mã QR 1 (Raw Tx) & Kiểm tra trực quan */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>2. Quét Mã QR 1 (Raw Tx từ Ví Nóng)</Text>

        {onOpenQrScanner ? (
          <TouchableOpacity
            style={styles.btnPrimary}
            onPress={handleScanRawQr}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>Mở Camera Quét Mã QR 1</Text>
          </TouchableOpacity>
        ) : (
          <>
            <TextInput
              style={[styles.input, styles.multilineInput]}
              value={qrInputText}
              onChangeText={setQrInputText}
              multiline
              placeholder="Dán nội dung JSON CARDANO_RAW_TX hoặc rawTxHex để kiểm thử..."
              placeholderTextColor="#777"
            />
            <TouchableOpacity
              style={styles.btnPrimary}
              onPress={handleScanRawQr}
              disabled={isBusy}
            >
              <Text style={styles.btnText}>Kiểm tra & Giải mã Raw Tx</Text>
            </TouchableOpacity>
          </>
        )}

        {txSummary && (
          <View style={styles.infoBox}>
            <Text style={styles.sectionMini}>Xác thực thông tin giao dịch:</Text>
            {txSummary.outputs.map(
              (out: RawTxSummary['outputs'][number], idx: number) => (
                <Text key={`${out.address}-${idx}`} style={styles.infoText}>
                  - Gửi {out.adaAmount} ADA tới {out.address}
                </Text>
              )
            )}
            <Text style={styles.infoText}>
              Phí giao dịch: {lovelaceToAdaDisplay(txSummary.feeLovelace)} ADA
            </Text>
            <Text style={styles.infoText}>TTL Slot: {txSummary.ttlSlot ?? 'N/A'}</Text>

            {stakingSummary &&
              (stakingSummary.certificates.length > 0 ||
                stakingSummary.withdrawals.length > 0) && (
                <View style={styles.stakingBox}>
                  <Text style={styles.sectionMini}>Chi tiết Staking / Reward:</Text>
                  {stakingSummary.certificates.map(
                    (cert: StakingInspectionResult['certificates'][number], idx: number) => (
                      <Text key={`${cert.type}-${idx}`} style={styles.infoText}>
                        - Cert: {cert.type}
                        {cert.poolIdBech32 ? ` | Pool: ${cert.poolIdBech32}` : ''}
                      </Text>
                    )
                  )}
                  {stakingSummary.withdrawals.map(
                    (wd: StakingInspectionResult['withdrawals'][number], idx: number) => (
                      <Text key={`${wd.rewardAddressBech32}-${idx}`} style={styles.infoText}>
                        - Rút reward: {lovelaceToAdaDisplay(wd.amountLovelace)} ADA từ{' '}
                        {wd.rewardAddressBech32}
                      </Text>
                    )
                  )}
                  <Text style={styles.infoText}>
                    Ký thêm Staking Key:{' '}
                    {stakingSummary.requiresStakingKeyWitness ? 'Có' : 'Không'}
                  </Text>
                </View>
              )}
          </View>
        )}
      </View>

      {/* Khối 3: Ký ngoại tuyến & Xuất Mã QR 2 */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>3. Ký Offline & Xuất Mã QR 2</Text>

        <TouchableOpacity
          style={[styles.btnSign, (!rawTxHex || isBusy) && styles.btnDisabled]}
          onPress={handleSignOffline}
          disabled={!rawTxHex || isBusy}
        >
          <Text style={styles.btnText}>
            {isBusy ? 'Đang xử lý...' : 'Ký Giao Dịch Ngoại Tuyến'}
          </Text>
        </TouchableOpacity>

        {signedPayload && (
          <View style={styles.infoBox}>
            <Text style={styles.infoText}>Tx Hash: {signedPayload.txHashHex}</Text>
            <Text style={styles.infoText}>Số witness: {signedPayload.witnessCount}</Text>
            {onRenderSignedQr ? (
              <View style={styles.qrSlot}>{onRenderSignedQr(signedQrString)}</View>
            ) : (
              <Text style={styles.monoSmall} selectable>
                {signedQrString}
              </Text>
            )}
          </View>
        )}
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
  row: { flexDirection: 'row', gap: 8, alignItems: 'center', flexWrap: 'wrap' },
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
    paddingVertical: 10,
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
  btnActive: { backgroundColor: '#0369a1', borderWidth: 1, borderColor: '#7dd3fc' },
  btnSign: {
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
  stakingBox: {
    marginTop: 6,
    paddingTop: 6,
    borderTopWidth: 1,
    borderTopColor: '#1e293b',
    gap: 2,
  },
  sectionMini: { fontSize: 13, fontWeight: '700', color: '#fbbf24' },
  infoText: { fontSize: 12, color: '#e2e8f0' },
  monoSmall: { fontSize: 11, color: '#a7f3d0', marginTop: 6 },
  qrSlot: { marginTop: 8, alignItems: 'center' },
});