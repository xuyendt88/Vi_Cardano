import React, { useEffect, useMemo, useState } from 'react';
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
  exportAccountPublicKey,
  generateSeedPhraseWithUserEntropy,
  isValidBip39Word,
  isValidSeedPhrase,
  mnemonicToRootKey,
  suggestBip39Words,
  wipeDerivedKeys,
} from '../core/crypto';
import {
  CardanoNetwork,
  deriveAccountAddressPool,
  deriveWalletAddresses,
} from '../core/address';
import {
  RawTxSummary,
  SignedTxQrPayload,
  WitnessPathDescriptor,
  inspectRawTransactionHex,
} from '../core/transaction';
import { signRawTransactionMultiPathOffline } from '../core/coldSigner';
import {
  StakingInspectionResult,
  inspectStakingFromRawTxHex,
} from '../core/staking';
import { assertAirgappedOrThrow } from '../security/networkGuard';
import { validateScannedQrData } from '../security/qrValidator';
import { AddressHighlight } from '../components/AddressHighlight';
import { copyWithAutoClear } from '../security/clipboardHygiene';
import { localizeNotice, tr, useWalletLanguage } from '../i18n/walletI18n';

type SeedStrength = 128 | 160 | 256;

interface ColdWalletScreenProps {
  network?: CardanoNetwork;
  /**
- Tuỳ chọn kết nối camera QR thực tế (QRScanner.tsx).
- Nếu chưa gắn camera, bạn vẫn có thể dán/nhập chuỗi QR JSON hoặc rawTxHex để kiểm thử.
   */
  onOpenQrScanner?: (onScanned: (rawValue: string) => void) => void;
  /**
- Tuỳ chọn hiển thị mã QR 2 (QRDisplay.tsx) cho chuỗi JSON payload đã ký.
   */
  onRenderSignedQr?: (signedQrJson: string) => React.ReactNode;
  /**
- Tuỳ chọn hiển thị mã QR công khai Account xPub (QRDisplay.tsx) để quét sang Ví Nóng.
   */
  onRenderXpubQr?: (xpubQrJson: string) => React.ReactNode;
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
  onRenderXpubQr,
}) => {
  const [lang] = useWalletLanguage();
  const [strength, setStrength] = useState<SeedStrength>(256);
  const [accountIndexInput, setAccountIndexInput] = useState<string>('0');
  const [addressIndexInput, setAddressIndexInput] = useState<string>('0');
  const [seedWords, setSeedWords] = useState<string[]>([]);
  const [wordQuery, setWordQuery] = useState<string>('');
  const [quickImportText, setQuickImportText] = useState<string>('');
  const [userEntropyInput, setUserEntropyInput] = useState<string>('');
  const [seedVisible, setSeedVisible] = useState<boolean>(false);

  const expectedWordCount = strength === 128 ? 12 : strength === 160 ? 15 : 24;
  const wordSuggestions = useMemo(() => suggestBip39Words(wordQuery, 6), [wordQuery]);

  const wipeSeedFromMemory = () => {
    setSeedWords((prev) => {
      prev.fill('');
      return [];
    });
    setWordQuery('');
    setQuickImportText('');
    setSeedVisible(false);
  };

  // Tự động xóa seed khỏi bộ nhớ giao diện sau 3 phút không thao tác & khi unmount màn hình
  useEffect(() => {
    if (seedWords.length === 0) return;
    const timer = setTimeout(() => {
      wipeSeedFromMemory();
    }, 3 * 60 * 1000);
    return () => clearTimeout(timer);
  }, [seedWords]);

  // Xóa địa chỉ & payload cũ khi chuyển mạng (mainnet <-> testnet) để tránh nhầm lẫn HRP
  useEffect(() => {
    setPublicAddresses(null);
    setShowXpubQr(false);
    setSignedPayload(null);
  }, [network]);

  useEffect(() => {
    return () => {
      setSeedWords((prev) => {
        prev.fill('');
        return [];
      });
      setQuickImportText('');
      setWordQuery('');
      setSeedVisible(false);
    };
  }, []);

  // Địa chỉ công khai dẫn xuất tạm để hiển thị cho người dùng chuyển sang Ví Nóng (watch-only)
  const [publicAddresses, setPublicAddresses] = useState<{
    baseAddress: string;
    stakeAddress: string;
    stakeKeyHashHex: string;
    xPubBech32: string;
    xPubHex: string;
    ownedAddresses: string[];
  } | null>(null);
  const [showXpubQr, setShowXpubQr] = useState<boolean>(false);
  const [clipboardNotice, setClipboardNotice] = useState<string>('');

  // Dữ liệu Raw Tx nhận từ mã QR 1 của Ví Nóng
  const [qrInputText, setQrInputText] = useState<string>('');
  const [rawTxHex, setRawTxHex] = useState<string>('');
  const [qrWitnessPaths, setQrWitnessPaths] = useState<WitnessPathDescriptor[]>([]);
  const [txSummary, setTxSummary] = useState<RawTxSummary | null>(null);
  const [stakingSummary, setStakingSummary] = useState<StakingInspectionResult | null>(null);

  // Kết quả ký offline để xuất mã QR 2 sang Ví Nóng
  const [signedPayload, setSignedPayload] = useState<SignedTxQrPayload | null>(null);
  const [isBusy, setIsBusy] = useState<boolean>(false);

  const parsedAccountIndex = useMemo(() => {
    const cleaned = accountIndexInput.trim();
    if (!cleaned) return 0;
    if (!/^\d+$/.test(cleaned)) return null;
    const n = Number(cleaned);
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  }, [accountIndexInput]);

  const parsedAddressIndex = useMemo(() => {
    const cleaned = addressIndexInput.trim();
    if (!cleaned) return 0;
    if (!/^\d+$/.test(cleaned)) return null;
    const n = Number(cleaned);
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  }, [addressIndexInput]);

  const xpubQrJson = useMemo(() => {
    if (!publicAddresses) return '';
    return JSON.stringify({
      kind: 'CARDANO_XPUB_ACCOUNT',
      network,
      accountIndex: parsedAccountIndex ?? 0,
      xPubBech32: publicAddresses.xPubBech32,
      baseAddress: publicAddresses.baseAddress,
      stakeAddress: publicAddresses.stakeAddress,
    });
  }, [publicAddresses, network, parsedAccountIndex]);

  const handleCopySafe = async (value: string, label: string) => {
    try {
      const res = await copyWithAutoClear(value, 60_000);
      if (res.copied) {
        setClipboardNotice(`Đã copy ${label} (tự xóa clipboard sau 60 giây).`);
      } else {
        setClipboardNotice(`Hãy chọn văn bản ${label} để copy trên thiết bị này.`);
      }
    } catch {
      setClipboardNotice('Không thể truy cập clipboard tự động.');
    }
  };

  const signedQrString = useMemo(() => {
    if (!signedPayload) return '';
    return JSON.stringify(signedPayload);
  }, [signedPayload]);

  const handleGenerateNewSeed = async () => {
    try {
      setIsBusy(true);
      await assertAirgappedOrThrow();
      const freshMnemonic = generateSeedPhraseWithUserEntropy(
        strength,
        userEntropyInput.trim() || undefined
      );
      setSeedWords(freshMnemonic.split(' '));
      setWordQuery('');
      setQuickImportText('');
      setUserEntropyInput('');
      // Mặc định luôn che seed sau khi sinh để tránh lộ qua màn hình/camera
      setSeedVisible(false);
      setPublicAddresses(null);
      Alert.alert(
        'Đã tạo Seed mới trong RAM',
        `Đã sinh ${expectedWordCount} từ khóa bảo mật ở chế độ che. Hãy chọn "Hiện Seed" ở nơi riêng tư để chép ra giấy và xóa khỏi RAM sau khi xong.`
      );
    } catch (err) {
      Alert.alert(
        'Chặn thao tác trên Ví Lạnh',
        err instanceof Error ? err.message : 'Không thể tạo seed phrase.'
      );
    } finally {
      setIsBusy(false);
    }
  };

  const handleAppendSeedWord = (word: string) => {
    const clean = word.trim().toLowerCase();
    if (!isValidBip39Word(clean)) return;
    setSeedWords((prev) => (prev.length >= 24 ? prev : [...prev, clean]));
    setWordQuery('');
  };

  const handleApplyQuickImport = () => {
    const words = quickImportText
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    setQuickImportText('');
    if (words.length !== 12 && words.length !== 15 && words.length !== 24) {
      Alert.alert(
        tr(lang, 'Seed chưa đủ 12, 15 hoặc 24 từ', 'Seed must have 12, 15, or 24 words'),
        tr(
          lang,
          `Nhận được ${words.length} từ. Nếu nhập từng từ hãy dùng Bàn phím BIP-39 bên trên.`,
          `Received ${words.length} words. Use the BIP-39 picker above for word-by-word entry.`
        )
      );
      return;
    }
    const candidate = words.join(' ');
    if (!isValidSeedPhrase(candidate)) {
      Alert.alert(
        tr(lang, 'Seed không hợp lệ', 'Invalid Seed Phrase'),
        tr(lang, 'Checksum hoặc từ điển BIP-39 không đúng.', 'Invalid BIP-39 checksum or wordlist.')
      );
      return;
    }
    setStrength(words.length === 12 ? 128 : words.length === 15 ? 160 : 256);
    setSeedWords(words);
    setSeedVisible(false);
  };

  const handleDerivePublicAddressesOnly = async () => {
    let rootKey: ReturnType<typeof mnemonicToRootKey> | null = null;
    let derived: DerivedAccountKeys | null = null;
    try {
      setIsBusy(true);
      await assertAirgappedOrThrow();

      if (parsedAccountIndex === null) {
        throw new Error('Account Index phải là số nguyên không âm (ví dụ: 0, 1, 2).');
      }
      if (parsedAddressIndex === null) {
        throw new Error('Address Index phải là số nguyên không âm (ví dụ: 0, 1, 2).');
      }

      const activeMnemonic = seedWords.join(' ');
      if (!isValidSeedPhrase(activeMnemonic)) {
        throw new Error('Seed phrase không hợp lệ hoặc sai checksum BIP-39.');
      }

      rootKey = mnemonicToRootKey(activeMnemonic);
      derived = deriveAccountKeys(rootKey, parsedAccountIndex, parsedAddressIndex);
      const addrs = deriveWalletAddresses(derived, network);
      const xpub = exportAccountPublicKey(rootKey, parsedAccountIndex);
      const pool = deriveAccountAddressPool(xpub.xPubHex, {
        network,
        rangePerRole: 20,
      });
      const ownedSet = new Set([addrs.baseAddress, ...pool.addresses]);
      const ownedList = Array.from(ownedSet);

      setPublicAddresses({
        baseAddress: addrs.baseAddress,
        stakeAddress: addrs.stakeAddress,
        stakeKeyHashHex: addrs.stakeKeyHashHex,
        xPubBech32: xpub.xPubBech32,
        xPubHex: xpub.xPubHex,
        ownedAddresses: ownedList,
      });

      if (rawTxHex) {
        setTxSummary(inspectRawTransactionHex(rawTxHex, ownedList));
      }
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
      const parsedPaths = Array.isArray(validation.parsedPayload?.requiredWitnessPaths)
        ? (validation.parsedPayload?.requiredWitnessPaths as WitnessPathDescriptor[])
        : [];
      const summary = inspectRawTransactionHex(
        parsedRawHex,
        publicAddresses?.ownedAddresses ?? publicAddresses?.baseAddress
      );
      if (summary.inferredNetwork && summary.inferredNetwork !== network) {
        Alert.alert(
          'Sai mạng Cardano',
          `Nội dung CBOR thuộc mạng ${summary.inferredNetwork}, không khớp mạng đang chọn (${network}).`
        );
        return;
      }
      const staking = inspectStakingFromRawTxHex(parsedRawHex);

      setRawTxHex(parsedRawHex);
      setQrWitnessPaths(parsedPaths);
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

  const blockingIssues = useMemo(() => {
    const issues: string[] = [];
    if (!txSummary) return issues;

    if (txSummary.inferredNetwork && txSummary.inferredNetwork !== network) {
      issues.push(
        `Mạng giao dịch (${txSummary.inferredNetwork}) không khớp mạng đang chọn (${network}).`
      );
    }
    if (txSummary.securityWarnings.some((w) => w.startsWith('NGUY HIỂM:'))) {
      issues.push('Giao dịch có thành phần lẫn lộn giữa Mainnet và Testnet.');
    }
    if (stakingSummary?.hasUnsupportedCertificates) {
      const labels = stakingSummary.unsupportedCertificates
        .map((c) => c.label)
        .join(', ');
      issues.push(`Chứa chứng chỉ chưa hỗ trợ ký mù: ${labels}.`);
    }
    if (txSummary.securityFlags.hasMint) {
      issues.push('Giao dịch có thao tác mint/burn token — chưa hỗ trợ xác nhận ký.');
    }
    if (
      txSummary.securityFlags.hasCollateral ||
      txSummary.securityFlags.hasScriptDataHash ||
      txSummary.securityFlags.hasScriptsOrRedeemersInWitness
    ) {
      issues.push('Giao dịch liên quan Smart Contract / Plutus — chưa hỗ trợ xác nhận ký.');
    }
    if (txSummary.securityFlags.hasGovernance) {
      issues.push('Giao dịch chứa dữ liệu quản trị Conway — chưa hỗ trợ xác nhận ký.');
    }
    if (txSummary.securityFlags.hasRequiredSigners) {
      issues.push('Giao dịch yêu cầu chữ ký bổ sung (required_signers) — chưa hỗ trợ xác nhận ký.');
    }
    if (publicAddresses && stakingSummary) {
      for (const cert of stakingSummary.certificates) {
        if (
          cert.stakeKeyHashHex &&
          cert.stakeKeyHashHex.toLowerCase() !==
            publicAddresses.stakeKeyHashHex.toLowerCase()
        ) {
          issues.push(
            `Chứng chỉ ${cert.type} tác động lên stake key khác với ví đang chọn.`
          );
        }
      }
      for (const wd of stakingSummary.withdrawals) {
        if (wd.rewardAddressBech32 !== publicAddresses.stakeAddress) {
          issues.push(
            `Withdrawal nhắm tới stake address khác với ví đang chọn (${wd.rewardAddressBech32}).`
          );
        }
      }
    }
    return issues;
  }, [txSummary, stakingSummary, network, publicAddresses]);

  const handleSignOffline = async () => {
    let rootKey: ReturnType<typeof mnemonicToRootKey> | null = null;
    let derived: DerivedAccountKeys | null = null;
    try {
      setIsBusy(true);
      // Kiểm tra trạng thái mạng ngay trước khi ký
      await assertAirgappedOrThrow();

      if (blockingIssues.length > 0) {
        throw new Error(`Chặn ký vì lý do bảo mật:\n• ${blockingIssues.join('\n• ')}`);
      }

      if (parsedAccountIndex === null) {
        throw new Error('Account Index phải là số nguyên không âm (ví dụ: 0, 1, 2).');
      }
      if (parsedAddressIndex === null) {
        throw new Error('Address Index phải là số nguyên không âm (ví dụ: 0, 1, 2).');
      }

      if (!rawTxHex) {
        throw new Error('Chưa có giao dịch thô (Raw Tx) để ký.');
      }
      const activeMnemonic = seedWords.join(' ');
      if (!isValidSeedPhrase(activeMnemonic)) {
        throw new Error('Seed phrase chưa hợp lệ hoặc chưa được nhập/tạo trên Ví Lạnh.');
      }

      const needsStakingWitness = Boolean(stakingSummary?.requiresStakingKeyWitness);
      rootKey = mnemonicToRootKey(activeMnemonic);
      derived = deriveAccountKeys(rootKey, parsedAccountIndex, parsedAddressIndex);

      const derivedAddrs = deriveWalletAddresses(derived, network);
      const xpub = exportAccountPublicKey(rootKey, parsedAccountIndex);
      const pool = deriveAccountAddressPool(xpub.xPubHex, {
        network,
        rangePerRole: 20,
      });
      const ownedList = Array.from(new Set([derivedAddrs.baseAddress, ...pool.addresses]));
      const refreshedSummary = inspectRawTransactionHex(rawTxHex, ownedList);
      const dangerWarning = refreshedSummary.securityWarnings.find((w) =>
        w.startsWith('NGUY HIỂM:')
      );
      if (dangerWarning) {
        throw new Error(dangerWarning);
      }

      if (stakingSummary) {
        for (const cert of stakingSummary.certificates) {
          if (
            cert.stakeKeyHashHex &&
            cert.stakeKeyHashHex.toLowerCase() !==
              derivedAddrs.stakeKeyHashHex.toLowerCase()
          ) {
            throw new Error(
              `STAKE_KEY_MISMATCH: Chứng chỉ ${cert.type} không khớp Stake Key của tài khoản đang chọn.`
            );
          }
        }
        for (const wd of stakingSummary.withdrawals) {
          if (wd.rewardAddressBech32 !== derivedAddrs.stakeAddress) {
            throw new Error(
              `REWARD_ADDRESS_MISMATCH: Reward Address ${wd.rewardAddressBech32} không khớp tài khoản đang chọn.`
            );
          }
        }
      }

      const signed = signRawTransactionMultiPathOffline({
        rawTxHex,
        rootKey,
        accountIndex: parsedAccountIndex,
        witnessPaths: qrWitnessPaths,
        defaultAddressIndex: parsedAddressIndex,
        signWithStakingKey: needsStakingWitness,
        network,
      });

      setSignedPayload(signed);
      wipeSeedFromMemory();
      Alert.alert(
        'Ký ngoại tuyến thành công',
        `Tx Hash: ${signed.txHashHex.slice(0, 16)}... (Số chữ ký: ${signed.witnessCount}). Seed đã được xóa khỏi ô nhập để an toàn. Hãy quét mã QR 2 sang Ví Nóng để phát sóng.`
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
      <Text style={styles.title}>
        {tr(lang, 'Ví Lạnh Cardano (Air-gapped)', 'Cardano Cold Wallet (Air-gapped)')}
      </Text>
      <Text style={styles.subtitle}>
        {tr(lang, 'Mạng:', 'Network:')} {network.toUpperCase()} •{' '}
        {tr(lang, 'Ký ngoại tuyến & trao đổi dữ liệu qua mã QR', 'Offline signing & QR data exchange')}
      </Text>

      {/* Khối 1: Seed Phrase & Account CIP-1852 */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '1. Seed Phrase & Nhánh CIP-1852', '1. Seed Phrase & CIP-1852 Derivation')}
        </Text>

        <View style={styles.row}>
          <TouchableOpacity
            style={[styles.btnSecondary, strength === 128 && styles.btnActive]}
            onPress={() => setStrength(128)}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>{tr(lang, '12 từ', '12 words')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.btnSecondary, strength === 160 && styles.btnActive]}
            onPress={() => setStrength(160)}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>{tr(lang, '15 từ', '15 words')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.btnSecondary, strength === 256 && styles.btnActive]}
            onPress={() => setStrength(256)}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>{tr(lang, '24 từ', '24 words')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={styles.btnPrimary}
            onPress={handleGenerateNewSeed}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>{tr(lang, 'Sinh Seed mới', 'Generate Seed')}</Text>
          </TouchableOpacity>
        </View>

        <Text style={styles.label}>
          {tr(
            lang,
            'Trộn Entropy Kép (tùy chọn chống lỗi RNG — gõ >= 8 ký tự ngẫu nhiên / kết quả xúc xắc):',
            'Double-Entropy Mixing (optional PRNG guard — enter >= 8 random chars / dice rolls):'
          )}
        </Text>
        <TextInput
          style={styles.input}
          value={userEntropyInput}
          onChangeText={setUserEntropyInput}
          multiline={false}
          secureTextEntry
          autoCorrect={false}
          autoCapitalize="none"
          spellCheck={false}
          autoComplete="off"
          contextMenuHidden
          placeholder={tr(
            lang,
            'Để trống = dùng CSPRNG máy; hoặc gõ ngẫu nhiên VD: 63154298kQx!',
            'Leave blank = OS CSPRNG; or type random chars e.g. 63154298kQx!'
          )}
          placeholderTextColor="#777"
        />

        <Text style={styles.label}>Account Index (CIP-1852: 0, 1, 2...)</Text>
        <TextInput
          style={styles.input}
          value={accountIndexInput}
          onChangeText={setAccountIndexInput}
          keyboardType="number-pad"
          placeholder="0"
          placeholderTextColor="#777"
        />

        <Text style={styles.label}>Address Index (role 0 / index: 0, 1, 2...)</Text>
        <TextInput
          style={styles.input}
          value={addressIndexInput}
          onChangeText={setAddressIndexInput}
          keyboardType="number-pad"
          placeholder="0"
          placeholderTextColor="#777"
        />

        <Text style={styles.label}>
          {tr(
            lang,
            `Bàn phím BIP-39 nội bộ (đã nạp ${seedWords.length}/${expectedWordCount} từ — tự xóa sau 3 phút)`,
            `Built-in BIP-39 word picker (${seedWords.length}/${expectedWordCount} words — auto-wiped in 3m)`
          )}
        </Text>
        <View style={styles.row}>
          <TextInput
            style={[styles.input, { flex: 1 }]}
            value={wordQuery}
            onChangeText={(txt) => {
              const lower = txt.toLowerCase();
              if (lower.endsWith(' ') && isValidBip39Word(lower)) {
                handleAppendSeedWord(lower);
                return;
              }
              setWordQuery(txt);
            }}
            multiline={false}
            autoCorrect={false}
            autoCapitalize="none"
            spellCheck={false}
            autoComplete="off"
            contextMenuHidden
            placeholder={tr(
              lang,
              'Gõ 2–4 ký tự đầu của từ BIP-39 rồi chạm gợi ý...',
              'Type 2–4 leading chars of a BIP-39 word then tap suggestion...'
            )}
            placeholderTextColor="#777"
          />
          <TouchableOpacity
            style={styles.btnSecondary}
            onPress={() =>
              setSeedWords((prev) => prev.slice(0, Math.max(0, prev.length - 1)))
            }
            disabled={seedWords.length === 0}
          >
            <Text style={styles.btnText}>{tr(lang, 'Xóa 1 từ', 'Backspace')}</Text>
          </TouchableOpacity>
        </View>

        {wordSuggestions.length > 0 && (
          <View style={styles.row}>
            {wordSuggestions.map((w) => (
              <TouchableOpacity
                key={w}
                style={styles.wordChip}
                onPress={() => handleAppendSeedWord(w)}
              >
                <Text style={styles.btnText}>+ {w}</Text>
              </TouchableOpacity>
            ))}
          </View>
        )}

        <Text style={styles.label}>
          {tr(
            lang,
            'Hoặc nạp nhanh 1 dòng (secureTextEntry thật, tự xóa ngay):',
            'Or quick masked import (native secureTextEntry, cleared immediately):'
          )}
        </Text>
        <View style={styles.row}>
          <TextInput
            style={[styles.input, { flex: 1 }]}
            value={quickImportText}
            onChangeText={setQuickImportText}
            multiline={false}
            secureTextEntry
            autoCorrect={false}
            autoCapitalize="none"
            spellCheck={false}
            autoComplete="off"
            contextMenuHidden
            placeholder={tr(
              lang,
              'Dán 12/15/24 từ (luôn che dấu chấm) rồi bấm Nạp...',
              'Paste 12/15/24 words (masked) then tap Import...'
            )}
            placeholderTextColor="#777"
          />
          <TouchableOpacity style={styles.btnPrimary} onPress={handleApplyQuickImport}>
            <Text style={styles.btnText}>{tr(lang, 'Nạp & Che', 'Import & Mask')}</Text>
          </TouchableOpacity>
        </View>

        <View style={styles.infoBox}>
          {seedWords.length === 0 ? (
            <Text style={styles.infoText}>
              {tr(lang, 'Chưa có từ khóa Seed nào trong bộ nhớ.', 'No seed words loaded in RAM.')}
            </Text>
          ) : !seedVisible ? (
            <Text style={styles.infoText}>
              {seedWords.map(() => '••••').join(' ')} ({seedWords.length}{' '}
              {tr(lang, 'từ đang được che an toàn', 'words safely masked')})
            </Text>
          ) : (
            <View style={styles.row}>
              {seedWords.map((w, idx) => (
                <Text key={`sw-${idx}`} style={styles.seedWordBadge}>
                  {idx + 1}. {w}
                </Text>
              ))}
            </View>
          )}
        </View>

        <View style={styles.row}>
          <TouchableOpacity
            style={styles.btnSecondary}
            onPress={() => setSeedVisible((prev) => !prev)}
            disabled={seedWords.length === 0}
          >
            <Text style={styles.btnText}>
              {seedVisible ? tr(lang, 'Ẩn Seed', 'Hide Seed') : tr(lang, 'Hiện Seed', 'Reveal Seed')}
            </Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={styles.btnSecondary}
            onPress={wipeSeedFromMemory}
            disabled={seedWords.length === 0}
          >
            <Text style={styles.btnText}>{tr(lang, 'Xóa Seed khỏi RAM', 'Wipe Seed RAM')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={styles.btnPrimary}
            onPress={handleDerivePublicAddressesOnly}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>
              {tr(lang, 'Lấy địa chỉ công khai', 'Derive Public Addresses')}
            </Text>
          </TouchableOpacity>
        </View>

        {publicAddresses && (
          <View style={styles.infoBox}>
            <AddressHighlight
              label={tr(lang, 'Base Addr (đối chiếu 6 ký tự đầu/cuối):', 'Base Addr (verify first/last 6 chars):')}
              address={publicAddresses.baseAddress}
            />
            <Text style={styles.infoText} selectable>
              Stake Addr: {publicAddresses.stakeAddress}
            </Text>
            <Text style={styles.monoSmall} selectable>
              Account xPub (Watch-Only): {publicAddresses.xPubBech32}
            </Text>
            <View style={[styles.row, { marginTop: 6 }]}>
              <TouchableOpacity
                style={styles.btnPrimary}
                onPress={() => setShowXpubQr((prev) => !prev)}
              >
                <Text style={styles.btnText}>
                  {showXpubQr
                    ? tr(lang, 'Ẩn mã QR Account xPub', 'Hide Account xPub QR')
                    : tr(lang, 'Hiện mã QR Account xPub (cho Ví Nóng)', 'Show Account xPub QR (for Hot Wallet)')}
                </Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={styles.btnSecondary}
                onPress={() => void handleCopySafe(publicAddresses.xPubBech32, 'Account xPub')}
              >
                <Text style={styles.btnText}>Copy xPub (60s)</Text>
              </TouchableOpacity>
            </View>
            {clipboardNotice ? <Text style={styles.warnText}>{localizeNotice(lang, clipboardNotice)}</Text> : null}
            {showXpubQr && (
              onRenderXpubQr ? (
                <View style={styles.qrSlot}>{onRenderXpubQr(xpubQrJson)}</View>
              ) : (
                <Text style={styles.monoSmall} selectable>
                  {xpubQrJson}
                </Text>
              )
            )}
          </View>
        )}
      </View>

      {/* Khối 2: Nhận Mã QR 1 (Raw Tx) & Kiểm tra trực quan */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '2. Quét Mã QR 1 (Raw Tx từ Ví Nóng)', '2. Scan QR 1 (Raw Tx from Hot Wallet)')}
        </Text>

        {onOpenQrScanner ? (
          <TouchableOpacity
            style={styles.btnPrimary}
            onPress={handleScanRawQr}
            disabled={isBusy}
          >
            <Text style={styles.btnText}>
              {tr(lang, 'Mở Camera Quét Mã QR 1', 'Open Camera to Scan QR 1')}
            </Text>
          </TouchableOpacity>
        ) : (
          <>
            <TextInput
              style={[styles.input, styles.multilineInput]}
              value={qrInputText}
              onChangeText={setQrInputText}
              multiline
              placeholder={tr(
                lang,
                'Dán nội dung JSON CARDANO_RAW_TX hoặc rawTxHex để kiểm thử...',
                'Paste CARDANO_RAW_TX JSON or rawTxHex for offline inspection...'
              )}
              placeholderTextColor="#777"
            />
            <TouchableOpacity
              style={styles.btnPrimary}
              onPress={handleScanRawQr}
              disabled={isBusy}
            >
              <Text style={styles.btnText}>
                {tr(lang, 'Kiểm tra & Giải mã Raw Tx', 'Inspect & Decode Raw Tx')}
              </Text>
            </TouchableOpacity>
          </>
        )}

        {txSummary && (
          <View style={styles.infoBox}>
            <Text style={styles.sectionMini}>
              {tr(lang, 'Xác thực thông tin giao dịch:', 'Verify Transaction Details:')}
            </Text>
            <Text style={styles.infoText}>
              {tr(lang, 'Mạng CBOR:', 'CBOR Network:')} {(txSummary.inferredNetwork ?? network).toUpperCase()} • Inputs:{' '}
              {txSummary.inputCount} • {tr(lang, 'Change về ví:', 'Change outputs:')} {txSummary.changeOutputs.length}
            </Text>
            <Text style={styles.infoText}>
              {tr(lang, 'Đường dẫn ký (CIP-1852):', 'Signing Paths (CIP-1852):')}{' '}
              {qrWitnessPaths.length > 0
                ? qrWitnessPaths
                    .map(
                      (p) =>
                        `m/1852'/1815'/${parsedAccountIndex ?? 0}'/${p.role}/${p.addressIndex}`
                    )
                    .join(', ')
                : `${tr(lang, 'Mặc định', 'Default')} (${parsedAddressIndex ?? 0})${
                    stakingSummary?.requiresStakingKeyWitness ? ' + Staking (2/0)' : ''
                  }`}
            </Text>
            {txSummary.outputs.length === 0 ? (
              <Text style={styles.infoText}>
                {tr(
                  lang,
                  '- Không có output gửi ra địa chỉ bên ngoài (chỉ trả change / staking).',
                  '- No external recipient outputs (change / staking only).'
                )}
              </Text>
            ) : (
              txSummary.outputs.map(
                (out: RawTxSummary['outputs'][number], idx: number) => (
                  <View key={`${out.address}-${idx}`} style={styles.outputItem}>
                    <Text style={styles.infoText}>
                      - {tr(lang, 'Gửi', 'Send')} {out.adaAmount} ADA {tr(lang, 'tới:', 'to:')}
                    </Text>
                    <AddressHighlight address={out.address} />
                    {out.assets.map((asset, aIdx) => (
                      <Text
                        key={`${asset.policyIdHex}-${asset.assetNameHex}-${aIdx}`}
                        style={styles.assetText}
                      >
                        ↳ Token: {asset.amount} × {asset.assetNameDisplay} (Policy:{' '}
                        {asset.policyIdHex.slice(0, 12)}...)
                      </Text>
                    ))}
                  </View>
                )
              )
            )}
            <Text style={styles.infoText}>
              {tr(lang, 'Phí giao dịch:', 'Transaction Fee:')} {lovelaceToAdaDisplay(txSummary.feeLovelace)} ADA
            </Text>
            <Text style={styles.infoText}>
              TTL Slot: {txSummary.ttlSlot ?? 'N/A'}
              {txSummary.validityStartInterval
                ? ` • Valid From: ${txSummary.validityStartInterval}`
                : ''}
            </Text>

            {txSummary.securityWarnings.length > 0 && (
              <View style={styles.warnBox}>
                <Text style={styles.warnTitle}>
                  {tr(lang, 'Cảnh báo bảo mật giao dịch:', 'Transaction Security Warnings:')}
                </Text>
                {txSummary.securityWarnings.map((warn, wIdx) => (
                  <Text key={`warn-${wIdx}`} style={styles.warnText}>
                    • {localizeNotice(lang, warn)}
                  </Text>
                ))}
              </View>
            )}

            {blockingIssues.length > 0 && (
              <View style={styles.blockBox}>
                <Text style={styles.blockTitle}>
                  {tr(lang, 'CHẶN KÝ (Rủi ro Blind Signing):', 'SIGNING BLOCKED (Blind-Signing Risk):')}
                </Text>
                {blockingIssues.map((issue, bIdx) => (
                  <Text key={`block-${bIdx}`} style={styles.blockText}>
                    • {localizeNotice(lang, issue)}
                  </Text>
                ))}
              </View>
            )}

            {stakingSummary &&
              (stakingSummary.certificates.length > 0 ||
                stakingSummary.unsupportedCertificates.length > 0 ||
                stakingSummary.withdrawals.length > 0) && (
                <View style={styles.stakingBox}>
                  <Text style={styles.sectionMini}>
                    {tr(lang, 'Chi tiết Staking / Reward:', 'Staking / Reward Details:')}
                  </Text>
                  {stakingSummary.certificates.map(
                    (cert: StakingInspectionResult['certificates'][number], idx: number) => (
                      <React.Fragment key={`${cert.type}-${idx}`}>
                        <Text style={styles.infoText}>
                          - Cert: {cert.type}
                          {cert.poolIdBech32 ? ` | Pool: ${cert.poolIdBech32}` : ''}
                          {cert.type === 'VOTE_DELEGATION'
                            ? ` | DRep: ${
                                cert.drepTargetType === 'ABSTAIN'
                                  ? tr(lang, 'ABSTAIN (Không bỏ phiếu — mở khóa rút Reward)', 'ABSTAIN (Enables reward withdrawal)')
                                  : cert.drepTargetType === 'NO_CONFIDENCE'
                                  ? tr(lang, 'NO_CONFIDENCE (Bất tín nhiệm)', 'NO_CONFIDENCE')
                                  : cert.drepBech32 ?? cert.drepHashHex ?? ''
                              }`
                            : ''}
                        </Text>
                        {/deregister|unregister/i.test(String(cert.type || '')) ? (
                          <>
                            <Text style={styles.infoText}>
                              ↳ {tr(
                                lang,
                                'Hủy đăng ký Stake Key: hoàn trả ~2 ADA tiền cọc về ví',
                                'Stake Key Deregistration: refunds ~2 ADA key deposit'
                              )}
                            </Text>
                            <Text style={styles.infoText}>
                              ↳ {tr(
                                lang,
                                'Lưu ý: Nếu stake address còn reward tích lũy chưa rút, hãy rút reward trước khi hủy đăng ký stake key để tránh bỏ sót phần thưởng.',
                                'Note: Withdraw any remaining rewards before deregistering your stake key.'
                              )}
                            </Text>
                          </>
                        ) : null}
                      </React.Fragment>
                    )
                  )}
                  {stakingSummary.unsupportedCertificates.map((uCert, uIdx) => (
                    <Text key={`ucert-${uIdx}`} style={styles.blockText}>
                      - {tr(lang, 'Cert chưa hỗ trợ:', 'Unsupported cert:')} {uCert.label} (kind={uCert.kind})
                    </Text>
                  ))}
                  {stakingSummary.withdrawals.map(
                    (wd: StakingInspectionResult['withdrawals'][number], idx: number) => (
                      <Text key={`${wd.rewardAddressBech32}-${idx}`} style={styles.infoText}>
                        - {tr(lang, 'Rút reward:', 'Withdraw reward:')} {lovelaceToAdaDisplay(wd.amountLovelace)} ADA {tr(lang, 'từ', 'from')}{' '}
                        {wd.rewardAddressBech32}
                      </Text>
                    )
                  )}
                  <Text style={styles.infoText}>
                    {tr(lang, 'Ký thêm Staking Key:', 'Requires Staking Key Witness:')}{' '}
                    {stakingSummary.requiresStakingKeyWitness
                      ? tr(lang, 'Có', 'Yes')
                      : tr(lang, 'Không', 'No')}
                  </Text>
                </View>
              )}
          </View>
        )}
      </View>

      {/* Khối 3: Ký ngoại tuyến & Xuất Mã QR 2 */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '3. Ký Offline & Xuất Mã QR 2', '3. Offline Sign & Export QR 2')}
        </Text>

        <TouchableOpacity
          style={[
            styles.btnSign,
            (!rawTxHex || isBusy || blockingIssues.length > 0) && styles.btnDisabled,
          ]}
          onPress={handleSignOffline}
          disabled={!rawTxHex || isBusy || blockingIssues.length > 0}
        >
          <Text style={styles.btnText}>
            {isBusy
              ? tr(lang, 'Đang xử lý...', 'Signing...')
              : tr(lang, 'Ký Giao Dịch Ngoại Tuyến', 'Sign Transaction Offline')}
          </Text>
        </TouchableOpacity>

        {signedPayload && (
          <View style={styles.infoBox}>
            <Text style={styles.infoText}>Tx Hash: {signedPayload.txHashHex}</Text>
            <Text style={styles.infoText}>
              {tr(lang, 'Số witness:', 'Witness count:')} {signedPayload.witnessCount}
            </Text>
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
  wordChip: {
    backgroundColor: '#0c4a6e',
    borderWidth: 1,
    borderColor: '#0284c7',
    paddingVertical: 6,
    paddingHorizontal: 10,
    borderRadius: 6,
  },
  seedWordBadge: {
    backgroundColor: '#1e293b',
    borderWidth: 1,
    borderColor: '#475569',
    color: '#fde68a',
    fontSize: 12,
    paddingVertical: 4,
    paddingHorizontal: 8,
    borderRadius: 6,
  },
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
  outputItem: { gap: 2 },
  assetText: { fontSize: 11, color: '#67e8f9', marginLeft: 8 },
  warnBox: {
    marginTop: 6,
    padding: 8,
    borderRadius: 6,
    backgroundColor: '#451a03',
    borderWidth: 1,
    borderColor: '#d97706',
    gap: 2,
  },
  warnTitle: { fontSize: 12, fontWeight: '700', color: '#fcd34d' },
  warnText: { fontSize: 11, color: '#fde68a' },
  blockBox: {
    marginTop: 6,
    padding: 8,
    borderRadius: 6,
    backgroundColor: '#450a0a',
    borderWidth: 1,
    borderColor: '#ef4444',
    gap: 2,
  },
  blockTitle: { fontSize: 12, fontWeight: '700', color: '#fca5a5' },
  blockText: { fontSize: 11, color: '#fecaca' },
  monoSmall: { fontSize: 11, color: '#a7f3d0', marginTop: 6 },
  qrSlot: { marginTop: 8, alignItems: 'center' },
});