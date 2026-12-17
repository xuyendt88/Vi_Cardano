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
import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import {
  CardanoNetwork,
  normalizeAndValidatePoolId,
  validateCardanoAddress,
} from '../core/address';
import {
  ProtocolParamsInput,
  RawTxQrPayload,
  UtxoInputItem,
  WitnessPathDescriptor,
  buildRawTransaction,
} from '../core/transaction';
import {
  RewardWithdrawalInput,
  buildRewardWithdrawalItem,
  buildStakeDelegationCert,
  buildStakeDeregistrationCert,
  buildStakeRegistrationCert,
  buildVoteDelegationCert,
  normalizeAndValidateDRepTarget,
} from '../core/staking';
import { validateScannedQrData } from '../security/qrValidator';
import {
  CardanoNodeConfig,
  fetchAddressUtxos,
  fetchCurrentSlot,
  fetchProtocolParams,
  fetchStakingAccountInfo,
  submitSignedTransaction,
} from '../services/cardanoNode';
import { HotWalletSubmitResult } from './HotWalletScreen';
import { localizeNotice, tr, useWalletLanguage } from '../i18n/walletI18n';

export type StakingActionMode =
  | 'REGISTER'
  | 'DELEGATE'
  | 'VOTE_DELEGATE'
  | 'WITHDRAW'
  | 'DEREGISTER';

export interface StakingAccountInfo {
  isRegistered?: boolean;
  delegatedPoolId?: string;
  availableRewardsLovelace?: string;
}

interface StakingScreenProps {
  network?: CardanoNetwork;
  nodeConfig?: CardanoNodeConfig;
  /**
- Đồng bộ 2 chiều địa chỉ theo dõi và stake address với App.tsx (tuỳ chọn).
   */
  watchAddress?: string;
  onChangeWatchAddress?: (addr: string) => void;
  stakeAddress?: string;
  onChangeStakeAddress?: (stakeAddr: string) => void;
  addressPathMap?: Record<string, WitnessPathDescriptor>;
  changeAddress?: string;
  utxos?: UtxoInputItem[];
  protocolParams?: ProtocolParamsInput;
  stakingInfo?: StakingAccountInfo;
  onRenderRawQr?: (rawQrJson: string) => React.ReactNode;
  /**
- Mở camera quét mã QR 2 (CARDANO_SIGNED_TX) trả về từ Ví Lạnh.
   */
  onOpenQrScanner?: (onScanned: (rawValue: string) => void) => void;
  /**
- Phát sóng giao dịch staking đã ký lên mạng Cardano.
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

function lovelaceToAdaDisplay(lovelaceStr?: string): string {
  if (!lovelaceStr || !/^\d+$/.test(lovelaceStr)) return '0';
  const v = BigInt(lovelaceStr);
  const whole = v / 1_000_000n;
  const frac = (v % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

function adaInputToLovelaceStr(adaStr: string): string {
  const cleaned = adaStr.trim();
  if (!/^\d+(\.\d{1,6})?$/.test(cleaned)) {
    throw new Error('Số ADA rút thưởng không hợp lệ (tối đa 6 chữ số thập phân).');
  }
  const [whole, frac = ''] = cleaned.split('.');
  const lovelace = BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, '0'));
  if (lovelace <= 0n) {
    throw new Error('Số ADA rút thưởng phải lớn hơn 0.');
  }
  return lovelace.toString();
}

export const StakingScreen: React.FC<StakingScreenProps> = ({
  network = 'mainnet',
  nodeConfig,
  watchAddress: externalWatchAddress,
  onChangeWatchAddress,
  stakeAddress: externalStakeAddress,
  onChangeStakeAddress,
  addressPathMap,
  changeAddress: externalChangeAddress,
  utxos = [],
  protocolParams = DEFAULT_PROTOCOL_PARAMS,
  stakingInfo,
  onRenderRawQr,
  onOpenQrScanner,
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

  const [internalBaseAddress, setInternalBaseAddress] = useState<string>('');
  const [internalStakeAddress, setInternalStakeAddress] = useState<string>('');

  const baseAddress = externalWatchAddress ?? internalBaseAddress;
  const stakeAddress = externalStakeAddress ?? internalStakeAddress;

  const [stakeKeyHashHex, setStakeKeyHashHex] = useState<string>('');
  const [syncedUtxos, setSyncedUtxos] = useState<UtxoInputItem[]>([]);
  const [syncedProtocolParams, setSyncedProtocolParams] =
    useState<ProtocolParamsInput | null>(null);
  const [syncedStakingInfo, setSyncedStakingInfo] = useState<StakingAccountInfo | null>(
    null
  );
  const [manualUtxoJson, setManualUtxoJson] = useState<string>('');
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncStatus, setSyncStatus] = useState<string>('');

  const [actionMode, setActionMode] = useState<StakingActionMode>('DELEGATE');
  const [poolIdInput, setPoolIdInput] = useState<string>('');
  const [drepTargetInput, setDrepTargetInput] = useState<string>('ABSTAIN');
  const [withdrawAdaInput, setWithdrawAdaInput] = useState<string>('');
  const [ttlSlotInput, setTtlSlotInput] = useState<string>('99999999');

  const [rawTxPayload, setRawTxPayload] = useState<RawTxQrPayload | null>(null);

  // Nhận mã QR 2 (CARDANO_SIGNED_TX) từ Ví Lạnh & phát sóng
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

  const updateBaseAddress = (val: string) => {
    setInternalBaseAddress(val);
    onChangeWatchAddress?.(val);
    if (rawTxPayload || signedTxHex) {
      clearGeneratedTxFlow();
    }
  };

  const updateStakeAddress = (val: string) => {
    setInternalStakeAddress(val);
    onChangeStakeAddress?.(val);
    if (rawTxPayload || signedTxHex) {
      clearGeneratedTxFlow();
    }
  };

  const handleStakeKeyHashChange = (val: string) => {
    setStakeKeyHashHex(val);
    if (rawTxPayload || signedTxHex) {
      clearGeneratedTxFlow();
    }
  };

  const handleActionModeChange = (mode: StakingActionMode) => {
    setActionMode(mode);
    if (rawTxPayload || signedTxHex) {
      clearGeneratedTxFlow();
    }
  };

  const handlePoolIdChange = (val: string) => {
    setPoolIdInput(val);
    if (rawTxPayload || signedTxHex) {
      clearGeneratedTxFlow();
    }
  };

  const handleWithdrawAdaChange = (val: string) => {
    setWithdrawAdaInput(val);
    if (rawTxPayload || signedTxHex) {
      clearGeneratedTxFlow();
    }
  };

  const handleTtlSlotChange = (val: string) => {
    setTtlSlotInput(val);
    if (rawTxPayload || signedTxHex) {
      clearGeneratedTxFlow();
    }
  };

  const rawQrString = useMemo(() => {
    if (!rawTxPayload) return '';
    return JSON.stringify(rawTxPayload);
  }, [rawTxPayload]);

  const poolPreview = useMemo(() => {
    if (!poolIdInput.trim()) return null;
    return normalizeAndValidatePoolId(poolIdInput);
  }, [poolIdInput]);

  const drepPreview = useMemo(() => {
    if (!drepTargetInput.trim()) return null;
    return normalizeAndValidateDRepTarget(drepTargetInput);
  }, [drepTargetInput]);

  const activeProtocolParams = syncedProtocolParams ?? protocolParams;
  const activeStakingInfo = syncedStakingInfo ?? stakingInfo;
  const activeUtxoList = syncedUtxos.length > 0 ? syncedUtxos : utxos;

  const stakingStateWarning = useMemo(() => {
    if (!activeStakingInfo) return '';
    if (actionMode === 'REGISTER' && activeStakingInfo.isRegistered === true) {
      return tr(
        lang,
        'Lưu ý: Node báo stake key này đã đăng ký; dựng thêm chứng chỉ REGISTER có thể bị từ chối.',
        'Notice: Node reports this stake key is already registered; another REGISTER cert may be rejected.'
      );
    }
    if (actionMode === 'DEREGISTER') {
      if (activeStakingInfo.isRegistered === false) {
        return tr(
          lang,
          'Lưu ý: Node báo stake key này hiện chưa đăng ký; giao dịch hủy đăng ký có thể bị từ chối.',
          'Notice: Node reports this stake key is not registered; deregistration may fail.'
        );
      }
      const rewardStr = activeStakingInfo.availableRewardsLovelace ?? '0';
      if (/^\d+$/.test(rewardStr) && BigInt(rewardStr) > 0n) {
        return tr(
          lang,
          `Cảnh báo: Stake address đang có ${lovelaceToAdaDisplay(rewardStr)} ADA reward chưa rút. Nên rút reward (WITHDRAW) trước khi hủy đăng ký key để tránh bỏ sót phần thưởng.`,
          `Warning: Stake address still has ${lovelaceToAdaDisplay(rewardStr)} ADA unclaimed rewards. Withdraw rewards first before deregistering.`
        );
      }
    }
    if (actionMode === 'WITHDRAW') {
      const rewardStr = activeStakingInfo.availableRewardsLovelace ?? '0';
      if (!/^\d+$/.test(rewardStr) || BigInt(rewardStr) <= 0n) {
        return tr(
          lang,
          'Lưu ý: Node báo số dư reward khả dụng hiện bằng 0 ADA.',
          'Notice: Node reports 0 ADA available staking rewards.'
        );
      }
    }
    return '';
  }, [activeStakingInfo, actionMode, lang]);

  const handleSyncStakingFromNode = async () => {
    try {
      const baseCheck = validateCardanoAddress(baseAddress, network);
      if (!baseCheck.valid) {
        throw new Error(`${tr(lang, 'Base Address không hợp lệ:', 'Invalid Base Address:')} ${baseCheck.reason}`);
      }

      setIsSyncing(true);
      setSyncStatus(
        tr(lang, 'Đang đồng bộ UTXO, tham số giao thức và trạng thái staking...', 'Syncing UTXOs, protocol parameters, and staking status...')
      );

      const [fetchedUtxos, fetchedParams, currentSlot, fetchedStaking] =
        await Promise.all([
          fetchAddressUtxos(effectiveNodeConfig, baseAddress.trim()),
          fetchProtocolParams(effectiveNodeConfig),
          fetchCurrentSlot(effectiveNodeConfig),
          stakeAddress.trim()
            ? fetchStakingAccountInfo(effectiveNodeConfig, stakeAddress.trim())
            : Promise.resolve<StakingAccountInfo | null>(null),
        ]);

      setSyncedUtxos(fetchedUtxos);
      setSyncedProtocolParams(fetchedParams);
      setTtlSlotInput(String(currentSlot + 7200));
      clearGeneratedTxFlow();

      if (fetchedStaking) {
        setSyncedStakingInfo(fetchedStaking);
        if (
          !withdrawAdaInput.trim() &&
          fetchedStaking.availableRewardsLovelace &&
          /^\d+$/.test(fetchedStaking.availableRewardsLovelace) &&
          BigInt(fetchedStaking.availableRewardsLovelace) > 0n
        ) {
          setWithdrawAdaInput(lovelaceToAdaDisplay(fetchedStaking.availableRewardsLovelace));
        }
      }

      setSyncStatus(
        `Đã đồng bộ ${fetchedUtxos.length} UTXO • Slot: ${currentSlot} (TTL: ${
          currentSlot + 7200
        })`
      );
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : 'Không thể đồng bộ dữ liệu staking từ node.';
      setSyncStatus(`Lỗi đồng bộ: ${msg}`);
      Alert.alert('Lỗi đồng bộ Node', msg);
    } finally {
      setIsSyncing(false);
    }
  };

  const resolveUtxos = (): UtxoInputItem[] => {
    if (activeUtxoList.length > 0) return activeUtxoList;
    if (!manualUtxoJson.trim()) return [];
    const parsed = JSON.parse(manualUtxoJson.trim());
    if (!Array.isArray(parsed)) {
      throw new Error('UTXO JSON phải là một mảng hợp lệ.');
    }
    return parsed as UtxoInputItem[];
  };

  const handleBuildStakingRawTx = () => {
    try {
      const baseCheck = validateCardanoAddress(baseAddress, network);
      if (!baseCheck.valid) {
        throw new Error(`Base Address không hợp lệ: ${baseCheck.reason}`);
      }

      const cleanKeyHash = stakeKeyHashHex.trim().toLowerCase();
      if (!/^[0-9a-f]{56}$/.test(cleanKeyHash)) {
        throw new Error('Stake Key Hash phải là chuỗi hex 56 ký tự (28 bytes).');
      }

      const resolvedUtxos = resolveUtxos();
      if (resolvedUtxos.length === 0) {
        throw new Error('Chưa có UTXO để trả phí/deposit giao dịch staking.');
      }

      const ttlSlot = Number(ttlSlotInput.trim());
      if (!Number.isInteger(ttlSlot) || ttlSlot <= 0) {
        throw new Error('TTL Slot phải là số nguyên dương.');
      }

      const certificates: CardanoWasm.Certificate[] = [];
      const withdrawals: RewardWithdrawalInput[] = [];

      if (actionMode === 'REGISTER') {
        certificates.push(buildStakeRegistrationCert(cleanKeyHash));
      } else if (actionMode === 'DELEGATE') {
        certificates.push(buildStakeDelegationCert(cleanKeyHash, poolIdInput));
      } else if (actionMode === 'VOTE_DELEGATE') {
        certificates.push(buildVoteDelegationCert(cleanKeyHash, drepTargetInput));
      } else if (actionMode === 'DEREGISTER') {
        certificates.push(buildStakeDeregistrationCert(cleanKeyHash));
      } else if (actionMode === 'WITHDRAW') {
        const stakeCheck = validateCardanoAddress(stakeAddress, network);
        if (!stakeCheck.valid) {
          throw new Error(`Reward/Stake Address không hợp lệ: ${stakeCheck.reason}`);
        }
        const wdLovelace = adaInputToLovelaceStr(withdrawAdaInput);
        buildRewardWithdrawalItem(stakeAddress.trim(), wdLovelace);
        withdrawals.push({
          rewardAddressBech32: stakeAddress.trim(),
          amountLovelace: wdLovelace,
          network,
        });
      }

      const built = buildRawTransaction({
        network,
        changeAddress: externalChangeAddress?.trim() || baseAddress.trim(),
        utxos: resolvedUtxos,
        outputs: [],
        protocolParams: activeProtocolParams,
        ttlSlot,
        certificates,
        withdrawals,
        addressPathMap,
      });

      setRawTxPayload(built);
      setSignedTxHex('');
      setSignedTxHash('');
      setSubmitStatus('');
    } catch (err) {
      Alert.alert(
        'Không thể tạo giao dịch Staking',
        err instanceof Error ? err.message : 'Đã xảy ra lỗi khi dựng Raw Tx staking.'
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
    setSubmitStatus('Đã nhận chữ ký khớp với QR 1, sẵn sàng phát sóng.');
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
      setSubmitStatus('Đang gửi giao dịch staking lên mạng Cardano...');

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
        {tr(lang, 'Staking & Ủy Thác Pool (Ví Nóng)', 'Staking & Pool Delegation (Hot Wallet)')}
      </Text>
      <Text style={styles.subtitle}>
        {tr(lang, 'Mạng:', 'Network:')} {network.toUpperCase()} •{' '}
        {tr(lang, 'Tạo Raw Tx staking qua QR cho Ví Lạnh ký', 'Build staking Raw Tx via QR for Cold Wallet')}
      </Text>

      {/* Khối 1: Thông tin địa chỉ & trạng thái Staking */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '1. Thông Tin Ví & Trạng Thái Staking', '1. Wallet & Staking Status')}
        </Text>

        <Text style={styles.label}>
          {tr(lang, 'Base Address (nhận tiền thừa / change)', 'Base Address (receives change)')}
        </Text>
        <TextInput
          style={styles.input}
          value={baseAddress}
          onChangeText={updateBaseAddress}
          placeholder={tr(lang, 'addr1... hoặc addr_test1...', 'addr1... or addr_test1...')}
          placeholderTextColor="#777"
          autoCapitalize="none"
        />

        <Text style={styles.label}>
          {tr(lang, 'Stake / Reward Address (dùng khi rút thưởng)', 'Stake / Reward Address (for rewards)')}
        </Text>
        <TextInput
          style={styles.input}
          value={stakeAddress}
          onChangeText={updateStakeAddress}
          placeholder={tr(lang, 'stake1... hoặc stake_test1...', 'stake1... or stake_test1...')}
          placeholderTextColor="#777"
          autoCapitalize="none"
        />

        <Text style={styles.label}>
          {tr(lang, 'Stake Key Hash (Hex 56 ký tự)', 'Stake Key Hash (56 hex chars)')}
        </Text>
        <TextInput
          style={styles.input}
          value={stakeKeyHashHex}
          onChangeText={handleStakeKeyHashChange}
          placeholder={tr(lang, '28-byte hex (56 ký tự)', '28-byte hex (56 chars)')}
          placeholderTextColor="#777"
          autoCapitalize="none"
        />

        <TouchableOpacity
          style={[styles.btnSecondary, isSyncing && styles.btnDisabled]}
          onPress={handleSyncStakingFromNode}
          disabled={isSyncing}
        >
          {isSyncing ? (
            <ActivityIndicator color="#ffffff" size="small" />
          ) : (
            <Text style={styles.btnText}>
              {tr(lang, 'Đồng bộ UTXO & Trạng thái Staking từ Node', 'Sync UTXOs & Staking Status from Node')}
            </Text>
          )}
        </TouchableOpacity>

        {syncStatus ? <Text style={styles.statusText}>{localizeNotice(lang, syncStatus)}</Text> : null}

        <View style={styles.infoBox}>
          <Text style={styles.infoText}>
            {tr(lang, 'UTXO khả dụng:', 'Available UTXOs:')} {activeUtxoList.length} UTXO
          </Text>
          <Text style={styles.infoText}>
            {tr(lang, 'Trạng thái đăng ký key:', 'Stake key status:')}{' '}
            {activeStakingInfo?.isRegistered === undefined
              ? tr(lang, 'Chưa đồng bộ node', 'Not synced')
              : activeStakingInfo.isRegistered
              ? tr(lang, 'Đã đăng ký', 'Registered')
              : tr(lang, 'Chưa đăng ký', 'Not registered')}
          </Text>
          <Text style={styles.infoText}>
            {tr(lang, 'Pool hiện tại:', 'Current Pool:')}{' '}
            {activeStakingInfo?.delegatedPoolId || tr(lang, 'Chưa ủy thác', 'Not delegated')}
          </Text>
          <Text style={styles.infoText}>
            {tr(lang, 'Reward khả dụng:', 'Available Rewards:')}{' '}
            {lovelaceToAdaDisplay(activeStakingInfo?.availableRewardsLovelace)} ADA
          </Text>
        </View>

        {activeUtxoList.length === 0 && (
          <>
            <Text style={styles.label}>
              {tr(lang, 'UTXO JSON tạm (khi chưa đồng bộ hoặc test offline)', 'Manual UTXO JSON (before sync or offline testing)')}
            </Text>
            <TextInput
              style={[styles.input, styles.multilineInput]}
              value={manualUtxoJson}
              onChangeText={(val) => {
                setManualUtxoJson(val);
                if (rawTxPayload || signedTxHex) {
                  clearGeneratedTxFlow();
                }
              }}
              multiline
              placeholder='[{"txHashHex":"...","index":0,"address":"addr...","coinLovelace":"10000000"}]'
              placeholderTextColor="#777"
            />
          </>
        )}
      </View>

      {/* Khối 2: Chọn thao tác Staking & Xuất Mã QR 1 */}
      <View style={styles.card}>
        <Text style={styles.cardTitle}>
          {tr(lang, '2. Dựng Giao Dịch Staking & Xuất Mã QR 1', '2. Build Staking Raw Tx & Export QR 1')}
        </Text>

        <View style={styles.row}>
          <TouchableOpacity
            style={[styles.btnMode, actionMode === 'REGISTER' && styles.btnModeActive]}
            onPress={() => handleActionModeChange('REGISTER')}
          >
            <Text style={styles.btnText}>{tr(lang, 'Đăng ký Key', 'Register Key')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.btnMode, actionMode === 'DELEGATE' && styles.btnModeActive]}
            onPress={() => handleActionModeChange('DELEGATE')}
          >
            <Text style={styles.btnText}>{tr(lang, 'Ủy thác Pool', 'Delegate Pool')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.btnMode, actionMode === 'VOTE_DELEGATE' && styles.btnModeActive]}
            onPress={() => handleActionModeChange('VOTE_DELEGATE')}
          >
            <Text style={styles.btnText}>{tr(lang, 'Ủy quyền DRep', 'Vote DRep')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.btnMode, actionMode === 'WITHDRAW' && styles.btnModeActive]}
            onPress={() => handleActionModeChange('WITHDRAW')}
          >
            <Text style={styles.btnText}>{tr(lang, 'Rút Reward', 'Withdraw')}</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.btnMode, actionMode === 'DEREGISTER' && styles.btnModeActive]}
            onPress={() => handleActionModeChange('DEREGISTER')}
          >
            <Text style={styles.btnText}>{tr(lang, 'Hủy đăng ký Key', 'Deregister Key')}</Text>
          </TouchableOpacity>
        </View>

        {stakingStateWarning ? (
          <Text style={styles.statusText}>{stakingStateWarning}</Text>
        ) : null}

        {actionMode === 'VOTE_DELEGATE' && (
          <>
            <Text style={styles.label}>
              {tr(
                lang,
                'Ủy quyền biểu quyết Conway (bắt buộc để rút thưởng Staking trên Conway):',
                'Conway Governance Vote Delegation (required to withdraw rewards in Conway):'
              )}
            </Text>
            <View style={styles.row}>
              <TouchableOpacity
                style={[
                  styles.btnMode,
                  drepTargetInput.toUpperCase() === 'ABSTAIN' && styles.btnModeActive,
                ]}
                onPress={() => {
                  setDrepTargetInput('ABSTAIN');
                  if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
                }}
              >
                <Text style={styles.btnText}>
                  {tr(lang, 'Abstain (Khuyên dùng)', 'Abstain (Recommended)')}
                </Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={[
                  styles.btnMode,
                  drepTargetInput.toUpperCase() === 'NO_CONFIDENCE' && styles.btnModeActive,
                ]}
                onPress={() => {
                  setDrepTargetInput('NO_CONFIDENCE');
                  if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
                }}
              >
                <Text style={styles.btnText}>No Confidence</Text>
              </TouchableOpacity>
            </View>
            <TextInput
              style={styles.input}
              value={drepTargetInput}
              onChangeText={(val) => {
                setDrepTargetInput(val);
                if (rawTxPayload || signedTxHex) clearGeneratedTxFlow();
              }}
              placeholder={tr(
                lang,
                'ABSTAIN, NO_CONFIDENCE, drep1... hoặc hex 56 ký tự',
                'ABSTAIN, NO_CONFIDENCE, drep1... or 56-hex DRep ID'
              )}
              placeholderTextColor="#777"
              autoCapitalize="none"
            />
            {drepPreview && (
              <Text style={styles.infoText}>
                {drepPreview.valid
                  ? `${tr(lang, 'Hợp lệ:', 'Valid:')} ${drepPreview.drepTargetType}${
                      drepPreview.drepBech32 ? ` (${drepPreview.drepBech32})` : ''
                    }`
                  : `${tr(lang, 'Cảnh báo DRep:', 'DRep Warning:')} ${drepPreview.reason}`}
              </Text>
            )}
          </>
        )}

        {actionMode === 'DELEGATE' && (
          <>
            <Text style={styles.label}>
              {tr(lang, 'Pool ID (pool1... hoặc hex 56 ký tự)', 'Pool ID (pool1... or 56 hex chars)')}
            </Text>
            <TextInput
              style={styles.input}
              value={poolIdInput}
              onChangeText={handlePoolIdChange}
              placeholder="pool1..."
              placeholderTextColor="#777"
              autoCapitalize="none"
            />
            {poolPreview && (
              <Text style={styles.infoText}>
                {poolPreview.valid
                  ? `${tr(lang, 'Pool hợp lệ:', 'Valid Pool:')} ${poolPreview.bech32PoolId}`
                  : `${tr(lang, 'Cảnh báo Pool:', 'Pool Warning:')} ${poolPreview.reason}`}
              </Text>
            )}
          </>
        )}

        {actionMode === 'WITHDRAW' && (
          <>
            <Text style={styles.label}>
              {tr(lang, 'Số ADA reward muốn rút', 'Reward ADA Amount to Withdraw')}
            </Text>
            <TextInput
              style={styles.input}
              value={withdrawAdaInput}
              onChangeText={handleWithdrawAdaChange}
              keyboardType="decimal-pad"
              placeholder={tr(lang, 'Ví dụ: 12.5', 'e.g. 12.5')}
              placeholderTextColor="#777"
            />
          </>
        )}

        {actionMode === 'DEREGISTER' && (
          <View style={styles.infoBox}>
            <Text style={styles.infoText}>
              {tr(
                lang,
                '• Hủy đăng ký Stake Key: hoàn trả ~2 ADA tiền cọc về ví',
                '• Stake Key Deregistration: refunds ~2 ADA key deposit to wallet'
              )}
            </Text>
            <Text style={styles.infoText}>
              {tr(
                lang,
                '• Lưu ý: Nếu stake address còn reward tích lũy chưa rút, hãy rút reward trước khi hủy đăng ký stake key để tránh bỏ sót phần thưởng.',
                '• Note: If rewards remain unwithdrawn, withdraw them before deregistering your stake key.'
              )}
            </Text>
          </View>
        )}

        <Text style={styles.label}>TTL Slot</Text>
        <TextInput
          style={styles.input}
          value={ttlSlotInput}
          onChangeText={handleTtlSlotChange}
          keyboardType="number-pad"
          placeholder="99999999"
          placeholderTextColor="#777"
        />

        <TouchableOpacity style={styles.btnPrimary} onPress={handleBuildStakingRawTx}>
          <Text style={styles.btnText}>
            {tr(lang, 'Tạo Raw Tx Staking & Xuất Mã QR 1', 'Build Staking Raw Tx & Show QR 1')}
          </Text>
        </TouchableOpacity>

        {rawTxPayload && (
          <View style={styles.infoBox}>
            <Text style={styles.infoText}>
              Tx Body Hash: {rawTxPayload.txBodyHashHex}
            </Text>
            <Text style={styles.infoText}>
              {tr(lang, 'Phí giao dịch:', 'Transaction Fee:')} {lovelaceToAdaDisplay(rawTxPayload.feeLovelace)} ADA • Certs:{' '}
              {certificatesCountText(rawTxPayload.rawTxHex)}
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

      {/* Khối 3: Quét Mã QR 2 (Signed Tx Staking) & Phát sóng */}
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
              : tr(lang, 'Phát Sóng Giao Dịch Staking', 'Broadcast Staking Transaction')}
          </Text>
        </TouchableOpacity>

        {submitStatus ? <Text style={styles.statusText}>{localizeNotice(lang, submitStatus)}</Text> : null}
      </View>
    </ScrollView>
  );
};

function certificatesCountText(rawTxHex: string): string {
  try {
    const tx = CardanoWasm.Transaction.from_hex(rawTxHex);
    const body = tx.body();
    const certLen = body.certs()?.len() ?? 0;
    const wdLen = body.withdrawals()?.len() ?? 0;
    return `${certLen} • Withdrawals: ${wdLen}`;
  } catch {
    return '0 • Withdrawals: 0';
  }
}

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
  row: { flexDirection: 'row', gap: 8, flexWrap: 'wrap' },
  input: {
    backgroundColor: '#0f172a',
    color: '#f8fafc',
    borderWidth: 1,
    borderColor: '#475569',
    borderRadius: 8,
    padding: 10,
    fontSize: 13,
  },
  multilineInput: { minHeight: 68, textAlignVertical: 'top' },
  btnMode: {
    backgroundColor: '#334155',
    paddingVertical: 9,
    paddingHorizontal: 12,
    borderRadius: 8,
  },
  btnModeActive: {
    backgroundColor: '#0369a1',
    borderWidth: 1,
    borderColor: '#7dd3fc',
  },
  btnSecondary: {
    backgroundColor: '#334155',
    paddingVertical: 10,
    paddingHorizontal: 12,
    borderRadius: 8,
    alignItems: 'center',
  },
  btnPrimary: {
    backgroundColor: '#0284c7',
    paddingVertical: 11,
    paddingHorizontal: 14,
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
  statusText: { fontSize: 12, color: '#fde68a' },
  infoBox: {
    backgroundColor: '#0f172a',
    borderRadius: 8,
    padding: 10,
    gap: 4,
    borderWidth: 1,
    borderColor: '#334155',
  },
  infoText: { fontSize: 12, color: '#e2e8f0' },
  monoSmall: { fontSize: 11, color: '#bae6fd', marginTop: 6 },
  qrSlot: { marginTop: 8, alignItems: 'center' },
});