import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  SafeAreaView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { CardanoNetwork } from './core/address';
import { ProtocolParamsInput, UtxoInputItem } from './core/transaction';
import {
  NetworkGuardSnapshot,
  getNetworkGuardStatus,
  startAirgappedGuard,
} from './security/networkGuard';
import { QrPayloadKind } from './security/qrValidator';
import { ColdWalletScreen } from './screens/ColdWalletScreen';
import { HotWalletScreen, HotWalletSubmitResult } from './screens/HotWalletScreen';
import { StakingAccountInfo, StakingScreen } from './screens/StakingScreen';
import { QRScanner } from './components/QRScanner';
import { QRDisplay, QrMatrixRenderProps } from './components/QRDisplay';
import { LockOverlay } from './components/LockOverlay';
import {
  fetchAddressUtxos,
  fetchProtocolParams,
  fetchStakingAccountInfo,
  submitSignedTransaction,
} from './services/cardanoNode';

export type DeviceRoleMode = 'COLD_WALLET' | 'HOT_WALLET';
export type HotTabMode = 'TRANSFER' | 'STAKING';

interface ActiveScannerState {
  visible: boolean;
  title: string;
  expectedKind?: QrPayloadKind;
  onScanned: (rawValue: string) => void;
}

// Khi cài thư viện QR thật (ví dụ react-native-qrcode-svg), gán renderQrMatrix tại đây
const QR_MATRIX_RENDERER: ((props: QrMatrixRenderProps) => React.ReactNode) | undefined =
  undefined;

export default function App() {
  const [roleMode, setRoleMode] = useState<DeviceRoleMode>('COLD_WALLET');
  const [hotTab, setHotTab] = useState<HotTabMode>('TRANSFER');
  const [network, setNetwork] = useState<CardanoNetwork>('mainnet');

  // Trạng thái bảo vệ Air-gapped cho Ví Lạnh
  const [guardSnapshot, setGuardSnapshot] = useState<NetworkGuardSnapshot | null>(null);
  const [isLockedByNetwork, setIsLockedByNetwork] = useState<boolean>(false);

  // Dữ liệu đồng bộ dùng chung cho Ví Nóng (Chuyển ADA & Staking)
  const [watchAddress, setWatchAddress] = useState<string>('');
  const [stakeAddress, setStakeAddress] = useState<string>('');
  const [utxos, setUtxos] = useState<UtxoInputItem[]>([]);
  const [protocolParams, setProtocolParams] = useState<ProtocolParamsInput | undefined>(
    undefined
  );
  const [stakingInfo, setStakingInfo] = useState<StakingAccountInfo | undefined>(
    undefined
  );
  const [isSyncing, setIsSyncing] = useState<boolean>(false);

  // Điều khiển modal quét QR dùng chung
  const [scannerState, setScannerState] = useState<ActiveScannerState>({
    visible: false,
    title: 'Quét Mã QR',
    onScanned: () => {},
  });

  useEffect(() => {
    if (roleMode !== 'COLD_WALLET') {
      setIsLockedByNetwork(false);
      return;
    }

    let active = true;
    void getNetworkGuardStatus().then((snap) => {
      if (!active) return;
      setGuardSnapshot(snap);
      setIsLockedByNetwork(!snap.isAirgappedSafe);
    });

    const stopGuard = startAirgappedGuard({
      onViolation: (snap) => {
        if (!active) return;
        setGuardSnapshot(snap);
        setIsLockedByNetwork(true);
      },
      onRecovered: (snap) => {
        if (!active) return;
        setGuardSnapshot(snap);
        setIsLockedByNetwork(false);
      },
    });

    return () => {
      active = false;
      stopGuard();
    };
  }, [roleMode]);

  const openScanner = useCallback(
    (
      title: string,
      onScanned: (rawValue: string) => void,
      expectedKind?: QrPayloadKind
    ) => {
      setScannerState({
        visible: true,
        title,
        expectedKind,
        onScanned,
      });
    },
    []
  );

  const closeScanner = useCallback(() => {
    setScannerState((prev) => ({ ...prev, visible: false }));
  }, []);

  const renderQrBox = useCallback(
    (qrJson: string, label: string) => (
      <QRDisplay
        value={qrJson}
        label={label}
        size={220}
        renderQrMatrix={QR_MATRIX_RENDERER}
      />
    ),
    []
  );

  const handleSyncHotNodeData = useCallback(async () => {
    try {
      setIsSyncing(true);
      const nodeCfg = { network };

      const [params, fetchedUtxos, account] = await Promise.all([
        fetchProtocolParams(nodeCfg),
        watchAddress.trim()
          ? fetchAddressUtxos(nodeCfg, watchAddress.trim())
          : Promise.resolve<UtxoInputItem[]>([]),
        stakeAddress.trim()
          ? fetchStakingAccountInfo(nodeCfg, stakeAddress.trim())
          : Promise.resolve<StakingAccountInfo | undefined>(undefined),
      ]);

      setProtocolParams(params);
      if (watchAddress.trim()) {
        setUtxos(fetchedUtxos);
      }
      if (stakeAddress.trim()) {
        setStakingInfo(account);
      }

      Alert.alert(
        'Đồng bộ thành công',
        `Params: OK${watchAddress.trim() ? ` • UTXO: ${fetchedUtxos.length}` : ''}${
          stakeAddress.trim() ? ' • Staking: OK' : ''
        }`
      );
    } catch (err) {
      Alert.alert(
        'Lỗi đồng bộ node',
        err instanceof Error ? err.message : 'Không thể truy vấn dữ liệu mạng Cardano.'
      );
    } finally {
      setIsSyncing(false);
    }
  }, [network, watchAddress, stakeAddress]);

  const handleSubmitSignedTx = useCallback(
    async (
      signedTxHex: string,
      txNetwork: CardanoNetwork
    ): Promise<HotWalletSubmitResult> => {
      const submitted = await submitSignedTransaction({ network: txNetwork }, signedTxHex);
      return {
        txHash: submitted.txHash,
        rawOrSubmittedMessage: `Gửi lúc ${submitted.submittedAtIso}`,
      };
    },
    []
  );

  return (
    <SafeAreaView style={styles.safeArea}>
      <View style={styles.topBar}>
        <View style={styles.row}>
          <TouchableOpacity
            style={[
              styles.roleBtn,
              roleMode === 'COLD_WALLET' && styles.roleBtnColdActive,
            ]}
            onPress={() => setRoleMode('COLD_WALLET')}
          >
            <Text style={styles.btnText}>Ví Lạnh (Offline)</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[
              styles.roleBtn,
              roleMode === 'HOT_WALLET' && styles.roleBtnHotActive,
            ]}
            onPress={() => setRoleMode('HOT_WALLET')}
          >
            <Text style={styles.btnText}>Ví Nóng (Online)</Text>
          </TouchableOpacity>
        </View>

        <View style={styles.row}>
          <TouchableOpacity
            style={[styles.netBtn, network === 'mainnet' && styles.netBtnActive]}
            onPress={() => setNetwork('mainnet')}
          >
            <Text style={styles.smallBtnText}>Mainnet</Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[styles.netBtn, network === 'testnet' && styles.netBtnActive]}
            onPress={() => setNetwork('testnet')}
          >
            <Text style={styles.smallBtnText}>Testnet</Text>
          </TouchableOpacity>
        </View>
      </View>

      {roleMode === 'COLD_WALLET' ? (
        <ColdWalletScreen
          network={network}
          onOpenQrScanner={(onScanned) =>
            openScanner(
              'Ví Lạnh: Quét Mã QR 1 (Raw Tx)',
              onScanned,
              'CARDANO_RAW_TX'
            )
          }
          onRenderSignedQr={(signedQrJson) =>
            renderQrBox(
              signedQrJson,
              'Mã QR 2 — Giao Dịch Đã Ký (Đưa cho Ví Nóng)'
            )
          }
        />
      ) : (
        <View style={styles.hotContainer}>
          <View style={styles.subTabBar}>
            <TouchableOpacity
              style={[styles.subTabBtn, hotTab === 'TRANSFER' && styles.subTabActive]}
              onPress={() => setHotTab('TRANSFER')}
            >
              <Text style={styles.smallBtnText}>Chuyển ADA / Tx</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={[styles.subTabBtn, hotTab === 'STAKING' && styles.subTabActive]}
              onPress={() => setHotTab('STAKING')}
            >
              <Text style={styles.smallBtnText}>Staking & Pool</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.syncBtn}
              onPress={handleSyncHotNodeData}
              disabled={isSyncing}
            >
              <Text style={styles.smallBtnText}>
                {isSyncing ? 'Đang tải...' : 'Đồng bộ Node'}
              </Text>
            </TouchableOpacity>
          </View>

          {hotTab === 'TRANSFER' ? (
            <HotWalletScreen
              network={network}
              utxos={utxos}
              protocolParams={protocolParams}
              onOpenQrScanner={(onScanned) =>
                openScanner(
                  'Ví Nóng: Quét Mã QR 2 (Signed Tx)',
                  onScanned,
                  'CARDANO_SIGNED_TX'
                )
              }
              onRenderRawQr={(rawQrJson) =>
                renderQrBox(
                  rawQrJson,
                  'Mã QR 1 — Raw Tx Chờ Ký (Đưa cho Ví Lạnh)'
                )
              }
              onSubmitSignedTx={handleSubmitSignedTx}
            />
          ) : (
            <StakingScreen
              network={network}
              watchAddress={watchAddress}
              onChangeWatchAddress={setWatchAddress}
              stakeAddress={stakeAddress}
              onChangeStakeAddress={setStakeAddress}
              utxos={utxos}
              protocolParams={protocolParams}
              stakingInfo={stakingInfo}
              onRenderRawQr={(rawQrJson) =>
                renderQrBox(
                  rawQrJson,
                  'Mã QR 1 — Raw Tx Staking (Đưa cho Ví Lạnh)'
                )
              }
              onOpenQrScanner={(onScanned) =>
                openScanner(
                  'Staking: Quét Mã QR 2 (Signed Tx)',
                  onScanned,
                  'CARDANO_SIGNED_TX'
                )
              }
              onSubmitSignedTx={handleSubmitSignedTx}
            />
          )}
        </View>
      )}

      <QRScanner
        visible={scannerState.visible}
        title={scannerState.title}
        expectedKind={scannerState.expectedKind}
        expectedNetwork={network}
        onScanSuccess={(rawValue) => {
          const cb = scannerState.onScanned;
          closeScanner();
          cb(rawValue);
        }}
        onClose={closeScanner}
      />

      <LockOverlay
        visible={roleMode === 'COLD_WALLET' && isLockedByNetwork}
        snapshot={guardSnapshot}
        onRecheckResult={(latest) => {
          setGuardSnapshot(latest);
          setIsLockedByNetwork(!latest.isAirgappedSafe);
        }}
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safeArea: {
    flex: 1,
    backgroundColor: '#020617',
  },
  topBar: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingHorizontal: 12,
    paddingVertical: 8,
    backgroundColor: '#0f172a',
    borderBottomWidth: 1,
    borderBottomColor: '#1e293b',
    gap: 8,
    flexWrap: 'wrap',
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
  },
  roleBtn: {
    backgroundColor: '#1e293b',
    paddingVertical: 7,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: 1,
    borderColor: '#334155',
  },
  roleBtnColdActive: {
    backgroundColor: '#1d4ed8',
    borderColor: '#93c5fd',
  },
  roleBtnHotActive: {
    backgroundColor: '#b45309',
    borderColor: '#fcd34d',
  },
  netBtn: {
    backgroundColor: '#1e293b',
    paddingVertical: 6,
    paddingHorizontal: 8,
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#334155',
  },
  netBtnActive: {
    backgroundColor: '#0f766e',
    borderColor: '#5eead4',
  },
  btnText: {
    color: '#ffffff',
    fontSize: 12,
    fontWeight: '700',
  },
  smallBtnText: {
    color: '#ffffff',
    fontSize: 11,
    fontWeight: '600',
  },
  hotContainer: {
    flex: 1,
  },
  subTabBar: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: 12,
    paddingVertical: 8,
    backgroundColor: '#111827',
    borderBottomWidth: 1,
    borderBottomColor: '#1f2937',
    gap: 6,
  },
  subTabBtn: {
    backgroundColor: '#1f2937',
    paddingVertical: 7,
    paddingHorizontal: 10,
    borderRadius: 7,
  },
  subTabActive: {
    backgroundColor: '#0369a1',
  },
  syncBtn: {
    backgroundColor: '#15803d',
    paddingVertical: 7,
    paddingHorizontal: 10,
    borderRadius: 7,
    marginLeft: 'auto',
  },
});