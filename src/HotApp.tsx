import React, { useCallback, useMemo, useState } from 'react';
import {
  Alert,
  SafeAreaView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { CardanoNetwork } from './core/address';
import {
  ProtocolParamsInput,
  UtxoInputItem,
  WitnessPathDescriptor,
} from './core/transaction';
import { QrPayloadKind } from './security/qrValidator';
import { deriveAccountAddressPoolPure } from '../extension/src/xpubDerive';
import { HotWalletScreen, HotWalletSubmitResult } from './screens/HotWalletScreen';
import { StakingAccountInfo, StakingScreen } from './screens/StakingScreen';
import { QRScanner, CameraScannerRenderProps } from './components/QRScanner';
import { QRDisplay, QrMatrixRenderProps } from './components/QRDisplay';
import {
  CardanoNodeConfig,
  fetchAddressesUtxos,
  fetchAddressUtxos,
  fetchProtocolParams,
  fetchStakingAccountInfo,
  submitSignedTransaction,
} from './services/cardanoNode';
import { tr, useWalletLanguage } from './i18n/walletI18n';

export type HotTabMode = 'TRANSFER' | 'STAKING';

export interface HotAppProps {
  initialNetwork?: CardanoNetwork;
  renderQrMatrix?: (props: QrMatrixRenderProps) => React.ReactNode;
  renderCameraView?: (props: CameraScannerRenderProps) => React.ReactNode;
  hideHeaderNetworkSwitch?: boolean;
  network?: CardanoNetwork;
  onChangeNetwork?: (next: CardanoNetwork) => void;
}

interface ActiveScannerState {
  visible: boolean;
  title: string;
  expectedKind?: QrPayloadKind;
  onScanned: (rawValue: string) => void;
}

/**
 * Entry point độc lập cho thiết bị Ví Nóng (Watch-only & Relay).
 * Không import ColdWalletScreen hay module khóa riêng tư (crypto.ts).
 */
export const HotApp: React.FC<HotAppProps> = ({
  initialNetwork = 'mainnet',
  renderQrMatrix,
  renderCameraView,
  hideHeaderNetworkSwitch = false,
  network: controlledNetwork,
  onChangeNetwork,
}) => {
  const [internalNetwork, setInternalNetwork] = useState<CardanoNetwork>(initialNetwork);
  const network = controlledNetwork ?? internalNetwork;
  const [lang, setLang] = useWalletLanguage();

  const [hotTab, setHotTab] = useState<HotTabMode>('TRANSFER');
  const [showNodeSettings, setShowNodeSettings] = useState<boolean>(false);
  const [customNodeUrl, setCustomNodeUrl] = useState<string>('');
  const [customApiKey, setCustomApiKey] = useState<string>('');

  const [watchAddress, setWatchAddress] = useState<string>('');
  const [stakeAddress, setStakeAddress] = useState<string>('');
  const [accountXpub, setAccountXpub] = useState<string>('');
  const [utxos, setUtxos] = useState<UtxoInputItem[]>([]);
  const [protocolParams, setProtocolParams] = useState<ProtocolParamsInput | undefined>(
    undefined
  );
  const [stakingInfo, setStakingInfo] = useState<StakingAccountInfo | undefined>(
    undefined
  );
  const [isSyncing, setIsSyncing] = useState<boolean>(false);

  const [scannerState, setScannerState] = useState<ActiveScannerState>({
    visible: false,
    title: 'Ví Nóng: Quét Mã QR 2 (Signed Tx)',
    onScanned: () => {},
  });

  const nodeConfig = useMemo<CardanoNodeConfig>(
    () => ({
      network,
      baseUrl: customNodeUrl.trim() || undefined,
      apiKey: customApiKey.trim() || undefined,
    }),
    [network, customNodeUrl, customApiKey]
  );

  const xpubPool = useMemo(() => {
    if (!accountXpub.trim()) return null;
    try {
      return deriveAccountAddressPoolPure(accountXpub, network, 20);
    } catch {
      return null;
    }
  }, [accountXpub, network]);

  const handleChangeAccountXpub = useCallback(
    (nextXpub: string) => {
      setAccountXpub(nextXpub);
      if (!nextXpub.trim()) return;
      try {
        const pool = deriveAccountAddressPoolPure(nextXpub, network, 20);
        setWatchAddress(pool.primaryBaseAddress);
        setStakeAddress(pool.stakeAddress);
        setUtxos([]);
        setStakingInfo(undefined);
      } catch {
        // Chờ người dùng nhập xong hoặc hiện cảnh báo hợp lệ ở HotWalletScreen
      }
    },
    [network]
  );

  const handleChangeNetwork = useCallback(
    (nextNetwork: CardanoNetwork) => {
      if (nextNetwork === network) return;
      if (onChangeNetwork) {
        onChangeNetwork(nextNetwork);
      } else {
        setInternalNetwork(nextNetwork);
      }
      setUtxos([]);
      setProtocolParams(undefined);
      setStakingInfo(undefined);
      if (accountXpub.trim()) {
        try {
          const pool = deriveAccountAddressPoolPure(accountXpub, nextNetwork, 20);
          setWatchAddress(pool.primaryBaseAddress);
          setStakeAddress(pool.stakeAddress);
        } catch {
          // ignore
        }
      }
    },
    [network, onChangeNetwork, accountXpub]
  );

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
        renderQrMatrix={renderQrMatrix}
      />
    ),
    [renderQrMatrix]
  );

  const handleSyncHotNodeData = useCallback(async () => {
    try {
      setIsSyncing(true);
      const targetAddresses = xpubPool
        ? Array.from(new Set([watchAddress.trim(), ...xpubPool.addresses].filter(Boolean)))
        : watchAddress.trim()
        ? [watchAddress.trim()]
        : [];

      const [params, fetchedUtxos, account] = await Promise.all([
        fetchProtocolParams(nodeConfig),
        targetAddresses.length > 1
          ? fetchAddressesUtxos(nodeConfig, targetAddresses)
          : targetAddresses.length === 1
          ? fetchAddressUtxos(nodeConfig, targetAddresses[0])
          : Promise.resolve<UtxoInputItem[]>([]),
        stakeAddress.trim()
          ? fetchStakingAccountInfo(nodeConfig, stakeAddress.trim())
          : Promise.resolve<StakingAccountInfo | undefined>(undefined),
      ]);

      setProtocolParams(params);
      if (targetAddresses.length > 0) {
        setUtxos(fetchedUtxos);
      }
      if (stakeAddress.trim()) {
        setStakingInfo(account);
      }

      Alert.alert(
        tr(lang, 'Đồng bộ thành công', 'Sync Completed'),
        `Params: OK${
          targetAddresses.length > 0
            ? ` • UTXO: ${fetchedUtxos.length} (${targetAddresses.length} ${tr(lang, 'địa chỉ', 'addresses')})`
            : ''
        }${stakeAddress.trim() ? ' • Staking: OK' : ''}`
      );
    } catch (err) {
      Alert.alert(
        tr(lang, 'Lỗi đồng bộ node', 'Node Sync Error'),
        err instanceof Error
          ? err.message
          : tr(lang, 'Không thể truy vấn dữ liệu mạng Cardano.', 'Unable to query Cardano node.')
      );
    } finally {
      setIsSyncing(false);
    }
  }, [nodeConfig, watchAddress, stakeAddress, xpubPool, lang]);

  const handleSubmitSignedTx = useCallback(
    async (
      signedTxHex: string,
      txNetwork: CardanoNetwork
    ): Promise<HotWalletSubmitResult> => {
      const submitted = await submitSignedTransaction(
        {
          ...nodeConfig,
          network: txNetwork,
        },
        signedTxHex
      );
      return {
        txHash: submitted.txHash,
        rawOrSubmittedMessage: `${tr(lang, 'Gửi lúc', 'Submitted at')} ${submitted.submittedAtIso}`,
      };
    },
    [nodeConfig, lang]
  );

  return (
    <SafeAreaView style={styles.safeArea}>
      {!hideHeaderNetworkSwitch && (
        <View style={styles.topBar}>
          <View style={styles.badge}>
            <Text style={styles.badgeText}>
              {tr(lang, 'VÍ NÓNG WATCH-ONLY (ONLINE)', 'HOT WALLET WATCH-ONLY (ONLINE)')}
            </Text>
          </View>
          <View style={styles.row}>
            <TouchableOpacity
              style={[styles.netBtn, network === 'mainnet' && styles.netBtnActive]}
              onPress={() => handleChangeNetwork('mainnet')}
            >
              <Text style={styles.smallBtnText}>Mainnet</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={[styles.netBtn, network === 'testnet' && styles.netBtnActive]}
              onPress={() => handleChangeNetwork('testnet')}
            >
              <Text style={styles.smallBtnText}>Testnet</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={[styles.netBtn, lang === 'vi' && styles.netBtnActive]}
              onPress={() => setLang('vi')}
            >
              <Text style={styles.smallBtnText}>VI</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={[styles.netBtn, lang === 'en' && styles.netBtnActive]}
              onPress={() => setLang('en')}
            >
              <Text style={styles.smallBtnText}>EN</Text>
            </TouchableOpacity>
          </View>
        </View>
      )}

      <View style={styles.subTabBar}>
        <TouchableOpacity
          style={[styles.subTabBtn, hotTab === 'TRANSFER' && styles.subTabActive]}
          onPress={() => setHotTab('TRANSFER')}
        >
          <Text style={styles.smallBtnText}>{tr(lang, 'Chuyển ADA / Tx', 'Transfer / Tx')}</Text>
        </TouchableOpacity>
        <TouchableOpacity
          style={[styles.subTabBtn, hotTab === 'STAKING' && styles.subTabActive]}
          onPress={() => setHotTab('STAKING')}
        >
          <Text style={styles.smallBtnText}>Staking &amp; Pool</Text>
        </TouchableOpacity>
        <TouchableOpacity
          style={styles.nodeBtn}
          onPress={() => setShowNodeSettings((prev) => !prev)}
        >
          <Text style={styles.smallBtnText}>Node</Text>
        </TouchableOpacity>
        <TouchableOpacity
          style={styles.syncBtn}
          onPress={handleSyncHotNodeData}
          disabled={isSyncing}
        >
          <Text style={styles.smallBtnText}>
            {isSyncing ? tr(lang, 'Đang tải...', 'Syncing...') : tr(lang, 'Đồng bộ Node', 'Sync Node')}
          </Text>
        </TouchableOpacity>
      </View>

      {showNodeSettings && (
        <View style={styles.nodePanel}>
          <Text style={styles.nodeHint}>
            {tr(
              lang,
              'Tùy chọn Node / Koios Gateway riêng (bắt buộc HTTPS, hoặc http://localhost cho node cục bộ):',
              'Optional custom Node / Koios Gateway (HTTPS required, or http://localhost for local node):'
            )}
          </Text>
          <TextInput
            style={styles.nodeInput}
            value={customNodeUrl}
            onChangeText={setCustomNodeUrl}
            placeholder={tr(
              lang,
              'https://api.koios.rest/api/v1 (để trống = mặc định)',
              'https://api.koios.rest/api/v1 (empty = default)'
            )}
            placeholderTextColor="#64748b"
            autoCapitalize="none"
            autoCorrect={false}
          />
          <TextInput
            style={styles.nodeInput}
            value={customApiKey}
            onChangeText={setCustomApiKey}
            placeholder={tr(
              lang,
              'Bearer API Key (nếu dùng gateway riêng)',
              'Bearer API Key (if using private gateway)'
            )}
            placeholderTextColor="#64748b"
            secureTextEntry
            autoCapitalize="none"
            autoCorrect={false}
          />
        </View>
      )}

      {hotTab === 'TRANSFER' ? (
        <HotWalletScreen
          network={network}
          nodeConfig={nodeConfig}
          watchAddress={watchAddress}
          onChangeWatchAddress={setWatchAddress}
          stakeAddress={stakeAddress}
          onChangeStakeAddress={setStakeAddress}
          accountXpub={accountXpub}
          onChangeAccountXpub={handleChangeAccountXpub}
          addressPathMap={xpubPool?.pathByAddress as Record<string, WitnessPathDescriptor> | undefined}
          changeAddress={xpubPool ? xpubPool.addresses[20] : undefined}
          utxos={utxos}
          protocolParams={protocolParams}
          onScanXpubQr={(onScanned) =>
            openScanner(
              tr(lang, 'Ví Nóng: Quét QR Account xPub từ Ví Lạnh', 'Hot Wallet: Scan Account xPub QR from Cold Wallet'),
              onScanned,
              'CARDANO_XPUB_ACCOUNT'
            )
          }
          onOpenQrScanner={(onScanned) =>
            openScanner(
              tr(lang, 'Ví Nóng: Quét Mã QR 2 (Signed Tx)', 'Hot Wallet: Scan QR 2 (Signed Tx)'),
              onScanned,
              'CARDANO_SIGNED_TX'
            )
          }
          onRenderRawQr={(rawQrJson) =>
            renderQrBox(
              rawQrJson,
              tr(lang, 'Mã QR 1 — Raw Tx Chờ Ký (Đưa cho Ví Lạnh)', 'QR 1 — Unsigned Raw Tx (Show to Cold Wallet)')
            )
          }
          onSubmitSignedTx={handleSubmitSignedTx}
        />
      ) : (
        <StakingScreen
          network={network}
          nodeConfig={nodeConfig}
          watchAddress={watchAddress}
          onChangeWatchAddress={setWatchAddress}
          stakeAddress={stakeAddress}
          onChangeStakeAddress={setStakeAddress}
          addressPathMap={xpubPool?.pathByAddress as Record<string, WitnessPathDescriptor> | undefined}
          changeAddress={xpubPool ? xpubPool.addresses[20] : undefined}
          utxos={utxos}
          protocolParams={protocolParams}
          stakingInfo={stakingInfo}
          onRenderRawQr={(rawQrJson) =>
            renderQrBox(
              rawQrJson,
              tr(lang, 'Mã QR 1 — Raw Tx Staking (Đưa cho Ví Lạnh)', 'QR 1 — Staking Raw Tx (Show to Cold Wallet)')
            )
          }
          onOpenQrScanner={(onScanned) =>
            openScanner(
              tr(lang, 'Staking: Quét Mã QR 2 (Signed Tx)', 'Staking: Scan QR 2 (Signed Tx)'),
              onScanned,
              'CARDANO_SIGNED_TX'
            )
          }
          onSubmitSignedTx={handleSubmitSignedTx}
        />
      )}

      <QRScanner
        visible={scannerState.visible}
        title={scannerState.title}
        expectedKind={scannerState.expectedKind}
        expectedNetwork={network}
        renderCameraView={renderCameraView}
        onScanSuccess={(rawValue) => {
          const cb = scannerState.onScanned;
          closeScanner();
          cb(rawValue);
        }}
        onClose={closeScanner}
      />
    </SafeAreaView>
  );
};

export default HotApp;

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
  badge: {
    backgroundColor: '#78350f',
    paddingVertical: 5,
    paddingHorizontal: 9,
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#fbbf24',
  },
  badgeText: {
    color: '#fef3c7',
    fontSize: 11,
    fontWeight: '700',
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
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
  smallBtnText: {
    color: '#ffffff',
    fontSize: 11,
    fontWeight: '600',
  },
  subTabBar: {
    flexDirection: 'row',
    alignItems: 'center',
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
  nodeBtn: {
    backgroundColor: '#334155',
    paddingVertical: 7,
    paddingHorizontal: 10,
    borderRadius: 7,
  },
  syncBtn: {
    backgroundColor: '#15803d',
    paddingVertical: 7,
    paddingHorizontal: 10,
    borderRadius: 7,
    marginLeft: 'auto',
  },
  nodePanel: {
    backgroundColor: '#0f172a',
    padding: 10,
    gap: 6,
    borderBottomWidth: 1,
    borderBottomColor: '#1e293b',
  },
  nodeHint: {
    fontSize: 11,
    color: '#94a3b8',
  },
  nodeInput: {
    backgroundColor: '#020617',
    color: '#f8fafc',
    borderWidth: 1,
    borderColor: '#334155',
    borderRadius: 6,
    padding: 8,
    fontSize: 12,
  },
});
