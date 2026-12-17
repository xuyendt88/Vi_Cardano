import React, { useCallback, useEffect, useState } from 'react';
import {
  SafeAreaView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { CardanoNetwork } from './core/address';
import {
  NetworkGuardSnapshot,
  getNetworkGuardStatus,
  startAirgappedGuard,
} from './security/networkGuard';
import { QrPayloadKind } from './security/qrValidator';
import { ColdWalletScreen } from './screens/ColdWalletScreen';
import { QRScanner, CameraScannerRenderProps } from './components/QRScanner';
import { QRDisplay, QrMatrixRenderProps } from './components/QRDisplay';
import { LockOverlay } from './components/LockOverlay';
import { tr, useWalletLanguage } from './i18n/walletI18n';

export interface ColdAppProps {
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
 * Entry point độc lập cho thiết bị Ví Lạnh (Air-gapped).
 * Không import bất kỳ màn hình Ví Nóng hay module mạng (cardanoNode.ts).
 */
export const ColdApp: React.FC<ColdAppProps> = ({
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

  const setNetwork = useCallback(
    (next: CardanoNetwork) => {
      if (onChangeNetwork) {
        onChangeNetwork(next);
      } else {
        setInternalNetwork(next);
      }
    },
    [onChangeNetwork]
  );

  const [guardSnapshot, setGuardSnapshot] = useState<NetworkGuardSnapshot | null>(null);
  const [isLockedByNetwork, setIsLockedByNetwork] = useState<boolean>(true);

  const [scannerState, setScannerState] = useState<ActiveScannerState>({
    visible: false,
    title: 'Ví Lạnh: Quét Mã QR 1 (Raw Tx)',
    onScanned: () => {},
  });

  useEffect(() => {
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
  }, []);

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

  return (
    <SafeAreaView style={styles.safeArea}>
      {!hideHeaderNetworkSwitch && (
        <View style={styles.topBar}>
          <View style={styles.badge}>
            <Text style={styles.badgeText}>
              {tr(lang, 'CHẾ ĐỘ VÍ LẠNH ĐỘC LẬP (OFFLINE)', 'COLD WALLET STANDALONE (OFFLINE)')}
            </Text>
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

      <ColdWalletScreen
        network={network}
        onOpenQrScanner={(onScanned) =>
          openScanner(
            tr(lang, 'Ví Lạnh: Quét Mã QR 1 (Raw Tx)', 'Cold Wallet: Scan QR 1 (Raw Tx)'),
            onScanned,
            'CARDANO_RAW_TX'
          )
        }
        onRenderSignedQr={(signedQrJson) =>
          renderQrBox(
            signedQrJson,
            tr(
              lang,
              'Mã QR 2 — Giao Dịch Đã Ký (Đưa cho Ví Nóng)',
              'QR 2 — Signed Transaction (Show to Hot Wallet)'
            )
          )
        }
        onRenderXpubQr={(xpubQrJson) =>
          renderQrBox(
            xpubQrJson,
            tr(
              lang,
              'Mã QR Account xPub — Watch-Only (Đưa cho Ví Nóng / Extension)',
              'Account xPub QR — Watch-Only (Show to Hot Wallet / Extension)'
            )
          )
        }
      />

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

      <LockOverlay
        visible={isLockedByNetwork}
        snapshot={guardSnapshot}
        onRecheckResult={(latest) => {
          setGuardSnapshot(latest);
          setIsLockedByNetwork(!latest.isAirgappedSafe);
        }}
      />
    </SafeAreaView>
  );
};

export default ColdApp;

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
    backgroundColor: '#1e3a8a',
    paddingVertical: 5,
    paddingHorizontal: 9,
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#60a5fa',
  },
  badgeText: {
    color: '#dbeafe',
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
});
