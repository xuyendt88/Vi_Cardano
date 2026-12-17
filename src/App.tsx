import React, { useState } from 'react';
import {
  SafeAreaView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { CardanoNetwork } from './core/address';
import { resolveAppBuildVariant } from './config/appVariant';
import { ColdApp } from './ColdApp';
import { HotApp } from './HotApp';
import { QrMatrixRenderProps } from './components/QRDisplay';
import { tr, useWalletLanguage } from './i18n/walletI18n';

export type DeviceRoleMode = 'COLD_WALLET' | 'HOT_WALLET';

// Khi cài thư viện QR thật (ví dụ react-native-qrcode-svg), gán renderQrMatrix tại đây
const QR_MATRIX_RENDERER: ((props: QrMatrixRenderProps) => React.ReactNode) | undefined =
  undefined;

export default function App() {
  const buildVariant = resolveAppBuildVariant();
  const [roleMode, setRoleMode] = useState<DeviceRoleMode>('COLD_WALLET');
  const [network, setNetwork] = useState<CardanoNetwork>('mainnet');
  const [lang, setLang] = useWalletLanguage();

  if (buildVariant === 'COLD_ONLY') {
    return <ColdApp renderQrMatrix={QR_MATRIX_RENDERER} />;
  }

  if (buildVariant === 'HOT_ONLY') {
    return <HotApp renderQrMatrix={QR_MATRIX_RENDERER} />;
  }

  return (
    <SafeAreaView style={styles.safeArea}>
      <View style={styles.devWarningBar}>
        <Text style={styles.devWarningText}>
          {tr(
            lang,
            'CHẾ ĐỘ KIỂM THỬ DEV_DUAL — Bản production Ví Lạnh phải build từ ColdApp.tsx',
            'DEV_DUAL TEST MODE — Production Cold Wallet must be built from ColdApp.tsx'
          )}
        </Text>
      </View>

      <View style={styles.topBar}>
        <View style={styles.row}>
          <TouchableOpacity
            style={[
              styles.roleBtn,
              roleMode === 'COLD_WALLET' && styles.roleBtnColdActive,
            ]}
            onPress={() => setRoleMode('COLD_WALLET')}
          >
            <Text style={styles.btnText}>
              {tr(lang, 'Ví Lạnh (Offline)', 'Cold Wallet (Offline)')}
            </Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={[
              styles.roleBtn,
              roleMode === 'HOT_WALLET' && styles.roleBtnHotActive,
            ]}
            onPress={() => setRoleMode('HOT_WALLET')}
          >
            <Text style={styles.btnText}>
              {tr(lang, 'Ví Nóng (Online)', 'Hot Wallet (Online)')}
            </Text>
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

      {roleMode === 'COLD_WALLET' ? (
        <ColdApp
          hideHeaderNetworkSwitch
          network={network}
          onChangeNetwork={setNetwork}
          renderQrMatrix={QR_MATRIX_RENDERER}
        />
      ) : (
        <HotApp
          hideHeaderNetworkSwitch
          network={network}
          onChangeNetwork={setNetwork}
          renderQrMatrix={QR_MATRIX_RENDERER}
        />
      )}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safeArea: {
    flex: 1,
    backgroundColor: '#020617',
  },
  devWarningBar: {
    backgroundColor: '#451a03',
    paddingHorizontal: 12,
    paddingVertical: 5,
    borderBottomWidth: 1,
    borderBottomColor: '#b45309',
  },
  devWarningText: {
    color: '#fde68a',
    fontSize: 10,
    fontWeight: '700',
    textAlign: 'center',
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
});
