import React, { useState } from 'react';
import {
  ActivityIndicator,
  Modal,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import {
  NetworkGuardSnapshot,
  getNetworkGuardStatus,
} from '../security/networkGuard';
import { tr, useWalletLanguage } from '../i18n/walletI18n';

interface LockOverlayProps {
  /**
   * Hiển thị lớp khóa khi thiết bị vi phạm quy tắc Air-gapped.
   */
  visible: boolean;
  /**
   * Ảnh chụp trạng thái mạng mới nhất từ networkGuard.ts.
   */
  snapshot: NetworkGuardSnapshot | null;
  /**
   * Callback gọi khi người dùng bấm kiểm tra lại và trạng thái mạng trả về kết quả mới.
   */
  onRecheckResult?: (latestSnapshot: NetworkGuardSnapshot) => void;
}

export const LockOverlay: React.FC<LockOverlayProps> = ({
  visible,
  snapshot,
  onRecheckResult,
}) => {
  const [isChecking, setIsChecking] = useState<boolean>(false);
  const [lang] = useWalletLanguage();

  const handleRecheck = async () => {
    try {
      setIsChecking(true);
      const latest = await getNetworkGuardStatus();
      if (onRecheckResult) {
        onRecheckResult(latest);
      }
    } finally {
      setIsChecking(false);
    }
  };

  return (
    <Modal
      visible={visible}
      animationType="fade"
      transparent={false}
      statusBarTranslucent
      // Chặn thao tác bấm nút Back trên Android hoặc cử chỉ đóng modal
      onRequestClose={() => {}}
    >
      <View style={styles.container}>
        <View style={styles.alertCard}>
          <View style={styles.badge}>
            <Text style={styles.badgeText}>
              {tr(lang, 'CẢNH BÁO BẢO MẬT AIR-GAPPED', 'AIR-GAPPED SECURITY ALERT')}
            </Text>
          </View>

          <Text style={styles.title}>
            {tr(lang, 'Ví Lạnh Đã Bị Khóa Tạm Thời', 'Cold Wallet Temporarily Locked')}
          </Text>
          <Text style={styles.description}>
            {tr(
              lang,
              'Hệ thống phát hiện thiết bị đang có kết nối mạng hoặc không thể xác minh trạng thái ngoại tuyến an toàn. Mọi thao tác xem seed phrase và ký giao dịch đã bị chặn.',
              'Network connectivity was detected or offline safety could not be verified. Seed viewing and transaction signing are blocked.'
            )}
          </Text>

          {/* Chi tiết kỹ thuật từ NetworkGuardSnapshot */}
          <View style={styles.detailBox}>
            <Text style={styles.detailTitle}>
              {tr(lang, 'Trạng thái ghi nhận:', 'Detected Status:')}
            </Text>
            <Text style={styles.detailText}>
              • {tr(lang, 'Loại kết nối:', 'Connection type:')}{' '}
              {snapshot?.connectionType ?? tr(lang, 'không xác định', 'unknown')}
            </Text>
            <Text style={styles.detailText}>
              • isConnected: {String(snapshot?.isConnected ?? 'null')}
            </Text>
            <Text style={styles.detailText}>
              • isInternetReachable:{' '}
              {String(snapshot?.isInternetReachable ?? 'null')}
            </Text>
            {snapshot?.checkedAtIso ? (
              <Text style={styles.detailText}>
                • {tr(lang, 'Thời điểm kiểm tra:', 'Checked at:')} {snapshot.checkedAtIso}
              </Text>
            ) : null}
            {snapshot?.reason ? (
              <Text style={styles.reasonText}>{snapshot.reason}</Text>
            ) : null}
          </View>

          {/* Hướng dẫn khôi phục trạng thái ngoại tuyến */}
          <View style={styles.checklistBox}>
            <Text style={styles.checklistTitle}>
              {tr(lang, 'Các bước để mở khóa Ví Lạnh:', 'Steps to Unlock Cold Wallet:')}
            </Text>
            <Text style={styles.checklistItem}>
              {tr(lang, '1. Bật Chế độ máy bay (Airplane Mode).', '1. Enable Airplane Mode.')}
            </Text>
            <Text style={styles.checklistItem}>
              {tr(lang, '2. Tắt hoàn toàn Wi-Fi, Bluetooth và dữ liệu di động.', '2. Turn off Wi-Fi, Bluetooth, and Mobile Data.')}
            </Text>
            <Text style={styles.checklistItem}>
              {tr(lang, '3. Rút cáp mạng / không kết nối chia sẻ mạng qua USB.', '3. Disconnect any Ethernet or USB tethering.')}
            </Text>
            <Text style={styles.checklistItem}>
              {tr(lang, '4. Bấm nút kiểm tra lại bên dưới sau khi đã ngắt mạng.', '4. Tap Recheck below once offline.')}
            </Text>
          </View>

          <TouchableOpacity
            style={[styles.recheckBtn, isChecking && styles.recheckBtnDisabled]}
            onPress={handleRecheck}
            disabled={isChecking}
          >
            {isChecking ? (
              <ActivityIndicator color="#ffffff" size="small" />
            ) : (
              <Text style={styles.recheckBtnText}>
                {tr(lang, 'Kiểm Tra Lại Trạng Thái Ngắt Mạng', 'Recheck Offline Status')}
              </Text>
            )}
          </TouchableOpacity>
        </View>
      </View>
    </Modal>
  );
};

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#020617',
    justifyContent: 'center',
    alignItems: 'center',
    padding: 20,
  },
  alertCard: {
    width: '100%',
    maxWidth: 460,
    backgroundColor: '#1e293b',
    borderRadius: 16,
    padding: 20,
    gap: 14,
    borderWidth: 2,
    borderColor: '#dc2626',
  },
  badge: {
    alignSelf: 'flex-start',
    backgroundColor: '#7f1d1d',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#ef4444',
  },
  badgeText: {
    color: '#fecaca',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 0.5,
  },
  title: {
    fontSize: 20,
    fontWeight: '800',
    color: '#f8fafc',
  },
  description: {
    fontSize: 13,
    color: '#cbd5e1',
    lineHeight: 19,
  },
  detailBox: {
    backgroundColor: '#0f172a',
    borderRadius: 10,
    padding: 12,
    gap: 4,
    borderWidth: 1,
    borderColor: '#334155',
  },
  detailTitle: {
    fontSize: 12,
    fontWeight: '700',
    color: '#f87171',
    marginBottom: 2,
  },
  detailText: {
    fontSize: 12,
    color: '#e2e8f0',
  },
  reasonText: {
    fontSize: 11,
    color: '#fca5a5',
    marginTop: 4,
  },
  checklistBox: {
    backgroundColor: '#0f172a',
    borderRadius: 10,
    padding: 12,
    gap: 5,
    borderWidth: 1,
    borderColor: '#334155',
  },
  checklistTitle: {
    fontSize: 12,
    fontWeight: '700',
    color: '#38bdf8',
    marginBottom: 2,
  },
  checklistItem: {
    fontSize: 12,
    color: '#cbd5e1',
  },
  recheckBtn: {
    backgroundColor: '#dc2626',
    paddingVertical: 13,
    paddingHorizontal: 16,
    borderRadius: 10,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 4,
  },
  recheckBtnDisabled: {
    opacity: 0.6,
  },
  recheckBtnText: {
    color: '#ffffff',
    fontSize: 14,
    fontWeight: '700',
  },
});