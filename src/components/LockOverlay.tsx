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
            <Text style={styles.badgeText}>CẢNH BÁO BẢO MẬT AIR-GAPPED</Text>
          </View>

          <Text style={styles.title}>Ví Lạnh Đã Bị Khóa Tạm Thời</Text>
          <Text style={styles.description}>
            Hệ thống phát hiện thiết bị đang có kết nối mạng hoặc không thể xác
            minh trạng thái ngoại tuyến an toàn. Mọi thao tác xem seed phrase và
            ký giao dịch đã bị chặn.
          </Text>

          {/* Chi tiết kỹ thuật từ NetworkGuardSnapshot */}
          <View style={styles.detailBox}>
            <Text style={styles.detailTitle}>Trạng thái ghi nhận:</Text>
            <Text style={styles.detailText}>
              • Loại kết nối: {snapshot?.connectionType ?? 'không xác định'}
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
                • Thời điểm kiểm tra: {snapshot.checkedAtIso}
              </Text>
            ) : null}
            {snapshot?.reason ? (
              <Text style={styles.reasonText}>{snapshot.reason}</Text>
            ) : null}
          </View>

          {/* Hướng dẫn khôi phục trạng thái ngoại tuyến */}
          <View style={styles.checklistBox}>
            <Text style={styles.checklistTitle}>
              Các bước để mở khóa Ví Lạnh:
            </Text>
            <Text style={styles.checklistItem}>
              1. Bật Chế độ máy bay (Airplane Mode).
            </Text>
            <Text style={styles.checklistItem}>
              2. Tắt hoàn toàn Wi-Fi, Bluetooth và dữ liệu di động.
            </Text>
            <Text style={styles.checklistItem}>
              3. Rút cáp mạng / không kết nối chia sẻ mạng qua USB.
            </Text>
            <Text style={styles.checklistItem}>
              4. Bấm nút kiểm tra lại bên dưới sau khi đã ngắt mạng.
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
                Kiểm Tra Lại Trạng Thái Ngắt Mạng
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