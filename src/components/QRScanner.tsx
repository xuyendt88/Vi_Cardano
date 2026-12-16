import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Modal,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { CardanoNetwork } from '../core/address';
import { QrPayloadKind, validateScannedQrData } from '../security/qrValidator';
import {
  MultiPartQrAssembler,
  isMultiPartQrFrame,
} from '../security/multiPartQr';

export interface CameraScannerRenderProps {
  isScanning: boolean;
  onBarcodeDetected: (rawValue: string) => void;
}

interface QRScannerProps {
  visible: boolean;
  title?: string;
  expectedKind?: QrPayloadKind;
  expectedNetwork?: CardanoNetwork;
  /**
   * Bật/tắt xác thực qua qrValidator ngay trong QRScanner (mặc định: true).
   */
  validateBeforeEmit?: boolean;
  /**
   * Thời gian nghỉ (ms) giữa các lần báo lỗi khi camera gặp QR không hợp lệ (mặc định: 1200ms).
   */
  invalidCooldownMs?: number;
  /**
   * Tùy chọn gắn view camera thực tế (ví dụ VisionCamera / CameraView) từ ứng dụng.
   */
  renderCameraView?: (props: CameraScannerRenderProps) => React.ReactNode;
  onScanSuccess: (rawQrValue: string) => void;
  onClose: () => void;
}

export const QRScanner: React.FC<QRScannerProps> = ({
  visible,
  title = 'Quét Mã QR Trao Đổi Dữ Liệu',
  expectedKind,
  expectedNetwork,
  validateBeforeEmit = true,
  invalidCooldownMs = 1200,
  renderCameraView,
  onScanSuccess,
  onClose,
}) => {
  const [scannedOnce, setScannedOnce] = useState<boolean>(false);
  const [manualMode, setManualMode] = useState<boolean>(!renderCameraView);
  const [statusMessage, setStatusMessage] = useState<string>(
    'Đưa mã QR vào khung quét...'
  );
  const [manualValue, setManualValue] = useState<string>('');

  const lockRef = useRef<boolean>(false);
  const assemblerRef = useRef<MultiPartQrAssembler>(new MultiPartQrAssembler());
  const lastRejectRef = useRef<{ value: string; timestamp: number }>({
    value: '',
    timestamp: 0,
  });

  useEffect(() => {
    if (visible) {
      lockRef.current = false;
      assemblerRef.current.reset();
      lastRejectRef.current = { value: '', timestamp: 0 };
      setScannedOnce(false);
      setManualMode(!renderCameraView);
      setStatusMessage('Đưa mã QR vào khung quét...');
    } else {
      lockRef.current = true;
      assemblerRef.current.reset();
    }
  }, [visible, renderCameraView]);

  const handleDetected = useCallback(
    (rawValue: string) => {
      if (!visible || lockRef.current) return;

      const trimmed = rawValue.trim();
      if (!trimmed) {
        setStatusMessage('Dữ liệu quét được rỗng, vui lòng thử lại.');
        return;
      }

      let finalPayload = trimmed;
      if (isMultiPartQrFrame(trimmed)) {
        const assembled = assemblerRef.current.addFrame(trimmed);
        if (assembled.status === 'ERROR') {
          setStatusMessage(assembled.error ?? 'Khung Animated QR không hợp lệ.');
          return;
        }
        if (assembled.status === 'INCOMPLETE') {
          setStatusMessage(
            `Đã quét ${assembled.receivedCount}/${assembled.totalParts} khung Animated QR...`
          );
          return;
        }
        finalPayload = assembled.completePayload ?? '';
      }

      if (validateBeforeEmit) {
        const check = validateScannedQrData(finalPayload, {
          expectedKind,
          expectedNetwork,
        });
        if (!check.valid) {
          const now = Date.now();
          const isSameSpam =
            lastRejectRef.current.value === finalPayload &&
            now - lastRejectRef.current.timestamp < invalidCooldownMs;
          if (!isSameSpam) {
            lastRejectRef.current = { value: finalPayload, timestamp: now };
            setStatusMessage(
              `QR không hợp lệ: ${check.reason ?? 'Dữ liệu không đúng định dạng.'}`
            );
          }
          return;
        }
      }

      // Khóa ngay lập tức để chống quét lặp cùng một khung hình/mã QR
      lockRef.current = true;
      setScannedOnce(true);
      setStatusMessage('Đã nhận mã QR hợp lệ.');
      onScanSuccess(finalPayload);
    },
    [
      visible,
      validateBeforeEmit,
      expectedKind,
      expectedNetwork,
      invalidCooldownMs,
      onScanSuccess,
    ]
  );

  const handleResetScan = () => {
    lockRef.current = false;
    assemblerRef.current.reset();
    lastRejectRef.current = { value: '', timestamp: 0 };
    setScannedOnce(false);
    setStatusMessage('Đưa mã QR vào khung quét...');
  };

  const showManualInput = manualMode || !renderCameraView;

  return (
    <Modal
      visible={visible}
      animationType="slide"
      transparent={false}
      onRequestClose={onClose}
    >
      <View style={styles.container}>
        <View style={styles.header}>
          <Text style={styles.title}>{title}</Text>
          <TouchableOpacity style={styles.closeBtn} onPress={onClose}>
            <Text style={styles.btnText}>Đóng</Text>
          </TouchableOpacity>
        </View>

        <View style={styles.subBar}>
          <Text style={styles.hint}>
            {expectedKind ? `Loại kỳ vọng: ${expectedKind}` : 'Mọi loại QR hợp lệ'}
            {expectedNetwork ? ` • Mạng: ${expectedNetwork.toUpperCase()}` : ''}
          </Text>

          {renderCameraView && (
            <TouchableOpacity
              style={styles.modeBtn}
              onPress={() => setManualMode((prev) => !prev)}
            >
              <Text style={styles.modeBtnText}>
                {showManualInput ? 'Dùng Camera' : 'Nhập thủ công (PC)'}
              </Text>
            </TouchableOpacity>
          )}
        </View>

        <View style={styles.cameraFrame}>
          {showManualInput ? (
            <View style={styles.fallbackBox}>
              <Text style={styles.fallbackTitle}>
                Chế độ nhập thủ công (PC / Kiểm thử)
              </Text>
              <Text style={styles.fallbackDesc}>
                Dán chuỗi JSON mã QR (CARDANO_RAW_TX hoặc CARDANO_SIGNED_TX) để kiểm thử luồng nhận dữ liệu:
              </Text>
              <TextInput
                style={styles.input}
                value={manualValue}
                onChangeText={setManualValue}
                multiline
                placeholder='{"kind":"CARDANO_SIGNED_TX",...}'
                placeholderTextColor="#64748b"
              />
              <View style={styles.row}>
                <TouchableOpacity
                  style={[styles.primaryBtn, styles.flex1]}
                  onPress={() => handleDetected(manualValue)}
                >
                  <Text style={styles.btnText}>Xác nhận nội dung QR</Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={styles.clearBtn}
                  onPress={() => {
                    setManualValue('');
                    handleResetScan();
                  }}
                >
                  <Text style={styles.btnText}>Xóa</Text>
                </TouchableOpacity>
              </View>
            </View>
          ) : (
            renderCameraView!({
              isScanning: visible && !scannedOnce,
              onBarcodeDetected: handleDetected,
            })
          )}
        </View>

        <View style={styles.footer}>
          <Text style={styles.statusText}>{statusMessage}</Text>
          {scannedOnce && (
            <TouchableOpacity style={styles.secondaryBtn} onPress={handleResetScan}>
              <Text style={styles.btnText}>Quét lại</Text>
            </TouchableOpacity>
          )}
        </View>
      </View>
    </Modal>
  );
};

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#020617',
    padding: 16,
    justifyContent: 'space-between',
  },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingTop: 12,
  },
  title: { fontSize: 17, fontWeight: '700', color: '#f8fafc', flex: 1, marginRight: 10 },
  subBar: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
    marginTop: 8,
    flexWrap: 'wrap',
  },
  hint: { fontSize: 12, color: '#94a3b8' },
  modeBtn: {
    backgroundColor: '#1e293b',
    borderWidth: 1,
    borderColor: '#0284c7',
    paddingVertical: 5,
    paddingHorizontal: 10,
    borderRadius: 6,
  },
  modeBtnText: { fontSize: 11, color: '#7dd3fc', fontWeight: '600' },
  cameraFrame: {
    flex: 1,
    marginVertical: 14,
    borderRadius: 14,
    overflow: 'hidden',
    borderWidth: 1,
    borderColor: '#334155',
    backgroundColor: '#0f172a',
    justifyContent: 'center',
  },
  fallbackBox: { padding: 16, gap: 12 },
  fallbackTitle: { fontSize: 15, fontWeight: '700', color: '#38bdf8' },
  fallbackDesc: { fontSize: 12, color: '#cbd5e1' },
  input: {
    backgroundColor: '#020617',
    color: '#f8fafc',
    borderWidth: 1,
    borderColor: '#475569',
    borderRadius: 8,
    padding: 10,
    minHeight: 100,
    textAlignVertical: 'top',
    fontSize: 12,
  },
  row: { flexDirection: 'row', gap: 10, alignItems: 'center' },
  flex1: { flex: 1 },
  primaryBtn: {
    backgroundColor: '#0284c7',
    paddingVertical: 11,
    paddingHorizontal: 14,
    borderRadius: 8,
    alignItems: 'center',
  },
  clearBtn: {
    backgroundColor: '#334155',
    paddingVertical: 11,
    paddingHorizontal: 14,
    borderRadius: 8,
    alignItems: 'center',
  },
  secondaryBtn: {
    backgroundColor: '#334155',
    paddingVertical: 10,
    paddingHorizontal: 14,
    borderRadius: 8,
    alignItems: 'center',
  },
  closeBtn: {
    backgroundColor: '#475569',
    paddingVertical: 8,
    paddingHorizontal: 12,
    borderRadius: 8,
  },
  btnText: { color: '#ffffff', fontWeight: '600', fontSize: 13 },
  footer: { gap: 10, paddingBottom: 12 },
  statusText: { fontSize: 13, color: '#e2e8f0' },
});