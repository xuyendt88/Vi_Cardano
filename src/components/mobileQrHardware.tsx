import React, { useEffect, useState } from 'react';
import { Text, TouchableOpacity, View } from 'react-native';

/**
 * 1) GẮN VÀO `QR_MATRIX_RENDERER` TRONG `src/App.tsx`:
 * Khi đã cài `react-native-qrcode-svg` và `react-native-svg`, thay phần fallback
 * bằng `<QRCode value={payload} size={size} backgroundColor="#ffffff" color="#0f172a" />`.
 */
export function createMobileQrMatrixRenderer(
  QRCodeComponent?: React.ComponentType<{
    value: string;
    size?: number;
    backgroundColor?: string;
    color?: string;
  }>
) {
  return function MobileQrMatrixRenderer(payload: string, size = 220): React.ReactNode {
    if (!QRCodeComponent) {
      return (
        <View style={{ padding: 12 }}>
          <Text selectable style={{ fontSize: 11 }}>
            {payload}
          </Text>
        </View>
      );
    }
    return (
      <QRCodeComponent
        value={payload}
        size={size}
        backgroundColor="#ffffff"
        color="#0f172a"
      />
    );
  };
}

/**
 * 2) GẮN VÀO PROP `renderCameraView` CỦA `<QRScanner ... />`:
 * Nhận `(onScan, paused)` từ `QRScanner.tsx` và gọi `onScan(barcode.rawValue)`
 * khi camera đọc được chuỗi QR (tránh bắn trùng khi `paused === true`).
 */
export interface MobileCameraViewProps {
  onScan: (payload: string) => void;
  paused: boolean;
}

export function createMobileCameraRenderer(options?: {
  requestPermission?: () => Promise<{ granted: boolean }>;
  CameraViewComponent?: React.ComponentType<{
    style?: unknown;
    facing?: 'back' | 'front';
    barcodeScannerSettings?: { barcodeTypes: string[] };
    onBarcodeScanned?: (event: { data?: string; rawValue?: string }) => void;
  }>;
}) {
  return function renderMobileCameraView({
    onScan,
    paused,
  }: MobileCameraViewProps): React.ReactNode {
    const [hasPermission, setHasPermission] = useState<boolean | null>(
      options?.requestPermission ? null : true
    );
    const [lockedInSession, setLockedInSession] = useState(false);

    useEffect(() => {
      if (!paused) {
        setLockedInSession(false);
      }
    }, [paused]);

    useEffect(() => {
      let active = true;
      if (!options?.requestPermission) return;
      options.requestPermission().then((res) => {
        if (active) setHasPermission(Boolean(res?.granted));
      });
      return () => {
        active = false;
      };
    }, []);

    if (hasPermission === false) {
      return (
        <View style={{ padding: 16 }}>
          <Text>Chưa cấp quyền Camera. Hãy bật quyền Camera trong Cài đặt thiết bị.</Text>
        </View>
      );
    }

    if (!options?.CameraViewComponent) {
      return (
        <View style={{ padding: 16 }}>
          <Text>
            Đang dùng chế độ nhập/dán thủ công trên máy tính. Khi chạy trên thiết bị thật,
            truyền `CameraView` từ `expo-camera` vào `createMobileCameraRenderer`.
          </Text>
        </View>
      );
    }

    const CameraView = options.CameraViewComponent;
    return (
      <View style={{ width: '100%', minHeight: 240, overflow: 'hidden', borderRadius: 12 }}>
        <CameraView
          style={{ width: '100%', height: 240 }}
          facing="back"
          barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
          onBarcodeScanned={(event) => {
            if (paused || lockedInSession) return;
            const value = (event?.rawValue ?? event?.data ?? '').trim();
            if (!value) return;
            setLockedInSession(true);
            onScan(value);
          }}
        />
        {paused && (
          <TouchableOpacity
            onPress={() => setLockedInSession(false)}
            style={{ padding: 8, alignItems: 'center' }}
          >
            <Text>Đã bắt mã — bấm để quét lại</Text>
          </TouchableOpacity>
        )}
      </View>
    );
  };
}