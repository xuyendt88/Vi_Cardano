import React, { useEffect, useMemo, useState } from 'react';
import {
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { splitQrPayloadIntoFrames } from '../security/multiPartQr';
import { tr, useWalletLanguage } from '../i18n/walletI18n';

export interface QrMatrixRenderProps {
  value: string;
  size: number;
}

interface QRDisplayProps {
  value: string;
  label?: string;
  size?: number;
  /**
   * Tuỳ chọn gắn component vẽ mã QR thật (ví dụ QRCode từ react-native-qrcode-svg).
   */
  renderQrMatrix?: (props: QrMatrixRenderProps) => React.ReactNode;
}

interface ParsedQrBadge {
  kind?: string;
  network?: string;
  hashPreview?: string;
}

// Ngưỡng cảnh báo độ dài chuỗi cho một mã QR đơn lẻ dễ quét quang học
const RECOMMENDED_MAX_QR_CHARS = 2200;

function extractQrBadge(trimmedValue: string): ParsedQrBadge | null {
  if (!trimmedValue.startsWith('{')) return null;
  try {
    const obj = JSON.parse(trimmedValue) as Record<string, unknown>;
    const kind = typeof obj.kind === 'string' ? obj.kind : undefined;
    const network = typeof obj.network === 'string' ? obj.network : undefined;
    const rawHash =
      typeof obj.txHashHex === 'string'
        ? obj.txHashHex
        : typeof obj.txBodyHashHex === 'string'
        ? obj.txBodyHashHex
        : undefined;
    const hashPreview = rawHash
      ? `${rawHash.slice(0, 10)}...${rawHash.slice(-8)}`
      : undefined;

    if (!kind && !network && !hashPreview) return null;
    return { kind, network, hashPreview };
  } catch {
    return null;
  }
}

export const QRDisplay: React.FC<QRDisplayProps> = ({
  value,
  label,
  size = 240,
  renderQrMatrix,
}) => {
  const [lang] = useWalletLanguage();
  const [showRawPayload, setShowRawPayload] = useState<boolean>(false);
  const [frameIndex, setFrameIndex] = useState<number>(0);
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const resolvedLabel = label ?? tr(lang, 'Mã QR Trao Đổi Dữ Liệu', 'QR Data Exchange Payload');

  const trimmed = value.trim();
  const charCount = trimmed.length;
  const isTooDense = charCount > RECOMMENDED_MAX_QR_CHARS;

  const frames = useMemo(() => {
    if (!trimmed) return [];
    try {
      return splitQrPayloadIntoFrames(trimmed);
    } catch {
      return [trimmed];
    }
  }, [trimmed]);

  const isAnimated = frames.length > 1;
  const safeFrameIndex = frames.length > 0 ? frameIndex % frames.length : 0;
  const activeQrValue = frames[safeFrameIndex] ?? trimmed;

  useEffect(() => {
    setFrameIndex(0);
    setIsPaused(false);
  }, [trimmed]);

  useEffect(() => {
    if (!isAnimated || isPaused) return;
    const timer = setInterval(() => {
      setFrameIndex((prev) => (prev + 1) % frames.length);
    }, 750);
    return () => clearInterval(timer);
  }, [isAnimated, isPaused, frames.length]);

  const badge = useMemo(() => extractQrBadge(trimmed), [trimmed]);

  const previewText = useMemo(() => {
    if (!trimmed) return '';
    if (showRawPayload || trimmed.length <= 180) return trimmed;
    return `${trimmed.slice(0, 90)}...${trimmed.slice(-70)}`;
  }, [trimmed, showRawPayload]);

  if (!trimmed) {
    return (
      <View style={styles.emptyBox}>
        <Text style={styles.emptyText}>
          {tr(lang, 'Chưa có dữ liệu để tạo mã QR.', 'No payload available to encode QR.')}
        </Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <Text style={styles.label}>{resolvedLabel}</Text>

      {badge && (
        <View style={styles.badgeRow}>
          {badge.kind && <Text style={styles.badgeText}>{badge.kind}</Text>}
          {badge.network && (
            <Text style={styles.badgeText}>{badge.network.toUpperCase()}</Text>
          )}
          {badge.hashPreview && (
            <Text style={styles.badgeMuted}>Hash: {badge.hashPreview}</Text>
          )}
        </View>
      )}

      <View style={[styles.qrWrapper, { width: size + 28, height: size + 28 }]}>
        {renderQrMatrix ? (
          renderQrMatrix({ value: activeQrValue, size })
        ) : (
          <View style={[styles.placeholderBox, { width: size, height: size }]}>
            <Text style={styles.placeholderTitle}>
              {isAnimated
                ? `ANIMATED QR (${safeFrameIndex + 1}/${frames.length})`
                : 'QR PAYLOAD READY'}
            </Text>
            <Text style={styles.placeholderMeta}>
              {activeQrValue.length} {tr(lang, 'ký tự', 'chars')}
            </Text>
            <Text style={styles.placeholderHint}>
              {tr(
                lang,
                'Gắn component QR thật qua renderQrMatrix để hiển thị ma trận QR',
                'Attach a native QR renderer via renderQrMatrix to display the QR matrix'
              )}
            </Text>
          </View>
        )}
      </View>

      {isAnimated && (
        <View style={styles.animBar}>
          <Text style={styles.animText}>
            Animated QR: {tr(lang, 'Khung', 'Frame')} {safeFrameIndex + 1}/{frames.length}
          </Text>
          <View style={styles.animBtns}>
            <TouchableOpacity
              style={styles.toggleBtn}
              onPress={() =>
                setFrameIndex((prev) => (prev - 1 + frames.length) % frames.length)
              }
            >
              <Text style={styles.toggleText}>{tr(lang, 'Trước', 'Prev')}</Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.toggleBtn}
              onPress={() => setIsPaused((p) => !p)}
            >
              <Text style={styles.toggleText}>
                {isPaused ? tr(lang, 'Chạy tiếp', 'Resume') : tr(lang, 'Tạm dừng', 'Pause')}
              </Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={styles.toggleBtn}
              onPress={() => setFrameIndex((prev) => (prev + 1) % frames.length)}
            >
              <Text style={styles.toggleText}>{tr(lang, 'Sau', 'Next')}</Text>
            </TouchableOpacity>
          </View>
        </View>
      )}

      <Text style={styles.metaText}>
        {tr(lang, 'Độ dài payload gốc:', 'Raw payload length:')} {charCount}{' '}
        {tr(lang, 'ký tự', 'chars')}
      </Text>

      {isTooDense && !isAnimated && (
        <Text style={styles.warnText}>
          {tr(
            lang,
            `Cảnh báo: Payload dài (${charCount} ký tự), mã QR có thể dày — hãy tăng độ sáng màn hình và đưa camera lại gần.`,
            `Warning: Large payload (${charCount} chars) may produce a dense QR — increase screen brightness and move camera closer.`
          )}
        </Text>
      )}

      <TouchableOpacity
        style={styles.toggleBtn}
        onPress={() => setShowRawPayload((prev) => !prev)}
      >
        <Text style={styles.toggleText}>
          {showRawPayload
            ? tr(lang, 'Thu gọn chuỗi payload', 'Hide raw payload')
            : tr(lang, 'Xem toàn bộ chuỗi payload', 'Show full raw payload')}
        </Text>
      </TouchableOpacity>

      <Text style={styles.payloadText} selectable>
        {previewText}
      </Text>
    </View>
  );
};

const styles = StyleSheet.create({
  emptyBox: {
    width: '100%',
    padding: 16,
    borderRadius: 10,
    backgroundColor: '#0f172a',
    borderWidth: 1,
    borderColor: '#334155',
    alignItems: 'center',
  },
  emptyText: {
    fontSize: 12,
    color: '#94a3b8',
  },
  container: {
    alignItems: 'center',
    backgroundColor: '#0f172a',
    borderRadius: 10,
    padding: 12,
    gap: 8,
    borderWidth: 1,
    borderColor: '#334155',
    width: '100%',
  },
  label: { fontSize: 13, fontWeight: '700', color: '#e2e8f0' },
  badgeRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'center',
    gap: 6,
  },
  badgeText: {
    fontSize: 10,
    fontWeight: '700',
    color: '#7dd3fc',
    backgroundColor: '#1e293b',
    paddingHorizontal: 8,
    paddingVertical: 3,
    borderRadius: 999,
    borderWidth: 1,
    borderColor: '#0369a1',
  },
  badgeMuted: {
    fontSize: 10,
    color: '#cbd5e1',
    backgroundColor: '#1e293b',
    paddingHorizontal: 8,
    paddingVertical: 3,
    borderRadius: 999,
    borderWidth: 1,
    borderColor: '#334155',
  },
  qrWrapper: {
    backgroundColor: '#ffffff',
    borderRadius: 10,
    alignItems: 'center',
    justifyContent: 'center',
    padding: 14,
  },
  placeholderBox: {
    borderWidth: 2,
    borderStyle: 'dashed',
    borderColor: '#0284c7',
    borderRadius: 8,
    alignItems: 'center',
    justifyContent: 'center',
    padding: 12,
    gap: 6,
    backgroundColor: '#f8fafc',
  },
  placeholderTitle: { fontSize: 13, fontWeight: '800', color: '#0369a1' },
  placeholderMeta: { fontSize: 12, fontWeight: '600', color: '#0f172a' },
  placeholderHint: { fontSize: 11, color: '#475569', textAlign: 'center' },
  animBar: { alignItems: 'center', gap: 6 },
  animText: { fontSize: 11, fontWeight: '700', color: '#7dd3fc' },
  animBtns: { flexDirection: 'row', gap: 6 },
  metaText: { fontSize: 11, color: '#94a3b8' },
  warnText: { fontSize: 11, color: '#fbbf24', textAlign: 'center' },
  toggleBtn: {
    backgroundColor: '#1e293b',
    paddingVertical: 6,
    paddingHorizontal: 10,
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#475569',
  },
  toggleText: { fontSize: 11, color: '#bae6fd', fontWeight: '600' },
  payloadText: { fontSize: 10, color: '#cbd5e1', textAlign: 'center' },
});