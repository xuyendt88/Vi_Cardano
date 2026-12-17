import React, { useEffect, useMemo, useState } from 'react';
import { splitQrPayloadIntoFrames } from '../../src/security/multiPartQr.ts';
import { encodeQrMatrix } from './qrMatrix.ts';
import { tr, useWalletLanguage } from '../../src/i18n/walletI18n';

export const ExtensionQrView: React.FC<{
  payload: string;
  label?: string;
  size?: number;
}> = ({ payload, label, size = 216 }) => {
  const [lang] = useWalletLanguage();
  const [frameIdx, setFrameIdx] = useState(0);
  const [paused, setPaused] = useState(false);
  const resolvedLabel = label ?? tr(lang, 'Mã QR 1', 'QR 1');

  const frames = useMemo(() => {
    const trimmed = payload.trim();
    if (!trimmed) return [];
    try {
      return splitQrPayloadIntoFrames(trimmed);
    } catch {
      return [trimmed];
    }
  }, [payload]);

  useEffect(() => {
    setFrameIdx(0);
    setPaused(false);
  }, [payload]);

  useEffect(() => {
    if (frames.length <= 1 || paused) return;
    const t = setInterval(() => {
      setFrameIdx((prev) => (prev + 1) % frames.length);
    }, 800);
    return () => clearInterval(t);
  }, [frames.length, paused]);

  const activeText = frames[frameIdx % Math.max(frames.length, 1)] ?? '';

  const svgData = useMemo(() => {
    if (!activeText) return null;
    try {
      const mat = encodeQrMatrix(activeText);
      const n = mat.length;
      const quiet = 4;
      const total = n + quiet * 2;
      let path = '';
      for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
          if (mat[r][c]) {
            path += `M${c + quiet},${r + quiet}h1v1h-1z`;
          }
        }
      }
      return { total, path };
    } catch (err) {
      return { error: err instanceof Error ? err.message : 'QR_ENCODE_ERROR' };
    }
  }, [activeText]);

  if (!payload.trim()) return null;

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        gap: 6,
        background: '#020617',
        border: '1px solid #334155',
        borderRadius: 8,
        padding: 10,
      }}
    >
      <div style={{ fontSize: 11, fontWeight: 700, color: '#7dd3fc' }}>{resolvedLabel}</div>

      {svgData && 'path' in svgData ? (
        <div
          style={{
            background: '#ffffff',
            padding: 8,
            borderRadius: 8,
            display: 'inline-flex',
          }}
        >
          <svg
            width={size}
            height={size}
            viewBox={`0 0 ${svgData.total} ${svgData.total}`}
            shapeRendering="crispEdges"
          >
            <rect width={svgData.total} height={svgData.total} fill="#ffffff" />
            <path d={svgData.path} fill="#020617" />
          </svg>
        </div>
      ) : (
        <div style={{ fontSize: 11, color: '#fca5a5' }}>
          {(svgData as { error?: string } | null)?.error ??
            tr(lang, 'Không tạo được mã QR', 'Failed to encode QR')}
        </div>
      )}

      {frames.length > 1 && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 10 }}>
          <span style={{ color: '#38bdf8', fontWeight: 700 }}>
            Animated QR: {(frameIdx % frames.length) + 1}/{frames.length}
          </span>
          <button
            type="button"
            onClick={() =>
              setFrameIdx((p) => (p - 1 + frames.length) % frames.length)
            }
            style={miniBtnStyle}
          >
            {tr(lang, 'Trước', 'Prev')}
          </button>
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            style={miniBtnStyle}
          >
            {paused ? tr(lang, 'Chạy', 'Play') : tr(lang, 'Dừng', 'Pause')}
          </button>
          <button
            type="button"
            onClick={() => setFrameIdx((p) => (p + 1) % frames.length)}
            style={miniBtnStyle}
          >
            {tr(lang, 'Sau', 'Next')}
          </button>
        </div>
      )}

      <div style={{ fontSize: 10, color: '#94a3b8' }}>
        {tr(lang, 'Độ dài:', 'Length:')} {payload.length} {tr(lang, 'ký tự', 'chars')}
        {frames.length > 1 ? ` (${frames.length} ${tr(lang, 'khung', 'frames')})` : ''}
      </div>
    </div>
  );
};

const miniBtnStyle: React.CSSProperties = {
  background: '#1e293b',
  color: '#e2e8f0',
  border: '1px solid #475569',
  borderRadius: 4,
  padding: '2px 6px',
  fontSize: 10,
  cursor: 'pointer',
};
