import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import { CardanoNetwork } from '../src/core/address';
import { ColdApp } from '../src/ColdApp';
import { HotApp } from '../src/HotApp';
import { tr, useWalletLanguage } from '../src/i18n/walletI18n';

type HarnessViewMode = 'BOTH' | 'HOT' | 'COLD';

function resolveInitialMode(): { mode: HarnessViewMode; standalone: boolean } {
  const g = globalThis as {
    __VI_CARDANO_HARNESS_MODE__?: string;
    location?: { search?: string };
  };
  const winMode = String(g.__VI_CARDANO_HARNESS_MODE__ || '').toUpperCase();
  if (winMode === 'HOT' || winMode === 'COLD') {
    return { mode: winMode, standalone: true };
  }
  try {
    const qMode = new URLSearchParams(g.location?.search || '').get('mode')?.toUpperCase();
    if (qMode === 'HOT' || qMode === 'COLD' || qMode === 'BOTH') {
      return { mode: qMode, standalone: false };
    }
  } catch {
    // ignore URL parsing issues
  }
  return { mode: 'BOTH', standalone: false };
}

const AppHarness: React.FC = () => {
  const initial = resolveInitialMode();
  const [activeTab, setActiveTab] = useState<HarnessViewMode>(initial.mode);
  const [network, setNetwork] = useState<CardanoNetwork>('testnet');
  const [lang, setLang] = useWalletLanguage();

  const btnStyle = (active: boolean, activeBg = '#0369a1'): React.CSSProperties => ({
    padding: '6px 12px',
    cursor: 'pointer',
    borderRadius: 6,
    border: '1px solid #334155',
    background: active ? activeBg : '#1e293b',
    color: '#f8fafc',
    fontWeight: 600,
    fontSize: 12,
  });

  const linkStyle: React.CSSProperties = {
    padding: '5px 10px',
    borderRadius: 6,
    border: '1px solid #334155',
    background: '#0f172a',
    color: '#7dd3fc',
    fontSize: 11,
    fontWeight: 600,
    textDecoration: 'none',
  };

  return (
    <div style={{ minHeight: '100vh', background: '#020617', color: '#f8fafc', fontFamily: 'system-ui, sans-serif' }}>
      <div
        style={{
          display: 'flex',
          gap: 8,
          padding: '10px 16px',
          background: '#0f172a',
          borderBottom: '1px solid #1e293b',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <strong style={{ marginRight: 4 }}>
            {initial.standalone
              ? activeTab === 'COLD'
                ? tr(lang, 'Vi_Cardano — Ví Lạnh Độc Lập (Mô phỏng)', 'Vi_Cardano — Cold Wallet Standalone (Simulator)')
                : tr(lang, 'Vi_Cardano — Ví Nóng Watch-Only (Mô phỏng)', 'Vi_Cardano — Hot Watch-Only Standalone (Simulator)')
              : 'Vi_Cardano UI Harness (v0.4.0)'}
          </strong>

          {!initial.standalone ? (
            <>
              <button type="button" onClick={() => setActiveTab('BOTH')} style={btnStyle(activeTab === 'BOTH')}>
                {tr(lang, 'Xem cả 2 ví', 'Dual View')}
              </button>
              <button type="button" onClick={() => setActiveTab('HOT')} style={btnStyle(activeTab === 'HOT', '#b45309')}>
                {tr(lang, 'Ví Nóng (HotApp)', 'Hot Wallet (HotApp)')}
              </button>
              <button type="button" onClick={() => setActiveTab('COLD')} style={btnStyle(activeTab === 'COLD', '#1d4ed8')}>
                {tr(lang, 'Ví Lạnh (ColdApp)', 'Cold Wallet (ColdApp)')}
              </button>
              <a href="./hot.html" style={linkStyle}>
                {tr(lang, 'Trang Hot riêng ↗', 'Separate Hot ↗')}
              </a>
              <a href="./cold.html" style={linkStyle}>
                {tr(lang, 'Trang Cold riêng ↗', 'Separate Cold ↗')}
              </a>
            </>
          ) : (
            <>
              <a href={activeTab === 'COLD' ? './hot.html' : './cold.html'} style={linkStyle}>
                {activeTab === 'COLD'
                  ? tr(lang, 'Mở trang Ví Nóng riêng ↗', 'Open Hot Wallet Page ↗')
                  : tr(lang, 'Mở trang Ví Lạnh riêng ↗', 'Open Cold Wallet Page ↗')}
              </a>
              <a href="./index.html" style={linkStyle}>
                {tr(lang, 'Mở màn hình gộp 2 ví', 'Open Dual Harness')}
              </a>
            </>
          )}
        </div>

        <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, color: '#94a3b8' }}>
            {tr(lang, 'Mạng:', 'Network:')}
          </span>
          <button type="button" onClick={() => setNetwork('mainnet')} style={btnStyle(network === 'mainnet', '#0f766e')}>
            Mainnet
          </button>
          <button type="button" onClick={() => setNetwork('testnet')} style={btnStyle(network === 'testnet', '#0f766e')}>
            Testnet (Preprod)
          </button>

          <span style={{ fontSize: 12, color: '#94a3b8', marginLeft: 4 }}>|</span>
          <button
            type="button"
            onClick={() => setLang('vi')}
            style={btnStyle(lang === 'vi', '#4338ca')}
          >
            VI
          </button>
          <button
            type="button"
            onClick={() => setLang('en')}
            style={btnStyle(lang === 'en', '#4338ca')}
          >
            EN
          </button>
        </div>
      </div>

      <div
        style={{
          padding: '6px 16px',
          background: '#451a03',
          color: '#fde68a',
          fontSize: 11,
          borderBottom: '1px solid #92400e',
        }}
      >
        {tr(
          lang,
          'Lưu ý: Web Harness dùng stub giả lập cho CSL & NetInfo để xem giao diện và kiểm thử UI — tuyệt đối không nhập seed phrase thật lên trình duyệt.',
          'Notice: Web Harness uses browser stubs for CSL & NetInfo for UI inspection/testing only — NEVER enter a real mainnet seed phrase in a browser.'
        )}
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: activeTab === 'BOTH' ? 'repeat(auto-fit, minmax(420px, 1fr))' : 'minmax(320px, 680px)',
          justifyContent: activeTab === 'BOTH' ? 'stretch' : 'center',
          gap: 12,
          padding: 12,
          alignItems: 'start',
        }}
      >
        {(activeTab === 'BOTH' || activeTab === 'HOT') && (
          <div style={{ border: '1px solid #334155', borderRadius: 12, overflow: 'hidden' }}>
            <HotApp network={network} onChangeNetwork={setNetwork} />
          </div>
        )}

        {(activeTab === 'BOTH' || activeTab === 'COLD') && (
          <div style={{ border: '1px solid #334155', borderRadius: 12, overflow: 'hidden' }}>
            <ColdApp network={network} onChangeNetwork={setNetwork} />
          </div>
        )}
      </div>
    </div>
  );
};

const rootEl = document.getElementById('root');
if (rootEl) {
  rootEl.dataset.mounted = '1';
  createRoot(rootEl).render(<AppHarness />);
}
