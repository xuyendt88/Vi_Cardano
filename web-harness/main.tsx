import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import { CardanoNetwork } from '../src/core/address';
import { ColdApp } from '../src/ColdApp';
import { HotApp } from '../src/HotApp';

const AppHarness: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'BOTH' | 'HOT' | 'COLD'>('BOTH');
  const [network, setNetwork] = useState<CardanoNetwork>('testnet');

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
          <strong style={{ marginRight: 4 }}>Vi_Cardano UI Harness (v0.2.0)</strong>
          <button type="button" onClick={() => setActiveTab('BOTH')} style={btnStyle(activeTab === 'BOTH')}>
            Xem cả 2 ví
          </button>
          <button type="button" onClick={() => setActiveTab('HOT')} style={btnStyle(activeTab === 'HOT', '#b45309')}>
            Ví Nóng (HotApp)
          </button>
          <button type="button" onClick={() => setActiveTab('COLD')} style={btnStyle(activeTab === 'COLD', '#1d4ed8')}>
            Ví Lạnh (ColdApp)
          </button>
        </div>

        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <span style={{ fontSize: 12, color: '#94a3b8' }}>Mạng:</span>
          <button type="button" onClick={() => setNetwork('mainnet')} style={btnStyle(network === 'mainnet', '#0f766e')}>
            Mainnet
          </button>
          <button type="button" onClick={() => setNetwork('testnet')} style={btnStyle(network === 'testnet', '#0f766e')}>
            Testnet (Preprod)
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
        Lưu ý: Web Harness dùng stub giả lập cho CSL & NetInfo để xem giao diện và kiểm thử UI — tuyệt đối không nhập seed phrase thật lên trình duyệt.
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: activeTab === 'BOTH' ? 'repeat(auto-fit, minmax(420px, 1fr))' : '1fr',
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
