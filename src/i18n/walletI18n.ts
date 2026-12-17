import { useSyncExternalStore } from 'react';

export type WalletLanguage = 'vi' | 'en';

const STORAGE_KEY = 'vi_cardano_lang';
const listeners = new Set<() => void>();

function readInitialLanguage(): WalletLanguage {
  try {
    const g = globalThis as { localStorage?: { getItem?: (k: string) => string | null } };
    const saved = g.localStorage?.getItem?.(STORAGE_KEY);
    if (saved === 'en' || saved === 'vi') {
      return saved;
    }
  } catch {
    // Ignore storage access errors in non-browser/restricted runtimes
  }
  return 'vi';
}

let currentLanguage: WalletLanguage = readInitialLanguage();

export function getWalletLanguage(): WalletLanguage {
  return currentLanguage;
}

export function setWalletLanguage(next: WalletLanguage): void {
  if (next !== 'vi' && next !== 'en') return;
  if (currentLanguage === next) return;
  currentLanguage = next;
  try {
    const g = globalThis as {
      localStorage?: { setItem?: (k: string, v: string) => void };
    };
    g.localStorage?.setItem?.(STORAGE_KEY, next);
  } catch {
    // Ignore storage write errors
  }
  for (const listener of listeners) {
    listener();
  }
}

export function toggleWalletLanguage(): WalletLanguage {
  const next: WalletLanguage = currentLanguage === 'vi' ? 'en' : 'vi';
  setWalletLanguage(next);
  return next;
}

function subscribeLanguage(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useWalletLanguage(): [WalletLanguage, (next: WalletLanguage) => void] {
  const lang = useSyncExternalStore(
    subscribeLanguage,
    getWalletLanguage,
    getWalletLanguage
  );
  return [lang, setWalletLanguage];
}

/**
 * Chọn chuỗi hiển thị theo ngôn ngữ hiện tại (mặc định Tiếng Việt, hỗ trợ song ngữ English).
 */
export function tr(lang: WalletLanguage, vi: string, en: string): string {
  return lang === 'en' ? en : vi;
}

const EXACT_AND_FRAGMENT_EN_MAP: Array<[string, string]> = [
  ['MV3 Service Worker sẵn sàng', 'MV3 Service Worker Ready'],
  ['MV3 OK • WATCH_ONLY • hasPrivateKeys=false', 'MV3 OK • WATCH_ONLY • hasPrivateKeys=false'],
  ['MV3 chưa sẵn sàng', 'MV3 not ready'],
  [
    'Origin chưa được cấp quyền CIP-30. Hãy gọi enable() trước.',
    'Origin is not authorized for CIP-30. Call enable() first.',
  ],
  [
    'Đang có một yêu cầu dApp khác chờ xử lý trong Vi_Cardano.',
    'Another dApp request is awaiting approval in Vi_Cardano.',
  ],
  ['Người dùng đã từ chối yêu cầu dApp.', 'User rejected the dApp request.'],
  [
    'Hồ sơ đang khóa PIN. Vui lòng nhập mã PIN để mở khóa chỉnh sửa.',
    'Profile is locked by PIN. Please enter your PIN to unlock editing.',
  ],
  [
    'Chống ký mù: Giao dịch có thao tác mint/burn token — Ví Lạnh không cho phép ký.',
    'Anti-Blind-Signing: Transaction contains mint/burn assets — Cold Wallet blocks signing.',
  ],
  [
    'Chống ký mù: Giao dịch chứa Smart Contract / Plutus / Collateral / Redeemer — Ví Lạnh chặn ký.',
    'Anti-Blind-Signing: Transaction contains Smart Contract / Plutus / Collateral / Redeemer — Cold Wallet blocks signing.',
  ],
  [
    'Chống ký mù: Giao dịch chứa Required Signers / Script Witness — Ví Lạnh chặn ký.',
    'Anti-Blind-Signing: Transaction contains Required Signers / Script Witness — Cold Wallet blocks signing.',
  ],
  [
    'Giao dịch chứa chứng chỉ lạ hoặc chưa hỗ trợ giải mã minh bạch trên Ví Lạnh.',
    'Transaction contains unknown or unsupported certificates for transparent Cold Wallet review.',
  ],
  [
    'Giao dịch có dữ liệu đính kèm (Auxiliary Data / Metadata Hash) — hãy kiểm tra kỹ trước khi ký.',
    'Transaction includes Auxiliary Data / Metadata Hash — review carefully before signing.',
  ],
  [
    'Giao dịch có chuyển Native Token / NFT — hãy kiểm tra kỹ Policy ID và Asset Name trước khi ký.',
    'Transaction transfers Native Token / NFT — carefully verify Policy ID and Asset Name before signing.',
  ],
  [
    'Giao dịch có lệnh Mint/Burn token — Ví Lạnh chặn ký.',
    'Transaction contains token Mint/Burn — blocked by Cold Wallet.',
  ],
  [
    'Giao dịch có Plutus Script / Script Data Hash — Ví Lạnh chặn ký.',
    'Transaction contains Plutus Script / Script Data Hash — blocked by Cold Wallet.',
  ],
  [
    'Giao dịch có chứng chỉ chưa hỗ trợ — Ví Lạnh chặn ký.',
    'Transaction contains unsupported certificates — blocked by Cold Wallet.',
  ],
  [
    'Giao dịch có Required Signers ngoài danh sách chuẩn — Ví Lạnh chặn ký.',
    'Transaction contains non-standard Required Signers — blocked by Cold Wallet.',
  ],
  [
    'Giao dịch dApp có chứa Native Token / NFT trong output — hãy kiểm tra kỹ Policy ID.',
    'dApp transaction contains Native Token / NFT outputs — carefully verify Policy ID.',
  ],
  [
    'Lưu ý (Anti-Change-Hijack): Giao dịch không trả tiền thối về địa chỉ trong Account xPub của bạn — hãy kiểm tra kỹ tất cả địa chỉ nhận.',
    'Notice (Anti-Change-Hijack): No change output returns to your Account xPub addresses — verify every recipient output carefully.',
  ],
  [
    'Đã bật khóa PIN bảo vệ hồ sơ thành công (PBKDF2-SHA256).',
    'Profile PIN protection enabled (PBKDF2-SHA256).',
  ],
  ['Đã mở khóa chỉnh sửa hồ sơ Watch-Only.', 'Watch-Only profile editing unlocked.'],
  ['Đã khóa hồ sơ Watch-Only.', 'Watch-Only profile locked.'],
  ['Đã gỡ khóa PIN bảo vệ hồ sơ.', 'Profile PIN lock removed.'],
  ['Đã ngắt kết nối dApp.', 'dApp disconnected.'],
  [
    'Đã tự động xóa khóa tạm khỏi bộ nhớ sau 3 phút để bảo vệ ví lạnh.',
    'Temporary key cleared from RAM after 3 minutes to protect Cold Wallet.',
  ],
];

/**
 * Chuyển các thông báo trạng thái / cảnh báo bảo mật quen thuộc từ lõi sang tiếng Anh khi người dùng chọn EN.
 */
export function localizeNotice(lang: WalletLanguage, message: string): string {
  if (lang === 'vi' || !message) return message;
  let out = message;
  for (const [viFrag, enFrag] of EXACT_AND_FRAGMENT_EN_MAP) {
    if (out.includes(viFrag)) {
      out = out.split(viFrag).join(enFrag);
    }
  }
  return out;
}
