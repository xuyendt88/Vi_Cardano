export interface ClipboardCopyResult {
  copied: boolean;
  autoClearScheduled: boolean;
  reason?: string;
}

let activeClipboardClearTimer: ReturnType<typeof setTimeout> | null = null;
let lastSensitiveCopiedText = '';

interface GlobalClipboardLike {
  writeText?: (data: string) => Promise<void>;
  readText?: () => Promise<string>;
}

function getGlobalClipboard(): GlobalClipboardLike | null {
  const g = globalThis as { navigator?: { clipboard?: GlobalClipboardLike } };
  return g.navigator?.clipboard ?? null;
}

/**
 * Sao chép chuỗi vào clipboard và tự động xóa sau `ttlMs` (mặc định 60 giây)
 * nếu nội dung clipboard vẫn còn khớp với giá trị nhạy cảm vừa sao chép.
 */
export async function copyWithAutoClear(
  text: string,
  ttlMs = 60_000
): Promise<ClipboardCopyResult> {
  const value = text.trim();
  if (!value) {
    return { copied: false, autoClearScheduled: false, reason: 'EMPTY_CLIPBOARD_TEXT' };
  }

  const clipboard = getGlobalClipboard();
  if (!clipboard || typeof clipboard.writeText !== 'function') {
    return {
      copied: false,
      autoClearScheduled: false,
      reason: 'CLIPBOARD_API_UNAVAILABLE',
    };
  }

  await clipboard.writeText(value);
  lastSensitiveCopiedText = value;

  if (activeClipboardClearTimer) {
    clearTimeout(activeClipboardClearTimer);
    activeClipboardClearTimer = null;
  }

  if (ttlMs > 0) {
    activeClipboardClearTimer = setTimeout(() => {
      void (async () => {
        try {
          const cb = getGlobalClipboard();
          if (!cb || typeof cb.writeText !== 'function') return;
          if (typeof cb.readText === 'function') {
            const current = await cb.readText();
            if (current === lastSensitiveCopiedText) {
              await cb.writeText('');
            }
          } else {
            await cb.writeText('');
          }
        } catch {
          // Bỏ qua nếu trình duyệt/OS thu hồi quyền đọc clipboard nền
        } finally {
          lastSensitiveCopiedText = '';
          activeClipboardClearTimer = null;
        }
      })();
    }, ttlMs);
  }

  return { copied: true, autoClearScheduled: ttlMs > 0 };
}

export function cancelPendingClipboardClear(): void {
  if (activeClipboardClearTimer) {
    clearTimeout(activeClipboardClearTimer);
    activeClipboardClearTimer = null;
  }
  lastSensitiveCopiedText = '';
}
