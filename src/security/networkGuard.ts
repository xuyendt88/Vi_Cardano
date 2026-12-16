import NetInfo, { NetInfoState, NetInfoSubscription } from '@react-native-community/netinfo';

export interface NetworkGuardSnapshot {
  isAirgappedSafe: boolean;
  isConnected: boolean | null;
  isInternetReachable: boolean | null;
  connectionType: string;
  checkedAtIso: string;
  reason?: string;
}

export interface AirgappedViolationHandler {
  onViolation: (snapshot: NetworkGuardSnapshot) => void;
  onRecovered?: (snapshot: NetworkGuardSnapshot) => void;
}

function hasActiveDetails(details: NetInfoState['details']): boolean {
  if (!details || typeof details !== 'object') return false;
  const record = details as Record<string, unknown>;
  const ip = typeof record.ipAddress === 'string' ? record.ipAddress.trim() : '';
  const ssid = typeof record.ssid === 'string' ? record.ssid.trim() : '';
  const bssid = typeof record.bssid === 'string' ? record.bssid.trim() : '';
  return Boolean(ip || ssid || bssid);
}

function evaluateNetInfoState(state: NetInfoState): NetworkGuardSnapshot {
  const isConnected = state.isConnected === true;
  const isInternetReachable = state.isInternetReachable === true;
  const isNonNoneType = state.type !== 'none' && state.type !== 'unknown';
  const activeDetails = hasActiveDetails(state.details);

  const violated = isConnected || isInternetReachable || isNonNoneType || activeDetails;

  let reason: string | undefined;
  if (violated) {
    reason = `AIRGAPPED_VIOLATION: Phát hiện giao diện mạng hoạt động (type=${state.type}, isConnected=${String(
      state.isConnected
    )}, isInternetReachable=${String(state.isInternetReachable)}${
      activeDetails ? ', activeDetails=true' : ''
    }).`;
  }

  return {
    isAirgappedSafe: !violated,
    isConnected: state.isConnected,
    isInternetReachable: state.isInternetReachable,
    connectionType: state.type,
    checkedAtIso: new Date().toISOString(),
    reason,
  };
}

/**
 * Lấy ảnh chụp trạng thái mạng hiện tại cho Ví Lạnh.
 * Áp dụng nguyên tắc fail-safe: nếu lỗi khi đọc trạng thái mạng thì coi là không an toàn.
 */
export async function getNetworkGuardStatus(): Promise<NetworkGuardSnapshot> {
  try {
    const state = await NetInfo.fetch();
    return evaluateNetInfoState(state);
  } catch (error) {
    return {
      isAirgappedSafe: false,
      isConnected: null,
      isInternetReachable: null,
      connectionType: 'error',
      checkedAtIso: new Date().toISOString(),
      reason: `NETINFO_FETCH_ERROR: Không xác minh được trạng thái ngắt mạng (${
        error instanceof Error ? error.message : String(error)
      }).`,
    };
  }
}

/**
 * Kiểm tra bắt buộc trước các thao tác nhạy cảm trên Ví Lạnh (xem seed, ký giao dịch).
 * Ném lỗi nếu thiết bị không ở trạng thái Air-gapped an toàn.
 */
export async function assertAirgappedOrThrow(): Promise<NetworkGuardSnapshot> {
  const snapshot = await getNetworkGuardStatus();
  if (!snapshot.isAirgappedSafe) {
    throw new Error(snapshot.reason ?? 'AIRGAPPED_VIOLATION: Thiết bị ví lạnh đang có kết nối mạng.');
  }
  return snapshot;
}

/**
 * Bắt đầu giám sát liên tục trạng thái mạng trên Ví Lạnh.
 * Trả về hàm unsubscribe để dọn dẹp khi unmount.
 */
export function startAirgappedGuard(handlers: AirgappedViolationHandler): () => void {
  let subscription: NetInfoSubscription | null = null;
  let disposed = false;

  // Kiểm tra ngay lập tức khi khởi động guard
  void getNetworkGuardStatus().then((initial) => {
    if (disposed) return;
    if (!initial.isAirgappedSafe) {
      handlers.onViolation(initial);
    }
  });

  subscription = NetInfo.addEventListener((state: NetInfoState) => {
    if (disposed) return;
    const snapshot = evaluateNetInfoState(state);
    if (!snapshot.isAirgappedSafe) {
      handlers.onViolation(snapshot);
    } else if (handlers.onRecovered) {
      handlers.onRecovered(snapshot);
    }
  });

  return () => {
    disposed = true;
    if (subscription) {
      subscription();
      subscription = null;
    }
  };
}