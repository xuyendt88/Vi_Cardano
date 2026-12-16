export type AppBuildVariant = 'COLD_ONLY' | 'HOT_ONLY' | 'DEV_DUAL';

export interface ResolveAppVariantOptions {
  env?: Record<string, string | undefined>;
  isDev?: boolean;
}

/**
 * Xác định chế độ build của ứng dụng theo nguyên tắc fail-closed:
 * - Bản phát hành Ví Lạnh dùng trực tiếp entry point `src/ColdApp.tsx` hoặc đặt `COLD_ONLY`.
 * - Trong bản release (`!__DEV__` hoặc `NODE_ENV === 'production'`), tuyệt đối cấm rơi về `DEV_DUAL`.
 */
export function resolveAppBuildVariant(
  options?: ResolveAppVariantOptions
): AppBuildVariant {
  const envObj =
    options?.env ??
    (typeof process !== 'undefined' && process?.env ? process.env : undefined);

  const globalDevFlag = (globalThis as { __DEV__?: boolean }).__DEV__;
  const isDev =
    options?.isDev !== undefined
      ? options.isDev
      : typeof globalDevFlag === 'boolean'
      ? globalDevFlag
      : (envObj?.NODE_ENV ?? '').trim().toLowerCase() !== 'production';

  const raw = (
    envObj?.EXPO_PUBLIC_APP_VARIANT ??
    envObj?.VI_CARDANO_APP_VARIANT ??
    ''
  )
    .trim()
    .toUpperCase();

  if (raw === 'COLD_ONLY' || raw === 'HOT_ONLY') {
    return raw;
  }

  if (raw === 'DEV_DUAL') {
    if (!isDev) {
      throw new Error(
        'SECURITY_BUILD_ERROR: Không được phép build bản release ở chế độ DEV_DUAL.'
      );
    }
    return 'DEV_DUAL';
  }

  if (!isDev) {
    throw new Error(
      'SECURITY_BUILD_ERROR: Bản build release bắt buộc phải đặt EXPO_PUBLIC_APP_VARIANT=COLD_ONLY hoặc HOT_ONLY (hoặc dùng trực tiếp ColdApp.tsx / HotApp.tsx).'
    );
  }

  return 'DEV_DUAL';
}
