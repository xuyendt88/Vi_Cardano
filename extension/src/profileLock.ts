export interface StoredProfilePinRecord {
  version: 1;
  saltHex: string;
  hashHex: string;
  iterations: number;
  updatedAtIso: string;
  failedAttempts: number;
  lockoutUntilMs?: number;
}

export interface PinVerificationResult {
  ok: boolean;
  updatedRecord: StoredProfilePinRecord;
  remainingCooldownMs?: number;
  reason?: string;
}

export const DEFAULT_PBKDF2_ITERATIONS = 600_000;

/**
 * Tạo mutex tuần tự (FIFO) để chặn race-condition khi kiểm tra/cập nhật PIN song song.
 */
export function createAsyncMutex(): <T>(task: () => Promise<T>) => Promise<T> {
  let queue: Promise<void> = Promise.resolve();
  return async <T>(task: () => Promise<T>): Promise<T> => {
    const prev = queue;
    let release!: () => void;
    queue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await task();
    } finally {
      release();
    }
  };
}

export function needsPinRehash(record: StoredProfilePinRecord): boolean {
  return (record.iterations || 0) < DEFAULT_PBKDF2_ITERATIONS;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    throw new Error('INVALID_HEX_DATA');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

function toArrayBufferViewCopy(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.length));
  copy.set(bytes);
  return copy;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function validatePinStrength(pin: string): void {
  if (typeof pin !== 'string' || pin.length < 6 || pin.length > 64) {
    throw new Error('WEAK_PIN: Mã PIN phải có độ dài từ 6 đến 64 ký tự.');
  }
  if (/\s/.test(pin)) {
    throw new Error('INVALID_PIN_CHARS: Mã PIN không được chứa khoảng trắng.');
  }
}

async function derivePbkdf2Hash(
  pin: string,
  salt: Uint8Array,
  iterations: number
): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WEBCRYPTO_UNAVAILABLE: Thiếu crypto.subtle để băm PIN PBKDF2.');
  }
  const pinBytes = new TextEncoder().encode(pin);
  const keyMaterial = await subtle.importKey(
    'raw',
    toArrayBufferViewCopy(pinBytes),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derivedBits = await subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toArrayBufferViewCopy(salt),
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return new Uint8Array(derivedBits);
}

/**
 * Tạo bản ghi PIN khóa hồ sơ Watch-Only bằng PBKDF2-SHA256 (100,000 vòng, salt 128-bit ngẫu nhiên).
 */
export async function createProfilePinRecord(
  pin: string,
  iterations = DEFAULT_PBKDF2_ITERATIONS
): Promise<StoredProfilePinRecord> {
  validatePinStrength(pin);
  const rng = globalThis.crypto;
  if (!rng || typeof rng.getRandomValues !== 'function') {
    throw new Error('CSPRNG_UNAVAILABLE: Thiếu crypto.getRandomValues.');
  }
  const salt = new Uint8Array(16);
  rng.getRandomValues(salt);
  const derivedHash = await derivePbkdf2Hash(pin, salt, iterations);

  return {
    version: 1,
    saltHex: bytesToHex(salt),
    hashHex: bytesToHex(derivedHash),
    iterations,
    updatedAtIso: new Date().toISOString(),
    failedAttempts: 0,
  };
}

/**
 * Xác thực PIN theo thời gian hằng (constant-time) kèm cơ chế khóa tạm chống dò PIN (brute-force backoff).
 */
export async function verifyProfilePin(
  pin: string,
  record: StoredProfilePinRecord,
  nowMs = Date.now()
): Promise<PinVerificationResult> {
  if (record.lockoutUntilMs && nowMs < record.lockoutUntilMs) {
    const remaining = record.lockoutUntilMs - nowMs;
    const secs = Math.max(1, Math.ceil(remaining / 1000));
    return {
      ok: false,
      updatedRecord: record,
      remainingCooldownMs: remaining,
      reason: `PROFILE_PIN_COOLDOWN: Nhập sai quá nhiều lần. Vui lòng thử lại sau ${secs} giây.`,
    };
  }

  if (typeof pin !== 'string' || !pin) {
    return {
      ok: false,
      updatedRecord: record,
      reason: 'PIN_REQUIRED: Hồ sơ Watch-Only đang được khóa — hãy nhập mã PIN để thay đổi.',
    };
  }

  const salt = hexToBytes(record.saltHex);
  const expected = hexToBytes(record.hashHex);
  const candidate = await derivePbkdf2Hash(
    pin,
    salt,
    record.iterations || DEFAULT_PBKDF2_ITERATIONS
  );

  if (constantTimeEqual(candidate, expected)) {
    return {
      ok: true,
      updatedRecord: {
        ...record,
        failedAttempts: 0,
        lockoutUntilMs: undefined,
      },
    };
  }

  const nextFails = (record.failedAttempts || 0) + 1;
  let lockoutUntilMs: number | undefined;
  let reason = `INVALID_PROFILE_PIN: Mã PIN không đúng (lần thử sai #${nextFails}).`;
  if (nextFails >= 5) {
    const delayMs = Math.min(300_000, 15_000 * 2 ** (nextFails - 5));
    lockoutUntilMs = nowMs + delayMs;
    reason = `PROFILE_PIN_COOLDOWN: Nhập sai ${nextFails} lần. Tạm khóa ${Math.ceil(
      delayMs / 1000
    )} giây.`;
  }

  return {
    ok: false,
    updatedRecord: {
      ...record,
      failedAttempts: nextFails,
      lockoutUntilMs,
    },
    remainingCooldownMs: lockoutUntilMs ? lockoutUntilMs - nowMs : undefined,
    reason,
  };
}
