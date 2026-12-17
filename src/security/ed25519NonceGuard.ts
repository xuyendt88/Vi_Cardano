import { sha512 } from '@noble/hashes/sha2.js';

const P = (1n << 255n) - 19n;
const ED25519_ORDER =
  7237005577332262213973186563042994240857116359379907606001950938285454250989n;

function modP(x: bigint): bigint {
  return ((x % P) + P) % P;
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let res = 1n;
  let b = ((base % m) + m) % m;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % m;
    e >>= 1n;
    b = (b * b) % m;
  }
  return res;
}

function modInvP(a: bigint): bigint {
  return modPow(a, P - 2n, P);
}

const D = modP(-121665n * modInvP(121666n));
const SQRT_M1 = modPow(2n, (P - 1n) / 4n, P);

type ExtPoint = readonly [bigint, bigint, bigint, bigint];
const ZERO_PT: ExtPoint = [0n, 1n, 1n, 0n];

function recoverBaseX(y: bigint): bigint {
  const y2 = modP(y * y);
  const u = modP(y2 - 1n);
  const v = modP(D * y2 + 1n);
  const v3 = modP(v * v * v);
  const v7 = modP(v3 * v3 * v);
  let x = modP(u * v3 * modPow(modP(u * v7), (P - 5n) / 8n, P));
  if (modP(v * x * x) !== u) {
    x = modP(x * SQRT_M1);
  }
  if ((x & 1n) !== 0n) {
    x = modP(-x);
  }
  return x;
}

const GY = modP(4n * modInvP(5n));
const GX = recoverBaseX(GY);
const BASE_G: ExtPoint = [GX, GY, 1n, modP(GX * GY)];

function addPoints(p1: ExtPoint, p2: ExtPoint): ExtPoint {
  const [x1, y1, z1, t1] = p1;
  const [x2, y2, z2, t2] = p2;
  const a = modP((y1 - x1) * (y2 - x2));
  const b = modP((y1 + x1) * (y2 + x2));
  const c = modP(2n * D * t1 * t2);
  const d = modP(2n * z1 * z2);
  const e = modP(b - a);
  const f = modP(d - c);
  const g = modP(d + c);
  const h = modP(b + a);
  return [modP(e * f), modP(g * h), modP(f * g), modP(e * h)];
}

function scalarMulBase(scalar: bigint): ExtPoint {
  let acc = ZERO_PT;
  let cur = BASE_G;
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) acc = addPoints(acc, cur);
    cur = addPoints(cur, cur);
    k >>= 1n;
  }
  return acc;
}

function encodePointHex(pt: ExtPoint): string {
  const zInv = modInvP(pt[2]);
  const x = modP(pt[0] * zInv);
  const y = modP(pt[1] * zInv);
  const out = new Uint8Array(32);
  let rem = y;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  if ((x & 1n) === 1n) {
    out[31] |= 0x80;
  }
  return Array.from(out)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function toHexLower(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Tính thành phần điểm R yếu kiểu sự cố SecondFi (r = SHA-512(M) mod L, thiếu secret prefix k_R).
 * Bất kỳ chữ ký Ed25519 nào có R trùng giá trị này đều làm lộ khóa bí mật chỉ sau 1 giao dịch on-chain.
 */
export function computeSecondFiWeakNonceHex(messageBytes: Uint8Array): string {
  const digest = sha512(messageBytes);
  const rWeak = leBytesToBigInt(digest) % ED25519_ORDER;
  return encodePointHex(scalarMulBase(rWeak));
}

export interface VerifyWitnessIntegrityInput {
  txBodyHashBytes: Uint8Array;
  signatureBytes: Uint8Array;
  vkeyPublicKeyHex: string;
  verifySignatureFn: () => boolean;
  seenNonceOwnerByR?: Map<string, string>;
}

/**
 * Chốt tự kiểm tra chữ ký ngay tại Ví Lạnh trước khi xuất Mã QR 2:
 * 1) Kiểm tra định dạng 64-byte (R, S != 0).
 * 2) Tự verify chữ ký bằng khóa công khai (`verifySignatureFn`).
 * 3) Chặn lỗ hổng nonce công khai kiểu SecondFi (`R == [SHA-512(txBodyHash)] * G`).
 * 4) Chặn tái sử dụng nonce R giữa hai khóa ký khác nhau trong cùng giao dịch.
 */
export function verifyVkeyWitnessIntegrity(input: VerifyWitnessIntegrityInput): void {
  const { txBodyHashBytes, signatureBytes, vkeyPublicKeyHex, verifySignatureFn, seenNonceOwnerByR } =
    input;

  if (signatureBytes.length !== 64) {
    throw new Error(
      `INVALID_SIGNATURE_LENGTH: Độ dài chữ ký Ed25519 phải là 64 bytes (nhận ${signatureBytes.length}).`
    );
  }

  const rBytes = signatureBytes.slice(0, 32);
  const sBytes = signatureBytes.slice(32, 64);
  if (rBytes.every((b) => b === 0) || sBytes.every((b) => b === 0)) {
    throw new Error('INVALID_ZERO_SIGNATURE: Thành phần R hoặc S của chữ ký bằng 0.');
  }

  if (!verifySignatureFn()) {
    throw new Error(
      'ED25519_SELF_VERIFY_FAILED: Chữ ký vừa tạo không khớp khóa công khai trên TxBodyHash.'
    );
  }

  const rHex = toHexLower(rBytes);
  const weakRHex = computeSecondFiWeakNonceHex(txBodyHashBytes);
  if (rHex === weakRHex) {
    throw new Error(
      'SECONDFI_WEAK_NONCE_DETECTED: Phát hiện chữ ký dùng nonce công khai SHA-512(M) — chặn xuất QR 2 để bảo vệ Private Key!'
    );
  }

  if (seenNonceOwnerByR) {
    const normalizedVkey = vkeyPublicKeyHex.trim().toLowerCase();
    const existingOwner = seenNonceOwnerByR.get(rHex);
    if (existingOwner && existingOwner !== normalizedVkey) {
      throw new Error(
        'ED25519_NONCE_REUSE_DETECTED: Hai khóa ký khác nhau tạo cùng nonce R trong một giao dịch.'
      );
    }
    seenNonceOwnerByR.set(rHex, normalizedVkey);
  }
}
