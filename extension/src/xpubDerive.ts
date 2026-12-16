import { blake2b } from '@noble/hashes/blake2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { decodeBech32, encodeBech32, type CardanoNetwork } from './bech32Address.ts';

const P = (1n << 255n) - 19n;

function mod(x: bigint): bigint {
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

function modInv(a: bigint, m: bigint): bigint {
  return modPow(a, m - 2n, m);
}

const D = mod(-121665n * modInv(121666n, P));
const SQRT_M1 = modPow(2n, (P - 1n) / 4n, P);

type ExtPoint = readonly [bigint, bigint, bigint, bigint];
const ZERO_PT: ExtPoint = [0n, 1n, 1n, 0n];

function recoverXFromY(y: bigint, sign: number): bigint {
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  let x = mod(u * v3 * modPow(mod(u * v7), (P - 5n) / 8n, P));
  if (mod(v * x * x) !== u) {
    x = mod(x * SQRT_M1);
  }
  if (mod(v * x * x) !== u) {
    throw new Error('INVALID_ED25519_PUBLIC_KEY: Điểm khóa công khai không nằm trên đường cong.');
  }
  if ((x & 1n) !== BigInt(sign & 1)) {
    x = mod(-x);
  }
  return x;
}

const GY = mod(4n * modInv(5n, P));
const GX = recoverXFromY(GY, 0);
const BASE_G: ExtPoint = [GX, GY, 1n, mod(GX * GY)];

function addPoints(p1: ExtPoint, p2: ExtPoint): ExtPoint {
  const [x1, y1, z1, t1] = p1;
  const [x2, y2, z2, t2] = p2;
  const a = mod((y1 - x1) * (y2 - x2));
  const b = mod((y1 + x1) * (y2 + x2));
  const c = mod(2n * D * t1 * t2);
  const d = mod(2n * z1 * z2);
  const e = mod(b - a);
  const f = mod(d - c);
  const g = mod(d + c);
  const h = mod(b + a);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function scalarMulPoint(pt: ExtPoint, scalar: bigint): ExtPoint {
  let acc = ZERO_PT;
  let cur = pt;
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) acc = addPoints(acc, cur);
    cur = addPoints(cur, cur);
    k >>= 1n;
  }
  return acc;
}

function isIdentityPoint(pt: ExtPoint): boolean {
  return mod(pt[0]) === 0n && mod(pt[1]) === mod(pt[2]);
}

function decodePoint(bytes: Uint8Array): ExtPoint {
  if (bytes.length !== 32) {
    throw new Error('INVALID_ED25519_POINT_LEN');
  }
  let y = 0n;
  for (let i = 0; i < 32; i++) {
    const byte = i === 31 ? bytes[i] & 0x7f : bytes[i];
    y |= BigInt(byte) << BigInt(8 * i);
  }
  if (y >= P) {
    throw new Error('INVALID_ED25519_Y');
  }
  const sign = (bytes[31] >>> 7) & 1;
  const x = recoverXFromY(y, sign);
  const pt: ExtPoint = [x, y, 1n, mod(x * y)];
  // Reject identity & all small-subgroup (order 1, 2, 4, 8) torsion points before BIP32-Ed25519 derivation.
  if (isIdentityPoint(scalarMulPoint(pt, 8n))) {
    throw new Error('INVALID_ED25519_LOW_ORDER_POINT');
  }
  return pt;
}

function encodePoint(pt: ExtPoint): Uint8Array {
  const [X, Y, Z] = pt;
  const zi = modInv(Z, P);
  const x = mod(X * zi);
  const y = mod(Y * zi);
  const out = new Uint8Array(32);
  let t = y;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(t & 0xffn);
    t >>= 8n;
  }
  if (x & 1n) {
    out[31] |= 0x80;
  }
  return out;
}

function deriveBip32Ed25519ChildPublicKey(
  parentXpub64: Uint8Array,
  index: number
): Uint8Array {
  if (parentXpub64.length !== 64) {
    throw new Error('INVALID_XPUB_LENGTH: Account xPub phải dài đúng 64 bytes.');
  }
  if (!Number.isInteger(index) || index < 0 || index >= 0x80000000) {
    throw new Error(`INVALID_NON_HARDENED_INDEX: ${index}`);
  }
  const pubBytes = parentXpub64.slice(0, 32);
  const chainCode = parentXpub64.slice(32, 64);
  const idxLe = new Uint8Array([
    index & 0xff,
    (index >>> 8) & 0xff,
    (index >>> 16) & 0xff,
    (index >>> 24) & 0xff,
  ]);

  const msgZ = new Uint8Array(1 + 32 + 4);
  msgZ[0] = 2;
  msgZ.set(pubBytes, 1);
  msgZ.set(idxLe, 33);
  const Z = hmac(sha512, chainCode, msgZ);

  const msgC = new Uint8Array(1 + 32 + 4);
  msgC[0] = 3;
  msgC.set(pubBytes, 1);
  msgC.set(idxLe, 33);
  const childChain = hmac(sha512, chainCode, msgC).slice(32, 64);

  let zL = 0n;
  for (let i = 0; i < 28; i++) {
    zL |= BigInt(Z[i]) << BigInt(8 * i);
  }

  const parentPt = decodePoint(pubBytes);
  const childPt = addPoints(parentPt, scalarMulPoint(BASE_G, 8n * zL));
  const childPub = encodePoint(childPt);

  const out = new Uint8Array(64);
  out.set(childPub, 0);
  out.set(childChain, 32);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    throw new Error('INVALID_HEX_XPUB');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

export function parseAccountXpubInputPure(input: string): {
  xPubBytes: Uint8Array;
  xPubHex: string;
  xPubBech32: string;
} {
  const raw = input.trim();
  if (!raw) {
    throw new Error('EMPTY_XPUB: Account xPub đang trống.');
  }

  let candidate = raw;
  if (raw.startsWith('{')) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      throw new Error('INVALID_XPUB_JSON: Không đọc được JSON Account xPub.');
    }
    if (parsed.kind !== 'CARDANO_XPUB_ACCOUNT') {
      throw new Error('INVALID_XPUB_JSON: Trường kind phải là CARDANO_XPUB_ACCOUNT.');
    }
    candidate = String(parsed.xPubBech32 || parsed.xPubHex || '').trim();
  }

  let xPubBytes: Uint8Array;
  if (/^[0-9a-f]{128}$/i.test(candidate)) {
    xPubBytes = hexToBytes(candidate);
  } else {
    const decoded = decodeBech32(candidate);
    if (!decoded || decoded.bytes.length !== 64 || !decoded.hrp.includes('xpub')) {
      throw new Error('INVALID_XPUB_BECH32: Chuỗi Account xPub không hợp lệ (cần xpub1... hoặc 128 ký tự hex).');
    }
    xPubBytes = decoded.bytes;
  }

  // Kiểm tra điểm Ed25519 hợp lệ ngay khi parse
  decodePoint(xPubBytes.slice(0, 32));

  return {
    xPubBytes,
    xPubHex: bytesToHex(xPubBytes),
    xPubBech32: encodeBech32('xpub', xPubBytes),
  };
}

export interface PureAccountAddressPool {
  network: CardanoNetwork;
  xPubHex: string;
  xPubBech32: string;
  primaryBaseAddress: string;
  stakeAddress: string;
  stakeKeyHashHex: string;
  addresses: string[];
  paymentKeyHashes: string[];
  pathByAddress: Record<string, { role: 0 | 1; addressIndex: number }>;
}

/**
 * Dẫn xuất thuần JS tập địa chỉ External (role 0), Change (role 1) và Stake (role 2/0) từ Account xPub
 * cho Chrome MV3 Extension (0% Private Key, không cần WASM).
 */
export function deriveAccountAddressPoolPure(
  xPubInput: string,
  network: CardanoNetwork,
  rangePerRole = 20
): PureAccountAddressPool {
  const parsed = parseAccountXpubInputPure(xPubInput);
  const cap = Math.max(1, Math.min(rangePerRole, 50));

  const role0Node = deriveBip32Ed25519ChildPublicKey(parsed.xPubBytes, 0);
  const role1Node = deriveBip32Ed25519ChildPublicKey(parsed.xPubBytes, 1);
  const role2Node = deriveBip32Ed25519ChildPublicKey(parsed.xPubBytes, 2);

  const stakePub = deriveBip32Ed25519ChildPublicKey(role2Node, 0).slice(0, 32);
  const stakeKeyHash = blake2b(stakePub, { dkLen: 28 });
  const stakeKeyHashHex = bytesToHex(stakeKeyHash);

  const netTag = network === 'mainnet' ? 1 : 0;
  const addrHrp = network === 'mainnet' ? 'addr' : 'addr_test';
  const stakeHrp = network === 'mainnet' ? 'stake' : 'stake_test';

  const rewardBytes = new Uint8Array(29);
  rewardBytes[0] = (14 << 4) | netTag;
  rewardBytes.set(stakeKeyHash, 1);
  const stakeAddress = encodeBech32(stakeHrp, rewardBytes);

  const addresses: string[] = [];
  const paymentKeyHashes: string[] = [];
  const pathByAddress: Record<string, { role: 0 | 1; addressIndex: number }> = {};

  for (const [role, roleNode] of [
    [0, role0Node],
    [1, role1Node],
  ] as const) {
    for (let i = 0; i < cap; i++) {
      const payPub = deriveBip32Ed25519ChildPublicKey(roleNode, i).slice(0, 32);
      const payKeyHash = blake2b(payPub, { dkLen: 28 });
      paymentKeyHashes.push(bytesToHex(payKeyHash));

      const baseBytes = new Uint8Array(57);
      baseBytes[0] = netTag;
      baseBytes.set(payKeyHash, 1);
      baseBytes.set(stakeKeyHash, 29);

      const baseBech32 = encodeBech32(addrHrp, baseBytes);
      addresses.push(baseBech32);
      pathByAddress[baseBech32] = { role, addressIndex: i };
    }
  }

  return {
    network,
    xPubHex: parsed.xPubHex,
    xPubBech32: parsed.xPubBech32,
    primaryBaseAddress: addresses[0],
    stakeAddress,
    stakeKeyHashHex,
    addresses,
    paymentKeyHashes,
    pathByAddress,
  };
}
