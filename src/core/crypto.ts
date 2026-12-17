import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import {
  entropyToMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  validateMnemonic,
} from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';
import { sha256 } from '@noble/hashes/sha2.js';
import type { Cip1852Role } from './xpubPublic.ts';
export {
  derivePublicKeyFromXpub,
  parseAccountXpub,
  type Cip1852Role,
} from './xpubPublic.ts';

export interface DerivedAccountKeys {
  accountIndex: number;
  paymentSigningKey: CardanoWasm.PrivateKey;
  paymentPublicKey: CardanoWasm.PublicKey;
  stakingSigningKey: CardanoWasm.PrivateKey;
  stakingPublicKey: CardanoWasm.PublicKey;
}

export interface AccountPublicExport {
  kind: 'CARDANO_XPUB_ACCOUNT';
  accountIndex: number;
  xPubHex: string;
  xPubBech32: string;
}

export interface KeyDerivationPath {
  accountIndex: number;
  role: Cip1852Role;
  addressIndex: number;
}

const PURPOSE_CIP1852 = 1852;
const COIN_TYPE_CARDANO = 1815;
const ROLE_PAYMENT = 0;
const ROLE_STAKING = 2;

function harden(num: number): number {
  return 0x80000000 + num;
}

function resolveEntropyStrength(
  wordCountOrStrength: 12 | 15 | 24 | 128 | 160 | 256 = 24
): 128 | 160 | 256 {
  if (wordCountOrStrength === 12 || wordCountOrStrength === 128) return 128;
  if (wordCountOrStrength === 15 || wordCountOrStrength === 160) return 160;
  if (wordCountOrStrength === 24 || wordCountOrStrength === 256) return 256;
  throw new Error('Độ dài seed phrase chỉ hỗ trợ 12, 15 hoặc 24 từ.');
}

/**
 * Kiểm tra sức khỏe entropy đầu vào để ngăn lỗi PRNG bị kẹt / lặp giá trị (kiểu Coldcard 2026).
 */
export function assertHealthyEntropy(entropy: Uint8Array): void {
  if (entropy.length < 16) {
    throw new Error('WEAK_ENTROPY: Kích thước entropy phải >= 16 bytes (128-bit).');
  }
  const freq = new Map<number, number>();
  let allZero = true;
  let allOnes = true;
  let maxFreq = 0;

  for (let i = 0; i < entropy.length; i++) {
    const b = entropy[i];
    if (b !== 0x00) allZero = false;
    if (b !== 0xff) allOnes = false;
    const count = (freq.get(b) ?? 0) + 1;
    freq.set(b, count);
    if (count > maxFreq) maxFreq = count;
  }

  if (allZero || allOnes) {
    throw new Error('WEAK_ENTROPY: Phát hiện bộ đệm entropy đồng nhất bất thường.');
  }
  const minUnique = Math.min(8, Math.floor(entropy.length / 2));
  if (freq.size < minUnique || maxFreq > Math.floor(entropy.length / 2)) {
    throw new Error('WEAK_ENTROPY: Nguồn sinh ngẫu nhiên thiếu đa dạng byte.');
  }
}

/**
 * Tạo seed phrase BIP-39 tiếng Anh (hỗ trợ 12 từ / 128-bit, 15 từ / 160-bit, 24 từ / 256-bit).
 */
export function generateSeedPhrase(
  wordCountOrStrength: 12 | 15 | 24 | 128 | 160 | 256 = 24
): string {
  const strength = resolveEntropyStrength(wordCountOrStrength);
  const mnemonic = generateMnemonic(wordlist, strength);
  const entropy = mnemonicToEntropy(mnemonic, wordlist);
  try {
    assertHealthyEntropy(entropy);
    return mnemonic;
  } finally {
    entropy.fill(0);
  }
}

/**
 * Trộn Entropy Kép (OS CSPRNG + Entropy người dùng nhập / tung xúc xắc qua SHA-256)
 * để tạo Seed BIP-39 an toàn kể cả khi RNG phần cứng thiết bị có sai sót.
 */
export function generateSeedPhraseWithUserEntropy(
  wordCountOrStrength: 12 | 15 | 24 | 128 | 160 | 256 = 24,
  userExtraEntropy?: string
): string {
  const strength = resolveEntropyStrength(wordCountOrStrength);
  const cleanExtra = (userExtraEntropy ?? '').trim();
  if (!cleanExtra) {
    return generateSeedPhrase(strength);
  }

  const compactChars = cleanExtra.replace(/\s+/g, '');
  const uniqueChars = new Set(compactChars.split(''));
  if (compactChars.length < 8 || uniqueChars.size < 4) {
    throw new Error(
      'WEAK_USER_ENTROPY: Chuỗi entropy trộn thêm cần ít nhất 8 ký tự không trắng và >= 4 ký tự khác nhau.'
    );
  }

  const rng = globalThis.crypto;
  if (!rng || typeof rng.getRandomValues !== 'function') {
    throw new Error('CSPRNG_UNAVAILABLE: Thiếu crypto.getRandomValues để trộn entropy kép.');
  }

  const osRandom = new Uint8Array(32);
  rng.getRandomValues(osRandom);
  assertHealthyEntropy(osRandom);

  const userDigest = sha256(new TextEncoder().encode(cleanExtra));
  const domainPrefix = new TextEncoder().encode('VI_CARDANO_DOUBLE_ENTROPY_V1|');
  const combined = new Uint8Array(domainPrefix.length + osRandom.length + userDigest.length);
  combined.set(domainPrefix, 0);
  combined.set(osRandom, domainPrefix.length);
  combined.set(userDigest, domainPrefix.length + osRandom.length);

  const mixed = sha256(combined);
  const byteLen = strength / 8;
  const finalEntropy = mixed.slice(0, byteLen);

  try {
    assertHealthyEntropy(finalEntropy);
    return entropyToMnemonic(finalEntropy, wordlist);
  } finally {
    osRandom.fill(0);
    userDigest.fill(0);
    combined.fill(0);
    mixed.fill(0);
    finalEntropy.fill(0);
  }
}

/**
 * Kiểm tra seed phrase BIP-39 hợp lệ (checksum + từ điển).
 */
export function isValidSeedPhrase(mnemonic: string): boolean {
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!normalized) return false;
  return validateMnemonic(normalized, wordlist);
}

/**
 * Gợi ý từ khóa BIP-39 theo tiền tố cho bàn phím nội bộ (tránh lệ thuộc bàn phím hệ thống).
 */
export function suggestBip39Words(prefix: string, limit = 6): string[] {
  const clean = prefix.trim().toLowerCase();
  if (!clean) return [];
  const cap = Math.max(1, Math.min(limit, 12));
  const matches: string[] = [];
  for (const w of wordlist) {
    if (w.startsWith(clean)) {
      matches.push(w);
      if (matches.length >= cap) break;
    }
  }
  return matches;
}

export function isValidBip39Word(word: string): boolean {
  const clean = word.trim().toLowerCase();
  return Boolean(clean && wordlist.includes(clean));
}

/**
 * Chuyển seed phrase thành Bip32PrivateKey gốc (root key) theo chuẩn CIP-1852 / Icarus.
 */
export function mnemonicToRootKey(mnemonic: string, passphrase = ''): CardanoWasm.Bip32PrivateKey {
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error('INVALID_MNEMONIC: Seed phrase không hợp lệ.');
  }

  const entropyBytes = mnemonicToEntropy(normalized, wordlist);
  const passwordBytes = new Uint8Array(Buffer.from(passphrase, 'utf8'));
  try {
    return CardanoWasm.Bip32PrivateKey.from_bip39_entropy(entropyBytes, passwordBytes);
  } finally {
    entropyBytes.fill(0);
    passwordBytes.fill(0);
  }
}

/**
 * Dẫn xuất khóa payment và staking theo chuẩn CIP-1852:
 * m / 1852' / 1815' / accountIndex' / role / addressIndex
 */
const MAX_BIP32_UNHARDENED_INDEX = 0x80000000;

function assertValidDerivationIndex(index: number, label: string): void {
  if (!Number.isInteger(index) || index < 0 || index >= MAX_BIP32_UNHARDENED_INDEX) {
    throw new Error(`INVALID_DERIVATION_INDEX: ${label} phải là số nguyên không âm (< 2^31).`);
  }
}

export function deriveAccountKeys(
  rootKey: CardanoWasm.Bip32PrivateKey,
  accountIndex = 0,
  addressIndex = 0
): DerivedAccountKeys {
  assertValidDerivationIndex(accountIndex, 'accountIndex');
  assertValidDerivationIndex(addressIndex, 'addressIndex');

  const purposeKey = rootKey.derive(harden(PURPOSE_CIP1852));
  const coinTypeKey = purposeKey.derive(harden(COIN_TYPE_CARDANO));
  const accountKey = coinTypeKey.derive(harden(accountIndex));
  const paymentRoleKey = accountKey.derive(ROLE_PAYMENT);
  const stakingRoleKey = accountKey.derive(ROLE_STAKING);
  const paymentKeyBip32 = paymentRoleKey.derive(addressIndex);
  const stakingKeyBip32 = stakingRoleKey.derive(0);

  try {
    const paymentSigningKey = paymentKeyBip32.to_raw_key();
    const paymentPublicKey = paymentSigningKey.to_public();

    const stakingSigningKey = stakingKeyBip32.to_raw_key();
    const stakingPublicKey = stakingSigningKey.to_public();

    return {
      accountIndex,
      paymentSigningKey,
      paymentPublicKey,
      stakingSigningKey,
      stakingPublicKey,
    };
  } finally {
    stakingKeyBip32.free();
    paymentKeyBip32.free();
    stakingRoleKey.free();
    paymentRoleKey.free();
    accountKey.free();
    coinTypeKey.free();
    purposeKey.free();
  }
}

/**
 * Xuất khóa công khai mở rộng cấp tài khoản (Account xPub: m/1852'/1815'/accountIndex')
 * để Ví Nóng / Extension dẫn xuất địa chỉ Watch-Only mà không bao giờ cần khóa riêng.
 */
export function exportAccountPublicKey(
  rootKey: CardanoWasm.Bip32PrivateKey,
  accountIndex = 0
): AccountPublicExport {
  const accountKey = rootKey
    .derive(harden(PURPOSE_CIP1852))
    .derive(harden(COIN_TYPE_CARDANO))
    .derive(harden(accountIndex));
  const accountPub = accountKey.to_public();

  try {
    return {
      kind: 'CARDANO_XPUB_ACCOUNT',
      accountIndex,
      xPubHex: accountPub.to_hex(),
      xPubBech32: accountPub.to_bech32(),
    };
  } finally {
    try {
      accountPub.free();
    } catch {
      // Ignore on stub
    }
    try {
      accountKey.free();
    } catch {
      // Ignore on stub
    }
  }
}

/**
 * Dẫn xuất trực tiếp một PrivateKey cho đường dẫn cụ thể:
 * m / 1852' / 1815' / accountIndex' / role / addressIndex
 */
export function deriveSigningKeyByPath(
  rootKey: CardanoWasm.Bip32PrivateKey,
  accountIndex: number,
  role: Cip1852Role,
  addressIndex: number
): CardanoWasm.PrivateKey {
  const accountKey = rootKey
    .derive(harden(PURPOSE_CIP1852))
    .derive(harden(COIN_TYPE_CARDANO))
    .derive(harden(accountIndex));
  const roleKey = accountKey.derive(role);
  const childKey = roleKey.derive(addressIndex);
  try {
    return childKey.to_raw_key();
  } finally {
    try {
      childKey.free();
    } catch {
      // Ignore on stub
    }
    try {
      roleKey.free();
    } catch {
      // Ignore on stub
    }
    try {
      accountKey.free();
    } catch {
      // Ignore on stub
    }
  }
}

/**
 * Giải phóng vùng nhớ khóa phái sinh sau khi ký xong.
 */
export function wipeDerivedKeys(keys: DerivedAccountKeys): void {
  try {
    keys.paymentSigningKey.free();
  } catch {
    // Bỏ qua nếu đã giải phóng
  }
  try {
    keys.paymentPublicKey.free();
  } catch {
    // Bỏ qua nếu đã giải phóng
  }
  try {
    keys.stakingSigningKey.free();
  } catch {
    // Bỏ qua nếu đã giải phóng
  }
  try {
    keys.stakingPublicKey.free();
  } catch {
    // Bỏ qua nếu đã giải phóng
  }
}