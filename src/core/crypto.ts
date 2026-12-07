import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';

export interface DerivedAccountKeys {
  accountIndex: number;
  paymentSigningKey: CardanoWasm.PrivateKey;
  paymentPublicKey: CardanoWasm.PublicKey;
  stakingSigningKey: CardanoWasm.PrivateKey;
  stakingPublicKey: CardanoWasm.PublicKey;
}

const PURPOSE_CIP1852 = 1852;
const COIN_TYPE_CARDANO = 1815;
const ROLE_PAYMENT = 0;
const ROLE_STAKING = 2;

function harden(num: number): number {
  return 0x80000000 + num;
}

/**
 * Tạo seed phrase BIP-39 tiếng Anh (mặc định 24 từ / 256-bit entropy; hỗ trợ 12 từ / 128-bit).
 */
export function generateSeedPhrase(wordCountOrStrength: 12 | 24 | 128 | 256 = 24): string {
  let strength: 128 | 256 = 256;
  if (wordCountOrStrength === 12 || wordCountOrStrength === 128) {
    strength = 128;
  } else if (wordCountOrStrength === 24 || wordCountOrStrength === 256) {
    strength = 256;
  } else {
    throw new Error('Độ dài seed phrase chỉ hỗ trợ 12 hoặc 24 từ.');
  }

  return generateMnemonic(wordlist, strength);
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
 * Chuyển seed phrase thành Bip32PrivateKey gốc (root key).
 */
export function mnemonicToRootKey(mnemonic: string, passphrase = ''): CardanoWasm.Bip32PrivateKey {
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error('INVALID_MNEMONIC: Seed phrase không hợp lệ.');
  }

  const seedBytes = mnemonicToSeedSync(normalized, passphrase);
  return CardanoWasm.Bip32PrivateKey.from_bip39_entropy(
    seedBytes,
    new Uint8Array(Buffer.from(passphrase, 'utf8'))
  );
}

/**
 * Dẫn xuất khóa payment và staking theo chuẩn CIP-1852:
 * m / 1852' / 1815' / accountIndex' / role / addressIndex
 */
export function deriveAccountKeys(
  rootKey: CardanoWasm.Bip32PrivateKey,
  accountIndex = 0,
  addressIndex = 0
): DerivedAccountKeys {
  const accountKey = rootKey
    .derive(harden(PURPOSE_CIP1852))
    .derive(harden(COIN_TYPE_CARDANO))
    .derive(harden(accountIndex));

  const paymentKeyBip32 = accountKey
    .derive(ROLE_PAYMENT)
    .derive(addressIndex);

  const stakingKeyBip32 = accountKey
    .derive(ROLE_STAKING)
    .derive(addressIndex);

  const paymentSigningKey = paymentKeyBip32.to_raw_key();
  const paymentPublicKey = paymentSigningKey.to_public();

  const stakingSigningKey = stakingKeyBip32.to_raw_key();
  const stakingPublicKey = stakingSigningKey.to_public();

  accountKey.free();
  paymentKeyBip32.free();
  stakingKeyBip32.free();

  return {
    accountIndex,
    paymentSigningKey,
    paymentPublicKey,
    stakingSigningKey,
    stakingPublicKey,
  };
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