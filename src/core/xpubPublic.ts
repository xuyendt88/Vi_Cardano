import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';

export type Cip1852Role = 0 | 1 | 2;

export function parseAccountXpub(
  xPubHexOrBech32: string
): CardanoWasm.Bip32PublicKey {
  const trimmed = xPubHexOrBech32.trim();
  if (!trimmed) {
    throw new Error('EMPTY_XPUB: Account xPub đang trống.');
  }
  if (/^[0-9a-f]{128}$/i.test(trimmed)) {
    return CardanoWasm.Bip32PublicKey.from_hex(trimmed.toLowerCase());
  }
  return CardanoWasm.Bip32PublicKey.from_bech32(trimmed);
}

/**
 * Dẫn xuất PublicKey thuần từ Account xPub (hỗ trợ role 0 = External, 1 = Change, 2 = Staking).
 * Tách riêng khỏi crypto.ts để Ví Nóng / Watch-Only không bao giờ kéo mã nguồn BIP-39 hay Private Key.
 */
export function derivePublicKeyFromXpub(
  xPubHexOrBech32: string,
  role: Cip1852Role,
  addressIndex = 0
): CardanoWasm.PublicKey {
  const acctPub = parseAccountXpub(xPubHexOrBech32);
  const rolePub = acctPub.derive(role);
  const childPub = rolePub.derive(addressIndex);
  try {
    return childPub.to_raw_key();
  } finally {
    try {
      childPub.free();
    } catch {
      // Ignore on stub
    }
    try {
      rolePub.free();
    } catch {
      // Ignore on stub
    }
    try {
      acctPub.free();
    } catch {
      // Ignore on stub
    }
  }
}
