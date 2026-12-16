import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import type { DerivedAccountKeys } from './crypto.ts';
import { derivePublicKeyFromXpub, parseAccountXpub } from './xpubPublic.ts';

export type CardanoNetwork = 'mainnet' | 'testnet';

export interface DerivedWalletAddresses {
  network: CardanoNetwork;
  baseAddress: string;
  rewardAddress: string;
  stakeAddress: string;
  paymentKeyHashHex: string;
  stakeKeyHashHex: string;
}

export interface AddressValidationResult {
  valid: boolean;
  network?: CardanoNetwork;
  reason?: string;
}

export interface PoolIdValidationResult {
  valid: boolean;
  bech32PoolId?: string;
  poolKeyHashHex?: string;
  reason?: string;
}

function getNetworkInfo(network: CardanoNetwork): CardanoWasm.NetworkInfo {
  return network === 'mainnet'
    ? CardanoWasm.NetworkInfo.mainnet()
    : CardanoWasm.NetworkInfo.testnet_preprod();
}

export function deriveAddressesFromPublicKeys(
  paymentPublicKey: CardanoWasm.PublicKey,
  stakingPublicKey: CardanoWasm.PublicKey,
  network: CardanoNetwork = 'mainnet'
): DerivedWalletAddresses {
  const paymentKeyHash = paymentPublicKey.hash();
  const stakeKeyHash = stakingPublicKey.hash();

  const paymentCred = CardanoWasm.Credential.from_keyhash(paymentKeyHash);
  const stakeCred = CardanoWasm.Credential.from_keyhash(stakeKeyHash);

  const netInfo = getNetworkInfo(network);
  const netId = netInfo.network_id();

  const baseAddr = CardanoWasm.BaseAddress.new(netId, paymentCred, stakeCred);
  const rewardAddr = CardanoWasm.RewardAddress.new(netId, stakeCred);

  const baseBech32 = baseAddr.to_address().to_bech32();
  const rewardBech32 = rewardAddr.to_address().to_bech32();
  const paymentKeyHashHex = Buffer.from(paymentKeyHash.to_bytes()).toString('hex');
  const stakeKeyHashHex = Buffer.from(stakeKeyHash.to_bytes()).toString('hex');

  try {
    baseAddr.free();
    rewardAddr.free();
    paymentCred.free();
    stakeCred.free();
    paymentKeyHash.free();
    stakeKeyHash.free();
    netInfo.free();
  } catch {
    // Ignore on stub
  }

  return {
    network,
    baseAddress: baseBech32,
    rewardAddress: rewardBech32,
    stakeAddress: rewardBech32,
    paymentKeyHashHex,
    stakeKeyHashHex,
  };
}

export function deriveWalletAddresses(
  accountKeys: DerivedAccountKeys,
  network: CardanoNetwork = 'mainnet'
): DerivedWalletAddresses {
  return deriveAddressesFromPublicKeys(
    accountKeys.paymentPublicKey,
    accountKeys.stakingPublicKey,
    network
  );
}

/**
 * Dẫn xuất địa chỉ BaseAddress (role 0 = nhận, role 1 = tiền thừa change) & StakeAddress từ Account xPub.
 */
export function deriveAddressFromXpub(
  xPubHexOrBech32: string,
  options: {
    network?: CardanoNetwork;
    role?: 0 | 1;
    addressIndex?: number;
  } = {}
): DerivedWalletAddresses {
  const network = options.network ?? 'mainnet';
  const role = options.role ?? 0;
  const addressIndex = options.addressIndex ?? 0;

  const paymentPub = derivePublicKeyFromXpub(xPubHexOrBech32, role, addressIndex);
  const stakingPub = derivePublicKeyFromXpub(xPubHexOrBech32, 2, 0);

  try {
    return deriveAddressesFromPublicKeys(paymentPub, stakingPub, network);
  } finally {
    try {
      paymentPub.free();
    } catch {
      // Ignore on stub
    }
    try {
      stakingPub.free();
    } catch {
      // Ignore on stub
    }
  }
}

export interface AccountAddressPool {
  network: CardanoNetwork;
  addresses: string[];
  pathByAddress: Record<string, { role: 0 | 1; addressIndex: number }>;
  stakeAddress: string;
  stakeKeyHashHex: string;
}

/**
 * Quét nhanh dải địa chỉ External (role 0) & Change (role 1) từ Account xPub (không cần Private Key).
 */
export function deriveAccountAddressPool(
  xPubHexOrBech32: string,
  options: {
    network?: CardanoNetwork;
    rangePerRole?: number;
  } = {}
): AccountAddressPool {
  const network = options.network ?? 'mainnet';
  const rangePerRole = Math.max(1, Math.min(options.rangePerRole ?? 20, 100));

  const acctPub = parseAccountXpub(xPubHexOrBech32);
  const role0 = acctPub.derive(0);
  const role1 = acctPub.derive(1);
  const role2 = acctPub.derive(2);
  const stakeChild = role2.derive(0);
  const stakePub = stakeChild.to_raw_key();

  const addresses: string[] = [];
  const pathByAddress: Record<string, { role: 0 | 1; addressIndex: number }> = {};
  let stakeAddress = '';
  let stakeKeyHashHex = '';

  try {
    for (const [role, roleNode] of [
      [0, role0],
      [1, role1],
    ] as const) {
      for (let i = 0; i < rangePerRole; i++) {
        const child = roleNode.derive(i);
        const payPub = child.to_raw_key();
        const derived = deriveAddressesFromPublicKeys(payPub, stakePub, network);
        addresses.push(derived.baseAddress);
        pathByAddress[derived.baseAddress] = { role, addressIndex: i };
        if (!stakeAddress) {
          stakeAddress = derived.stakeAddress;
          stakeKeyHashHex = derived.stakeKeyHashHex;
        }
        try {
          payPub.free();
          child.free();
        } catch {
          // Ignore on stub
        }
      }
    }
  } finally {
    try {
      stakePub.free();
      stakeChild.free();
      role2.free();
      role1.free();
      role0.free();
      acctPub.free();
    } catch {
      // Ignore on stub
    }
  }

  return {
    network,
    addresses,
    pathByAddress,
    stakeAddress,
    stakeKeyHashHex,
  };
}

export function validateCardanoAddress(
  address: string,
  expectedNetwork?: CardanoNetwork
): AddressValidationResult {
  const trimmed = address.trim();
  if (!trimmed) {
    return { valid: false, reason: 'Địa chỉ Cardano đang trống.' };
  }

  let parsedAddr: CardanoWasm.Address;
  try {
    parsedAddr = CardanoWasm.Address.from_bech32(trimmed);
  } catch {
    return { valid: false, reason: 'Địa chỉ không đúng định dạng Bech32 của Cardano.' };
  }

  const netId = parsedAddr.network_id();
  const detectedNetwork: CardanoNetwork = netId === 1 ? 'mainnet' : 'testnet';

  if (expectedNetwork && detectedNetwork !== expectedNetwork) {
    return {
      valid: false,
      network: detectedNetwork,
      reason: `Địa chỉ thuộc mạng ${detectedNetwork}, không khớp mạng ${expectedNetwork}.`,
    };
  }

  return { valid: true, network: detectedNetwork };
}

export function normalizeAndValidatePoolId(poolInput: string): PoolIdValidationResult {
  const raw = poolInput.trim();
  if (!raw) {
    return { valid: false, reason: 'Pool ID đang trống.' };
  }

  // Trường hợp nhập Pool ID dạng Bech32 (pool1...)
  if (raw.startsWith('pool1')) {
    try {
      const hash = CardanoWasm.Ed25519KeyHash.from_bech32(raw);
      const poolKeyHashHex = Buffer.from(hash.to_bytes()).toString('hex');
      try {
        hash.free();
      } catch {
        // Ignore on stub
      }
      return {
        valid: true,
        bech32PoolId: raw,
        poolKeyHashHex,
      };
    } catch {
      return { valid: false, reason: 'Pool ID Bech32 (pool1...) không hợp lệ.' };
    }
  }

  // Trường hợp nhập Pool Key Hash dạng hex 56 ký tự (28 bytes)
  const hexLower = raw.toLowerCase();
  if (/^[0-9a-f]{56}$/.test(hexLower)) {
    try {
      const hash = CardanoWasm.Ed25519KeyHash.from_hex(hexLower);
      const bech32PoolId = hash.to_bech32('pool');
      return {
        valid: true,
        bech32PoolId,
        poolKeyHashHex: hexLower,
      };
    } catch {
      return { valid: false, reason: 'Pool Key Hash hex không hợp lệ.' };
    }
  }

  return {
    valid: false,
    reason: 'Pool ID phải là chuỗi pool1... hoặc hex 56 ký tự (28 bytes).',
  };
}