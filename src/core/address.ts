import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import { DerivedAccountKeys } from './crypto';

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

export function deriveWalletAddresses(
  accountKeys: DerivedAccountKeys,
  network: CardanoNetwork = 'mainnet'
): DerivedWalletAddresses {
  const paymentKeyHash = accountKeys.paymentPublicKey.hash();
  const stakeKeyHash = accountKeys.stakingPublicKey.hash();

  const paymentCred = CardanoWasm.Credential.from_keyhash(paymentKeyHash);
  const stakeCred = CardanoWasm.Credential.from_keyhash(stakeKeyHash);

  const netId = getNetworkInfo(network).network_id();

  const baseAddr = CardanoWasm.BaseAddress.new(netId, paymentCred, stakeCred);
  const rewardAddr = CardanoWasm.RewardAddress.new(netId, stakeCred);

  const baseBech32 = baseAddr.to_address().to_bech32();
  const rewardBech32 = rewardAddr.to_address().to_bech32();

  return {
    network,
    baseAddress: baseBech32,
    rewardAddress: rewardBech32,
    stakeAddress: rewardBech32,
    paymentKeyHashHex: Buffer.from(paymentKeyHash.to_bytes()).toString('hex'),
    stakeKeyHashHex: Buffer.from(stakeKeyHash.to_bytes()).toString('hex'),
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
      return {
        valid: true,
        bech32PoolId: raw,
        poolKeyHashHex: Buffer.from(hash.to_bytes()).toString('hex'),
      };
    } catch {
      try {
        const bytes = CardanoWasm.Ed25519KeyHash.from_hex(raw);
        return {
          valid: true,
          bech32PoolId: raw,
          poolKeyHashHex: Buffer.from(bytes.to_bytes()).toString('hex'),
        };
      } catch {
        return { valid: false, reason: 'Pool ID Bech32 (pool1...) không hợp lệ.' };
      }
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