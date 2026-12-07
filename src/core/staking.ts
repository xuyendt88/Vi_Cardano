import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import { CardanoNetwork, normalizeAndValidatePoolId } from './address';

export type StakingCertificateKind =
  | 'STAKE_REGISTRATION'
  | 'STAKE_DEREGISTRATION'
  | 'STAKE_DELEGATION';

export interface StakingCertificateInput {
  kind: StakingCertificateKind;
  stakeKeyHashHex: string;
  poolIdOrHashHex?: string;
}

export interface RewardWithdrawalInput {
  rewardAddressBech32: string;
  amountLovelace: string;
  network?: CardanoNetwork;
}

export interface ParsedStakingCertSummary {
  type: StakingCertificateKind;
  stakeKeyHashHex: string;
  poolKeyHashHex?: string;
  poolIdBech32?: string;
}

export interface StakingInspectionResult {
  certificates: ParsedStakingCertSummary[];
  withdrawals: Array<{
    rewardAddressBech32: string;
    amountLovelace: string;
  }>;
  requiresStakingKeyWitness: boolean;
}

function stakeCredFromKeyHashHex(stakeKeyHashHex: string): CardanoWasm.Credential {
  const clean = stakeKeyHashHex.trim().toLowerCase();
  if (!/^[0-9a-f]{56}$/.test(clean)) {
    throw new Error('INVALID_STAKE_KEY_HASH: Stake key hash phải là hex 56 ký tự (28 bytes).');
  }
  const keyHash = CardanoWasm.Ed25519KeyHash.from_hex(clean);
  return CardanoWasm.Credential.from_keyhash(keyHash);
}

/**
 * Tạo chứng chỉ đăng ký stake key (StakeRegistration).
 */
export function buildStakeRegistrationCert(stakeKeyHashHex: string): CardanoWasm.Certificate {
  const stakeCred = stakeCredFromKeyHashHex(stakeKeyHashHex);
  return CardanoWasm.Certificate.new_stake_registration(
    CardanoWasm.StakeRegistration.new(stakeCred)
  );
}

/**
 * Tạo chứng chỉ hủy đăng ký stake key (StakeDeregistration).
 */
export function buildStakeDeregistrationCert(stakeKeyHashHex: string): CardanoWasm.Certificate {
  const stakeCred = stakeCredFromKeyHashHex(stakeKeyHashHex);
  return CardanoWasm.Certificate.new_stake_deregistration(
    CardanoWasm.StakeDeregistration.new(stakeCred)
  );
}

/**
 * Tạo chứng chỉ ủy thác / đổi stake pool (StakeDelegation).
 */
export function buildStakeDelegationCert(
  stakeKeyHashHex: string,
  poolIdOrHashHex: string
): CardanoWasm.Certificate {
  const stakeCred = stakeCredFromKeyHashHex(stakeKeyHashHex);
  const poolCheck = normalizeAndValidatePoolId(poolIdOrHashHex);
  if (!poolCheck.valid || !poolCheck.poolKeyHashHex) {
    throw new Error(
      `INVALID_POOL_ID: ${poolCheck.reason ?? 'Pool ID không hợp lệ.'}`
    );
  }

  const poolKeyHash = CardanoWasm.Ed25519KeyHash.from_hex(poolCheck.poolKeyHashHex);
  return CardanoWasm.Certificate.new_stake_delegation(
    CardanoWasm.StakeDelegation.new(stakeCred, poolKeyHash)
  );
}

/**
 * Chuẩn hóa cặp [RewardAddress, BigNum lovelace] cho mục withdrawals của giao dịch.
 */
export function buildRewardWithdrawalItem(
  rewardAddressBech32: string,
  amountLovelace: string
): { address: CardanoWasm.RewardAddress; coin: CardanoWasm.BigNum } {
  const trimmedAddr = rewardAddressBech32.trim();
  if (!trimmedAddr) {
    throw new Error('EMPTY_REWARD_ADDRESS: Reward/stake address đang trống.');
  }

  const parsed = CardanoWasm.Address.from_bech32(trimmedAddr);
  const rewardAddr = CardanoWasm.RewardAddress.from_address(parsed);
  if (!rewardAddr) {
    throw new Error('INVALID_REWARD_ADDRESS: Địa chỉ không phải reward/stake address hợp lệ.');
  }

  const cleanAmount = amountLovelace.trim();
  if (!/^\d+$/.test(cleanAmount) || BigInt(cleanAmount) <= 0n) {
    throw new Error('INVALID_WITHDRAWAL_AMOUNT: Số lovelace rút thưởng phải lớn hơn 0.');
  }

  return {
    address: rewardAddr,
    coin: CardanoWasm.BigNum.from_str(cleanAmount),
  };
}

/**
 * Đọc và kiểm tra các certificates & withdrawals bên trong Raw Tx hex (dùng trên Ví Lạnh).
 */
export function inspectStakingFromRawTxHex(rawTxHex: string): StakingInspectionResult {
  const tx = CardanoWasm.Transaction.from_hex(rawTxHex.trim());
  const body = tx.body();

  const certificates: ParsedStakingCertSummary[] = [];
  let requiresStakingKeyWitness = false;

  const certs = body.certs();
  if (certs) {
    for (let i = 0; i < certs.len(); i++) {
      const cert = certs.get(i);
      const kind = cert.kind();

      if (kind === CardanoWasm.CertificateKind.StakeRegistration) {
        const reg = cert.as_stake_registration();
        const cred = reg?.stake_credential();
        const hashHex = cred?.to_keyhash()
          ? Buffer.from(cred.to_keyhash()!.to_bytes()).toString('hex')
          : '';
        certificates.push({
          type: 'STAKE_REGISTRATION',
          stakeKeyHashHex: hashHex,
        });
      } else if (kind === CardanoWasm.CertificateKind.StakeDeregistration) {
        const dereg = cert.as_stake_deregistration();
        const cred = dereg?.stake_credential();
        const hashHex = cred?.to_keyhash()
          ? Buffer.from(cred.to_keyhash()!.to_bytes()).toString('hex')
          : '';
        certificates.push({
          type: 'STAKE_DEREGISTRATION',
          stakeKeyHashHex: hashHex,
        });
        requiresStakingKeyWitness = true;
      } else if (kind === CardanoWasm.CertificateKind.StakeDelegation) {
        const del = cert.as_stake_delegation();
        const cred = del?.stake_credential();
        const hashHex = cred?.to_keyhash()
          ? Buffer.from(cred.to_keyhash()!.to_bytes()).toString('hex')
          : '';
        const poolHash = del?.pool_keyhash();
        const poolHex = poolHash
          ? Buffer.from(poolHash.to_bytes()).toString('hex')
          : undefined;
        const poolInfo = poolHex ? normalizeAndValidatePoolId(poolHex) : undefined;

        certificates.push({
          type: 'STAKE_DELEGATION',
          stakeKeyHashHex: hashHex,
          poolKeyHashHex: poolHex,
          poolIdBech32: poolInfo?.bech32PoolId,
        });
        requiresStakingKeyWitness = true;
      }
    }
  }

  const withdrawals: Array<{ rewardAddressBech32: string; amountLovelace: string }> = [];
  const wds = body.withdrawals();
  if (wds) {
    const keys = wds.keys();
    for (let i = 0; i < keys.len(); i++) {
      const rAddr = keys.get(i);
      const coin = wds.get(rAddr);
      withdrawals.push({
        rewardAddressBech32: rAddr.to_address().to_bech32(),
        amountLovelace: coin ? coin.to_str() : '0',
      });
      requiresStakingKeyWitness = true;
    }
  }

  return {
    certificates,
    withdrawals,
    requiresStakingKeyWitness,
  };
}