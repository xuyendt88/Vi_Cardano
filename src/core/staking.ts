import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import type { CardanoNetwork } from './address.ts';
import { normalizeAndValidatePoolId } from './address.ts';

export type StakingCertificateKind =
  | 'STAKE_REGISTRATION'
  | 'STAKE_DEREGISTRATION'
  | 'STAKE_DELEGATION'
  | 'VOTE_DELEGATION';

export type DRepTargetType = 'ABSTAIN' | 'NO_CONFIDENCE' | 'KEY_HASH' | 'SCRIPT_HASH';

export interface DRepValidationResult {
  valid: boolean;
  drepTargetType?: DRepTargetType;
  drepHashHex?: string;
  drepBech32?: string;
  reason?: string;
}

export interface StakingCertificateInput {
  kind: StakingCertificateKind;
  stakeKeyHashHex: string;
  poolIdOrHashHex?: string;
  drepTarget?: string;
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
  drepTargetType?: DRepTargetType;
  drepHashHex?: string;
  drepBech32?: string;
}

export interface UnsupportedCertificateSummary {
  kind: number;
  label: string;
}

export interface StakingInspectionResult {
  certificates: ParsedStakingCertSummary[];
  unsupportedCertificates: UnsupportedCertificateSummary[];
  hasUnsupportedCertificates: boolean;
  withdrawals: Array<{
    rewardAddressBech32: string;
    amountLovelace: string;
  }>;
  requiresStakingKeyWitness: boolean;
}

function getCertificateKindLabel(kind: number): string {
  const names: Record<number, string> = {
    [CardanoWasm.CertificateKind.StakeRegistration]: 'StakeRegistration',
    [CardanoWasm.CertificateKind.StakeDeregistration]: 'StakeDeregistration',
    [CardanoWasm.CertificateKind.StakeDelegation]: 'StakeDelegation',
    [CardanoWasm.CertificateKind.PoolRegistration]: 'PoolRegistration',
    [CardanoWasm.CertificateKind.PoolRetirement]: 'PoolRetirement',
    [CardanoWasm.CertificateKind.GenesisKeyDelegation]: 'GenesisKeyDelegation',
    [CardanoWasm.CertificateKind.MoveInstantaneousRewardsCert]: 'MoveInstantaneousRewardsCert',
    [CardanoWasm.CertificateKind.CommitteeHotAuth]: 'CommitteeHotAuth',
    [CardanoWasm.CertificateKind.CommitteeColdResign]: 'CommitteeColdResign',
    [CardanoWasm.CertificateKind.DRepDeregistration]: 'DRepDeregistration',
    [CardanoWasm.CertificateKind.DRepRegistration]: 'DRepRegistration',
    [CardanoWasm.CertificateKind.DRepUpdate]: 'DRepUpdate',
    [CardanoWasm.CertificateKind.StakeAndVoteDelegation]: 'StakeAndVoteDelegation',
    [CardanoWasm.CertificateKind.StakeRegistrationAndDelegation]: 'StakeRegistrationAndDelegation',
    [CardanoWasm.CertificateKind.StakeVoteRegistrationAndDelegation]: 'StakeVoteRegistrationAndDelegation',
    [CardanoWasm.CertificateKind.VoteDelegation]: 'VoteDelegation',
    [CardanoWasm.CertificateKind.VoteRegistrationAndDelegation]: 'VoteRegistrationAndDelegation',
  };
  return names[kind] ?? `UnknownCertificate(${kind})`;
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
 * Kiểm tra & chuẩn hóa đích ủy quyền DRep của kỷ nguyên Conway:
 * - ABSTAIN / ALWAYS_ABSTAIN
 * - NO_CONFIDENCE / ALWAYS_NO_CONFIDENCE
 * - drep1... / drep_script1... hoặc KeyHash hex 56 ký tự (28 bytes)
 */
export function normalizeAndValidateDRepTarget(targetInput: string): DRepValidationResult {
  const raw = targetInput.trim();
  if (!raw) {
    return { valid: false, reason: 'Chưa chọn chế độ hoặc nhập DRep ID.' };
  }

  const upper = raw.toUpperCase();
  if (upper === 'ABSTAIN' || upper === 'ALWAYS_ABSTAIN') {
    return { valid: true, drepTargetType: 'ABSTAIN' };
  }
  if (upper === 'NO_CONFIDENCE' || upper === 'ALWAYS_NO_CONFIDENCE') {
    return { valid: true, drepTargetType: 'NO_CONFIDENCE' };
  }

  if (raw.startsWith('drep1') || raw.startsWith('drep_script1')) {
    try {
      const drep = CardanoWasm.DRep.from_bech32(raw);
      const kind = drep.kind();
      if (kind === CardanoWasm.DRepKind.KeyHash) {
        const kh = drep.to_key_hash();
        const hex = kh ? Buffer.from(kh.to_bytes()).toString('hex') : undefined;
        return {
          valid: true,
          drepTargetType: 'KEY_HASH',
          drepHashHex: hex,
          drepBech32: drep.to_bech32(),
        };
      }
      if (kind === CardanoWasm.DRepKind.ScriptHash) {
        const sh = drep.to_script_hash();
        const hex = sh ? Buffer.from(sh.to_bytes()).toString('hex') : undefined;
        return {
          valid: true,
          drepTargetType: 'SCRIPT_HASH',
          drepHashHex: hex,
          drepBech32: drep.to_bech32(),
        };
      }
    } catch {
      return { valid: false, reason: 'DRep Bech32 (drep1... / drep_script1...) không hợp lệ.' };
    }
  }

  const hexLower = raw.toLowerCase();
  if (/^[0-9a-f]{56}$/.test(hexLower)) {
    try {
      const drep = CardanoWasm.DRep.new_key_hash(
        CardanoWasm.Ed25519KeyHash.from_hex(hexLower)
      );
      return {
        valid: true,
        drepTargetType: 'KEY_HASH',
        drepHashHex: hexLower,
        drepBech32: drep.to_bech32(),
      };
    } catch {
      return { valid: false, reason: 'DRep KeyHash hex không hợp lệ.' };
    }
  }

  return {
    valid: false,
    reason: 'DRep phải là ABSTAIN, NO_CONFIDENCE, drep1... / drep_script1... hoặc hex 56 ký tự.',
  };
}

/**
 * Tạo chứng chỉ ủy quyền biểu quyết Conway (VoteDelegation: DRep / Abstain / NoConfidence).
 */
export function buildVoteDelegationCert(
  stakeKeyHashHex: string,
  drepTarget: string
): CardanoWasm.Certificate {
  const stakeCred = stakeCredFromKeyHashHex(stakeKeyHashHex);
  const check = normalizeAndValidateDRepTarget(drepTarget);
  if (!check.valid || !check.drepTargetType) {
    throw new Error(`INVALID_DREP_TARGET: ${check.reason ?? 'Đích DRep không hợp lệ.'}`);
  }

  let drep: CardanoWasm.DRep;
  if (check.drepTargetType === 'ABSTAIN') {
    drep = CardanoWasm.DRep.new_always_abstain();
  } else if (check.drepTargetType === 'NO_CONFIDENCE') {
    drep = CardanoWasm.DRep.new_always_no_confidence();
  } else if (check.drepTargetType === 'KEY_HASH' && check.drepHashHex) {
    drep = CardanoWasm.DRep.new_key_hash(
      CardanoWasm.Ed25519KeyHash.from_hex(check.drepHashHex)
    );
  } else if (check.drepTargetType === 'SCRIPT_HASH' && check.drepHashHex) {
    drep = CardanoWasm.DRep.new_script_hash(
      CardanoWasm.ScriptHash.from_hex(check.drepHashHex)
    );
  } else {
    throw new Error('INVALID_DREP_TARGET: Không thể dựng DRep.');
  }

  return CardanoWasm.Certificate.new_vote_delegation(
    CardanoWasm.VoteDelegation.new(stakeCred, drep)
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
  const unsupportedCertificates: UnsupportedCertificateSummary[] = [];
  let requiresStakingKeyWitness = false;

  const certs = body.certs();
  if (certs) {
    for (let i = 0; i < certs.len(); i++) {
      const cert = certs.get(i);
      const kind = cert.kind();

      if (kind === CardanoWasm.CertificateKind.StakeRegistration) {
        const reg = cert.as_stake_registration();
        const cred = reg?.stake_credential();
        const keyHash = cred?.to_keyhash();
        if (!keyHash) {
          unsupportedCertificates.push({
            kind,
            label: `${getCertificateKindLabel(kind)}(ScriptCredential)`,
          });
        } else {
          certificates.push({
            type: 'STAKE_REGISTRATION',
            stakeKeyHashHex: Buffer.from(keyHash.to_bytes()).toString('hex'),
          });
        }
      } else if (kind === CardanoWasm.CertificateKind.StakeDeregistration) {
        const dereg = cert.as_stake_deregistration();
        const cred = dereg?.stake_credential();
        const keyHash = cred?.to_keyhash();
        if (!keyHash) {
          unsupportedCertificates.push({
            kind,
            label: `${getCertificateKindLabel(kind)}(ScriptCredential)`,
          });
        } else {
          certificates.push({
            type: 'STAKE_DEREGISTRATION',
            stakeKeyHashHex: Buffer.from(keyHash.to_bytes()).toString('hex'),
          });
          requiresStakingKeyWitness = true;
        }
      } else if (kind === CardanoWasm.CertificateKind.StakeDelegation) {
        const del = cert.as_stake_delegation();
        const cred = del?.stake_credential();
        const keyHash = cred?.to_keyhash();
        const poolHash = del?.pool_keyhash();
        if (!keyHash || !poolHash) {
          unsupportedCertificates.push({
            kind,
            label: `${getCertificateKindLabel(kind)}(ScriptCredential)`,
          });
        } else {
          const poolHex = Buffer.from(poolHash.to_bytes()).toString('hex');
          const poolInfo = normalizeAndValidatePoolId(poolHex);
          certificates.push({
            type: 'STAKE_DELEGATION',
            stakeKeyHashHex: Buffer.from(keyHash.to_bytes()).toString('hex'),
            poolKeyHashHex: poolHex,
            poolIdBech32: poolInfo.bech32PoolId,
          });
          requiresStakingKeyWitness = true;
        }
      } else if (kind === CardanoWasm.CertificateKind.VoteDelegation) {
        const vd = cert.as_vote_delegation();
        const cred = vd?.stake_credential();
        const keyHash = cred?.to_keyhash();
        const drep = vd?.drep();
        if (!keyHash || !drep) {
          unsupportedCertificates.push({
            kind,
            label: `${getCertificateKindLabel(kind)}(ScriptCredential)`,
          });
        } else {
          const dKind = drep.kind();
          let drepTargetType: DRepTargetType = 'ABSTAIN';
          let drepHashHex: string | undefined;
          let drepBech32: string | undefined;

          if (dKind === CardanoWasm.DRepKind.AlwaysAbstain) {
            drepTargetType = 'ABSTAIN';
          } else if (dKind === CardanoWasm.DRepKind.AlwaysNoConfidence) {
            drepTargetType = 'NO_CONFIDENCE';
          } else if (dKind === CardanoWasm.DRepKind.KeyHash) {
            drepTargetType = 'KEY_HASH';
            const kh = drep.to_key_hash();
            drepHashHex = kh ? Buffer.from(kh.to_bytes()).toString('hex') : undefined;
            drepBech32 = drep.to_bech32();
          } else if (dKind === CardanoWasm.DRepKind.ScriptHash) {
            drepTargetType = 'SCRIPT_HASH';
            const sh = drep.to_script_hash();
            drepHashHex = sh ? Buffer.from(sh.to_bytes()).toString('hex') : undefined;
            drepBech32 = drep.to_bech32();
          }

          certificates.push({
            type: 'VOTE_DELEGATION',
            stakeKeyHashHex: Buffer.from(keyHash.to_bytes()).toString('hex'),
            drepTargetType,
            drepHashHex,
            drepBech32,
          });
          requiresStakingKeyWitness = true;
        }
      } else {
        unsupportedCertificates.push({
          kind,
          label: getCertificateKindLabel(kind),
        });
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
    unsupportedCertificates,
    hasUnsupportedCertificates: unsupportedCertificates.length > 0,
    withdrawals,
    requiresStakingKeyWitness,
  };
}