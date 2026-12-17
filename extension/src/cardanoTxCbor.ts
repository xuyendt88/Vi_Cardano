import { blake2b } from '@noble/hashes/blake2.js';
import type { CardanoNetwork } from './bech32Address.ts';
import {
  decodeBech32,
  encodeBech32,
  inspectCardanoAddressBech32,
} from './bech32Address.ts';
import type {
  ProtocolParamsInput,
  RawTxQrPayload,
  UtxoAssetItem,
  UtxoInputItem,
  WitnessPathDescriptor,
} from '../../src/core/transaction.ts';
import { verifyVkeyWitnessIntegrity } from '../../src/security/ed25519NonceGuard.ts';

export type ExtensionStakingAction =
  | { kind: 'REGISTER'; stakeKeyHashHex: string }
  | { kind: 'DEREGISTER'; stakeKeyHashHex: string }
  | { kind: 'DELEGATE'; stakeKeyHashHex: string; poolIdOrHashHex: string }
  | { kind: 'VOTE_DELEGATE'; stakeKeyHashHex: string; drepTarget: string }
  | { kind: 'WITHDRAW'; rewardAddressBech32: string; amountLovelace: string };

export interface BuildExtensionRawTxParams {
  network: CardanoNetwork;
  changeAddress: string;
  utxos: UtxoInputItem[];
  outputs: Array<{
    recipientAddress: string;
    amountLovelace: string;
    assets?: UtxoAssetItem[];
  }>;
  protocolParams: ProtocolParamsInput;
  ttlSlot: number;
  stakingAction?: ExtensionStakingAction;
  /**
   * Bản đồ địa chỉ -> đường dẫn CIP-1852 (role 0/1, addressIndex) để tự động tính requiredWitnessPaths.
   */
  addressPathMap?: Record<string, WitnessPathDescriptor>;
}

export interface SignedQrCheckResult {
  valid: boolean;
  network?: CardanoNetwork;
  signedTxHex?: string;
  txHashHex?: string;
  witnessCount?: number;
  reason?: string;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || (clean.length > 0 && !/^[0-9a-f]+$/.test(clean))) {
    throw new Error(`INVALID_HEX: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function cborHeader(majorType: number, lenOrVal: number | bigint): Uint8Array {
  const val = typeof lenOrVal === 'bigint' ? lenOrVal : BigInt(lenOrVal);
  if (val < 0n) throw new Error('CBOR_NEGATIVE_UNSUPPORTED');
  const mt = majorType << 5;
  if (val < 24n) {
    return new Uint8Array([mt | Number(val)]);
  }
  if (val <= 0xffn) {
    return new Uint8Array([mt | 24, Number(val)]);
  }
  if (val <= 0xffffn) {
    const v = Number(val);
    return new Uint8Array([mt | 25, (v >>> 8) & 0xff, v & 0xff]);
  }
  if (val <= 0xffffffffn) {
    const v = Number(val);
    return new Uint8Array([
      mt | 26,
      (v >>> 24) & 0xff,
      (v >>> 16) & 0xff,
      (v >>> 8) & 0xff,
      v & 0xff,
    ]);
  }
  const buf = new Uint8Array(9);
  buf[0] = mt | 27;
  let rem = val;
  for (let i = 8; i >= 1; i--) {
    buf[i] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  return buf;
}

function cborUint(val: number | bigint): Uint8Array {
  return cborHeader(0, val);
}

function cborBytes(bytes: Uint8Array): Uint8Array {
  return concatBytes(cborHeader(2, bytes.length), bytes);
}

function cborArray(items: Uint8Array[]): Uint8Array {
  return concatBytes(cborHeader(4, items.length), ...items);
}

function cborMap(entries: Array<[Uint8Array, Uint8Array]>): Uint8Array {
  const parts: Uint8Array[] = [cborHeader(5, entries.length)];
  for (const [k, v] of entries) {
    parts.push(k, v);
  }
  return concatBytes(...parts);
}

const CBOR_TRUE = new Uint8Array([0xf5]);
const CBOR_NULL = new Uint8Array([0xf6]);

function compareBytesLex(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

interface AssetBucket {
  policyIdBytes: Uint8Array;
  assets: Map<string, { nameBytes: Uint8Array; amount: bigint }>;
}

function encodeOutputCbor(
  addressBytes: Uint8Array,
  coinLovelace: bigint,
  multiAssetMap?: Map<string, AssetBucket>
): Uint8Array {
  const addrCbor = cborBytes(addressBytes);
  const coinCbor = cborUint(coinLovelace);

  if (!multiAssetMap || multiAssetMap.size === 0) {
    return cborArray([addrCbor, coinCbor]);
  }

  const sortedPolicies = Array.from(multiAssetMap.values()).sort((a, b) =>
    compareBytesLex(a.policyIdBytes, b.policyIdBytes)
  );
  const policyEntries: Array<[Uint8Array, Uint8Array]> = [];
  for (const bucket of sortedPolicies) {
    const sortedAssets = Array.from(bucket.assets.values()).sort((a, b) =>
      compareBytesLex(a.nameBytes, b.nameBytes)
    );
    const assetEntries: Array<[Uint8Array, Uint8Array]> = sortedAssets.map((a) => [
      cborBytes(a.nameBytes),
      cborUint(a.amount),
    ]);
    policyEntries.push([cborBytes(bucket.policyIdBytes), cborMap(assetEntries)]);
  }

  const valueCbor = cborArray([coinCbor, cborMap(policyEntries)]);
  return cborArray([addrCbor, valueCbor]);
}

function addUtxoAssetsToMap(
  target: Map<string, AssetBucket>,
  utxo: UtxoInputItem
): void {
  if (!utxo.assets) return;
  for (const a of utxo.assets) {
    const policyHex = a.policyIdHex.trim().toLowerCase();
    const assetHex = a.assetNameHex.trim().toLowerCase();
    const qty = BigInt(a.amount.trim());
    if (qty <= 0n) continue;

    let bucket = target.get(policyHex);
    if (!bucket) {
      bucket = {
        policyIdBytes: hexToBytes(policyHex),
        assets: new Map(),
      };
      target.set(policyHex, bucket);
    }
    const existing = bucket.assets.get(assetHex);
    if (existing) {
      existing.amount += qty;
    } else {
      bucket.assets.set(assetHex, {
        nameBytes: hexToBytes(assetHex),
        amount: qty,
      });
    }
  }
}

export function normalizePoolKeyHashHex(poolInput: string): string {
  const raw = poolInput.trim();
  if (/^[0-9a-f]{56}$/i.test(raw)) {
    return raw.toLowerCase();
  }
  if (raw.startsWith('pool1')) {
    const decoded = decodeBech32(raw);
    if (!decoded || decoded.hrp !== 'pool' || decoded.bytes.length !== 28) {
      throw new Error('INVALID_POOL_ID: Pool ID Bech32 (pool1...) không hợp lệ.');
    }
    return bytesToHex(decoded.bytes);
  }
  throw new Error('INVALID_POOL_ID: Pool ID phải là pool1... hoặc hex 56 ký tự.');
}

export interface NormalizedDRepTarget {
  drepTargetType: 'ABSTAIN' | 'NO_CONFIDENCE' | 'KEY_HASH' | 'SCRIPT_HASH';
  drepHashHex?: string;
  drepBech32?: string;
}

export function normalizeDRepTargetPure(drepInput: string): NormalizedDRepTarget {
  const raw = drepInput.trim();
  if (!raw) {
    throw new Error('EMPTY_DREP_TARGET: Chưa nhập DRep ID hoặc chọn Abstain/No Confidence.');
  }
  const upper = raw.toUpperCase();
  if (upper === 'ABSTAIN' || upper === 'ALWAYS_ABSTAIN') {
    return { drepTargetType: 'ABSTAIN' };
  }
  if (upper === 'NO_CONFIDENCE' || upper === 'ALWAYS_NO_CONFIDENCE') {
    return { drepTargetType: 'NO_CONFIDENCE' };
  }
  if (/^[0-9a-f]{56}$/i.test(raw)) {
    const hex = raw.toLowerCase();
    return {
      drepTargetType: 'KEY_HASH',
      drepHashHex: hex,
      drepBech32: encodeBech32('drep', hexToBytes(hex)),
    };
  }
  if (raw.startsWith('drep1') || raw.startsWith('drep_script1')) {
    const decoded = decodeBech32(raw);
    if (!decoded) {
      throw new Error('INVALID_DREP_ID: DRep Bech32 không hợp lệ.');
    }
    if (decoded.hrp === 'drep_script' && decoded.bytes.length === 28) {
      return {
        drepTargetType: 'SCRIPT_HASH',
        drepHashHex: bytesToHex(decoded.bytes),
        drepBech32: raw.toLowerCase(),
      };
    }
    if (decoded.hrp === 'drep' && decoded.bytes.length === 28) {
      return {
        drepTargetType: 'KEY_HASH',
        drepHashHex: bytesToHex(decoded.bytes),
        drepBech32: raw.toLowerCase(),
      };
    }
    if (decoded.hrp === 'drep' && decoded.bytes.length === 29) {
      const hdr = decoded.bytes[0];
      const hashBytes = decoded.bytes.slice(1);
      const isScript = (hdr & 0x0f) === 3 || hdr === 0x23;
      return {
        drepTargetType: isScript ? 'SCRIPT_HASH' : 'KEY_HASH',
        drepHashHex: bytesToHex(hashBytes),
        drepBech32: raw.toLowerCase(),
      };
    }
  }
  throw new Error(
    'INVALID_DREP_ID: DRep phải là ABSTAIN, NO_CONFIDENCE, drep1... / drep_script1... hoặc hex 56 ký tự.'
  );
}

function addAssetItemToBucketMap(
  target: Map<string, AssetBucket>,
  policyIdHex: string,
  assetNameHex: string,
  qty: bigint
): void {
  if (qty <= 0n) return;
  const policyHex = policyIdHex.trim().toLowerCase();
  const assetHex = assetNameHex.trim().toLowerCase();
  if (!/^[0-9a-f]{56}$/.test(policyHex)) {
    throw new Error(`INVALID_POLICY_ID: ${policyIdHex}`);
  }
  if (assetHex.length > 64 || (assetHex.length > 0 && !/^[0-9a-f]+$/.test(assetHex)) || assetHex.length % 2 !== 0) {
    throw new Error(`INVALID_ASSET_NAME_HEX: ${assetNameHex}`);
  }
  let bucket = target.get(policyHex);
  if (!bucket) {
    bucket = {
      policyIdBytes: hexToBytes(policyHex),
      assets: new Map(),
    };
    target.set(policyHex, bucket);
  }
  const existing = bucket.assets.get(assetHex);
  if (existing) {
    existing.amount += qty;
  } else {
    bucket.assets.set(assetHex, {
      nameBytes: hexToBytes(assetHex),
      amount: qty,
    });
  }
}

function computeRemainingChangeAssets(
  selectedAssets: Map<string, AssetBucket>,
  outgoingAssets: Map<string, AssetBucket>
): Map<string, AssetBucket> | null {
  const remaining = new Map<string, AssetBucket>();
  for (const [policyHex, bucket] of selectedAssets.entries()) {
    const outBucket = outgoingAssets.get(policyHex);
    for (const [assetHex, item] of bucket.assets.entries()) {
      const outQty = outBucket?.assets.get(assetHex)?.amount ?? 0n;
      const diff = item.amount - outQty;
      if (diff < 0n) return null;
      if (diff > 0n) {
        addAssetItemToBucketMap(remaining, policyHex, assetHex, diff);
      }
    }
  }
  // Kiểm tra trường hợp outgoingAssets có policy không tồn tại trong selectedAssets
  for (const [policyHex, outBucket] of outgoingAssets.entries()) {
    const selBucket = selectedAssets.get(policyHex);
    for (const [assetHex, outItem] of outBucket.assets.entries()) {
      const selQty = selBucket?.assets.get(assetHex)?.amount ?? 0n;
      if (selQty < outItem.amount) return null;
    }
  }
  return remaining;
}

function minUtxoForOutput(
  outputCbor: Uint8Array,
  coinsPerUtxoByte: bigint
): bigint {
  return (160n + BigInt(outputCbor.length)) * coinsPerUtxoByte;
}

function encodeUnsignedTransaction(
  selectedUtxos: UtxoInputItem[],
  encodedOutputs: Uint8Array[],
  feeLovelace: bigint,
  ttlSlot: number,
  encodedCerts?: Uint8Array[],
  encodedWithdrawals?: Array<[Uint8Array, Uint8Array]>
): { txBodyBytes: Uint8Array; unsignedTxBytes: Uint8Array } {
  const inputEntries = selectedUtxos.map((u) => {
    const hashBytes = hexToBytes(u.txHashHex.trim().toLowerCase());
    if (hashBytes.length !== 32) {
      throw new Error(`INVALID_UTXO_HASH: ${u.txHashHex}`);
    }
    return cborArray([cborBytes(hashBytes), cborUint(u.index)]);
  });

  const bodyEntries: Array<[Uint8Array, Uint8Array]> = [
    [cborUint(0), cborArray(inputEntries)],
    [cborUint(1), cborArray(encodedOutputs)],
    [cborUint(2), cborUint(feeLovelace)],
    [cborUint(3), cborUint(ttlSlot)],
  ];

  if (encodedCerts && encodedCerts.length > 0) {
    bodyEntries.push([cborUint(4), cborArray(encodedCerts)]);
  }
  if (encodedWithdrawals && encodedWithdrawals.length > 0) {
    bodyEntries.push([cborUint(5), cborMap(encodedWithdrawals)]);
  }

  const txBodyBytes = cborMap(bodyEntries);
  const emptyWitnessSet = cborMap([]);
  const unsignedTxBytes = cborArray([
    txBodyBytes,
    emptyWitnessSet,
    CBOR_TRUE,
    CBOR_NULL,
  ]);
  return { txBodyBytes, unsignedTxBytes };
}

/**
 * Dựng giao dịch Cardano chưa ký (CBOR thuần JS cho MV3 Extension).
 */
export function buildExtensionRawTransaction(
  params: BuildExtensionRawTxParams
): RawTxQrPayload {
  const changeCheck = inspectCardanoAddressBech32(params.changeAddress, params.network);
  if (!changeCheck.valid) {
    throw new Error(
      `INVALID_CHANGE_ADDRESS: ${changeCheck.reason ?? params.changeAddress}`
    );
  }
  const changeAddrDecoded = decodeBech32(params.changeAddress.trim());
  if (!changeAddrDecoded) {
    throw new Error('INVALID_CHANGE_ADDRESS: Không giải mã được Bech32.');
  }

  if (!params.utxos || params.utxos.length === 0) {
    throw new Error('NO_UTXOS_AVAILABLE: Chưa có UTXO để dựng giao dịch.');
  }
  if (!Number.isInteger(params.ttlSlot) || params.ttlSlot <= 0) {
    throw new Error('INVALID_TTL_SLOT: TTL Slot phải là số nguyên dương.');
  }

  const minFeeA = BigInt(params.protocolParams.minFeeA);
  const minFeeB = BigInt(params.protocolParams.minFeeB);
  const keyDeposit = BigInt(params.protocolParams.keyDepositLovelace);
  const coinsPerUtxoByte = BigInt(params.protocolParams.coinsPerUtxoByte);

  const explicitOutputs: Array<{ bytes: Uint8Array; coin: bigint }> = [];
  let outgoingAda = 0n;
  const outgoingAssets = new Map<string, AssetBucket>();

  for (const out of params.outputs) {
    const outCheck = inspectCardanoAddressBech32(out.recipientAddress, params.network);
    if (!outCheck.valid) {
      throw new Error(
        `INVALID_RECIPIENT_ADDRESS: ${outCheck.reason ?? out.recipientAddress}`
      );
    }
    const decodedOut = decodeBech32(out.recipientAddress.trim());
    if (!decodedOut) {
      throw new Error('INVALID_RECIPIENT_ADDRESS: Không giải mã được địa chỉ nhận.');
    }
    const coin = BigInt(out.amountLovelace.trim());
    if (coin <= 0n) {
      throw new Error('INVALID_OUTPUT_AMOUNT: Số ADA gửi phải lớn hơn 0.');
    }

    const outAssetMap = new Map<string, AssetBucket>();
    if (out.assets && out.assets.length > 0) {
      for (const a of out.assets) {
        const cleanAmt = a.amount.trim();
        if (!/^\d+$/.test(cleanAmt) || BigInt(cleanAmt) <= 0n) {
          throw new Error(`INVALID_ASSET_AMOUNT: Số lượng token không hợp lệ (${a.amount}).`);
        }
        const qty = BigInt(cleanAmt);
        addAssetItemToBucketMap(outAssetMap, a.policyIdHex, a.assetNameHex, qty);
        addAssetItemToBucketMap(outgoingAssets, a.policyIdHex, a.assetNameHex, qty);
      }
    }

    const outCbor = encodeOutputCbor(decodedOut.bytes, coin, outAssetMap);
    const minReq = minUtxoForOutput(outCbor, coinsPerUtxoByte);
    if (coin < minReq) {
      throw new Error(
        `OUTPUT_BELOW_MIN_UTXO: Output phải tối thiểu ${minReq.toString()} lovelace (~${(
          Number(minReq) / 1_000_000
        ).toFixed(3)} ADA).`
      );
    }
    explicitOutputs.push({ bytes: outCbor, coin });
    outgoingAda += coin;
  }

  let depositDelta = 0n; // +keyDeposit khi REGISTER, -keyDeposit khi DEREGISTER
  let withdrawalAmount = 0n;
  let requiresStakingKey = false;
  const encodedCerts: Uint8Array[] = [];
  const encodedWithdrawals: Array<[Uint8Array, Uint8Array]> = [];

  if (params.stakingAction) {
    const act = params.stakingAction;
    if (act.kind === 'REGISTER') {
      const skHash = hexToBytes(act.stakeKeyHashHex);
      if (skHash.length !== 28) throw new Error('INVALID_STAKE_KEY_HASH');
      encodedCerts.push(cborArray([cborUint(0), cborArray([cborUint(0), cborBytes(skHash)])]));
      depositDelta = keyDeposit;
    } else if (act.kind === 'DEREGISTER') {
      const skHash = hexToBytes(act.stakeKeyHashHex);
      if (skHash.length !== 28) throw new Error('INVALID_STAKE_KEY_HASH');
      encodedCerts.push(cborArray([cborUint(1), cborArray([cborUint(0), cborBytes(skHash)])]));
      depositDelta = -keyDeposit;
      requiresStakingKey = true;
    } else if (act.kind === 'DELEGATE') {
      const skHash = hexToBytes(act.stakeKeyHashHex);
      if (skHash.length !== 28) throw new Error('INVALID_STAKE_KEY_HASH');
      const poolHash = hexToBytes(normalizePoolKeyHashHex(act.poolIdOrHashHex));
      encodedCerts.push(
        cborArray([
          cborUint(2),
          cborArray([cborUint(0), cborBytes(skHash)]),
          cborBytes(poolHash),
        ])
      );
      requiresStakingKey = true;
    } else if (act.kind === 'VOTE_DELEGATE') {
      const skHash = hexToBytes(act.stakeKeyHashHex);
      if (skHash.length !== 28) throw new Error('INVALID_STAKE_KEY_HASH');
      const drepNorm = normalizeDRepTargetPure(act.drepTarget);
      let drepCbor: Uint8Array;
      if (drepNorm.drepTargetType === 'ABSTAIN') {
        drepCbor = cborArray([cborUint(2)]);
      } else if (drepNorm.drepTargetType === 'NO_CONFIDENCE') {
        drepCbor = cborArray([cborUint(3)]);
      } else if (drepNorm.drepTargetType === 'KEY_HASH' && drepNorm.drepHashHex) {
        drepCbor = cborArray([cborUint(0), cborBytes(hexToBytes(drepNorm.drepHashHex))]);
      } else if (drepNorm.drepTargetType === 'SCRIPT_HASH' && drepNorm.drepHashHex) {
        drepCbor = cborArray([cborUint(1), cborBytes(hexToBytes(drepNorm.drepHashHex))]);
      } else {
        throw new Error('INVALID_DREP_TARGET');
      }
      encodedCerts.push(
        cborArray([
          cborUint(9),
          cborArray([cborUint(0), cborBytes(skHash)]),
          drepCbor,
        ])
      );
      requiresStakingKey = true;
    } else if (act.kind === 'WITHDRAW') {
      const wdCheck = inspectCardanoAddressBech32(act.rewardAddressBech32, params.network);
      if (!wdCheck.valid || wdCheck.kind !== 'REWARD') {
        throw new Error('INVALID_REWARD_ADDRESS: Stake/Reward address không hợp lệ.');
      }
      const wdDecoded = decodeBech32(act.rewardAddressBech32.trim());
      if (!wdDecoded) throw new Error('INVALID_REWARD_ADDRESS');
      const coin = BigInt(act.amountLovelace.trim());
      if (coin <= 0n) throw new Error('INVALID_WITHDRAWAL_AMOUNT');
      encodedWithdrawals.push([cborBytes(wdDecoded.bytes), cborUint(coin)]);
      withdrawalAmount = coin;
      requiresStakingKey = true;
    }
  }

  // Khi gửi kèm token, ưu tiên UTXO chứa token cần gửi trước; ngược lại ưu tiên UTXO ADA thuần
  const sortedUtxos = [...params.utxos].sort((a, b) => {
    const scoreMatchingAssets = (u: UtxoInputItem): number => {
      if (outgoingAssets.size === 0 || !u.assets) return 0;
      let hits = 0;
      for (const item of u.assets) {
        const b = outgoingAssets.get(item.policyIdHex.trim().toLowerCase());
        if (b?.assets.has(item.assetNameHex.trim().toLowerCase())) hits++;
      }
      return hits;
    };
    const aHits = scoreMatchingAssets(a);
    const bHits = scoreMatchingAssets(b);
    if (aHits !== bHits) return bHits - aHits;

    const aHasAssets = Boolean(a.assets && a.assets.length > 0);
    const bHasAssets = Boolean(b.assets && b.assets.length > 0);
    if (aHasAssets !== bHasAssets) return aHasAssets ? 1 : -1;
    const diff = BigInt(b.coinLovelace) - BigInt(a.coinLovelace);
    return diff > 0n ? 1 : diff < 0n ? -1 : 0;
  });

  const selected: UtxoInputItem[] = [];
  let selectedAda = 0n;
  const selectedAssets = new Map<string, AssetBucket>();

  // Thêm tối thiểu 1 UTXO và tăng dần cho tới khi đủ trả outputs + assets + deposit + fee + minUTxO change
  for (const utxo of sortedUtxos) {
    selected.push(utxo);
    selectedAda += BigInt(utxo.coinLovelace);
    addUtxoAssetsToMap(selectedAssets, utxo);

    const changeAssets = computeRemainingChangeAssets(selectedAssets, outgoingAssets);
    if (changeAssets === null) {
      continue;
    }

    let fee = 200_000n;
    let builtOk = false;
    let finalChangeOutput: Uint8Array | null = null;
    let finalFee = fee;

    const uniqueInputSources = new Set(
      selected.map((u) => {
        const cleanUAddr = u.address.trim();
        const mapped = params.addressPathMap?.[cleanUAddr];
        return mapped ? `${mapped.role}/${mapped.addressIndex}` : cleanUAddr;
      })
    );
    const expectedWitnessCount =
      Math.max(1, uniqueInputSources.size) + (requiresStakingKey ? 1 : 0);

    for (let round = 0; round < 5; round++) {
      const availableForChange =
        selectedAda + withdrawalAmount - outgoingAda - depositDelta - fee;
      if (availableForChange < 0n) {
        builtOk = false;
        break;
      }

      let outputsCbor = explicitOutputs.map((o) => o.bytes);
      finalChangeOutput = null;

      if (availableForChange > 0n || changeAssets.size > 0) {
        const candidateChange = encodeOutputCbor(
          changeAddrDecoded.bytes,
          availableForChange,
          changeAssets
        );
        const minChange = minUtxoForOutput(candidateChange, coinsPerUtxoByte);
        if (availableForChange < minChange) {
          if (changeAssets.size === 0 && availableForChange <= 1_000_000n) {
            // Change quá nhỏ không đủ minUTxO -> dồn vào fee nếu không chứa native assets
            finalFee = fee + availableForChange;
          } else {
            builtOk = false;
            break;
          }
        } else {
          finalChangeOutput = candidateChange;
          outputsCbor = [...outputsCbor, candidateChange];
          finalFee = fee;
        }
      } else {
        finalFee = fee;
      }

      const { unsignedTxBytes } = encodeUnsignedTransaction(
        selected,
        outputsCbor,
        finalFee,
        params.ttlSlot,
        encodedCerts,
        encodedWithdrawals
      );

      // Cộng thêm dung lượng witness sẽ được Ví Lạnh ký vào (mỗi witness ~103 bytes + map overhead)
      const estimatedSignedSize =
        BigInt(unsignedTxBytes.length) + BigInt(expectedWitnessCount * 103 + 8);
      const requiredFee = minFeeA * estimatedSignedSize + minFeeB;

      if (finalFee >= requiredFee) {
        builtOk = true;
        break;
      }
      fee = requiredFee + 2000n;
    }

    if (builtOk) {
      const finalOutputs = finalChangeOutput
        ? [...explicitOutputs.map((o) => o.bytes), finalChangeOutput]
        : explicitOutputs.map((o) => o.bytes);

      const { txBodyBytes, unsignedTxBytes } = encodeUnsignedTransaction(
        selected,
        finalOutputs,
        finalFee,
        params.ttlSlot,
        encodedCerts,
        encodedWithdrawals
      );

      const maxTxSize = BigInt(params.protocolParams.maxTxSize || 16384);
      if (BigInt(unsignedTxBytes.length) > maxTxSize) {
        throw new Error('TX_EXCEEDS_MAX_SIZE: Giao dịch vượt quá giới hạn kích thước mạng.');
      }

      const txBodyHash = blake2b(txBodyBytes, { dkLen: 32 });
      const requiredWitnessPaths: WitnessPathDescriptor[] = [];
      const seenPaths = new Set<string>();
      const pushPath = (role: 0 | 1 | 2, addressIndex: number) => {
        const key = `${role}/${addressIndex}`;
        if (!seenPaths.has(key)) {
          seenPaths.add(key);
          requiredWitnessPaths.push({ role, addressIndex });
        }
      };
      if (params.addressPathMap) {
        for (const u of selected) {
          const mapped = params.addressPathMap[u.address.trim()];
          if (mapped) {
            pushPath(mapped.role, mapped.addressIndex);
          }
        }
      }
      if (requiresStakingKey) {
        pushPath(2, 0);
      }

      return {
        kind: 'CARDANO_RAW_TX',
        network: params.network,
        rawTxHex: bytesToHex(unsignedTxBytes),
        txBodyHashHex: bytesToHex(txBodyHash),
        feeLovelace: finalFee.toString(),
        ttlSlot: params.ttlSlot,
        createdAtIso: new Date().toISOString(),
        ...(requiredWitnessPaths.length > 0 ? { requiredWitnessPaths } : {}),
      };
    }
  }

  throw new Error('INSUFFICIENT_FUNDS: Không đủ tADA/ADA trong UTXO để trả giao dịch, phí và minUTxO.');
}

// ============================================================================
// Pure-JS CBOR Slice Reader (Xác thực QR2 CARDANO_SIGNED_TX trên Extension)
// ============================================================================

function readCborHeader(
  buf: Uint8Array,
  offset: number
): { majorType: number; addInfo: number; value: number; nextOffset: number } {
  if (offset >= buf.length) throw new Error('CBOR_EOF');
  const first = buf[offset];
  const majorType = (first >>> 5) & 0x07;
  const addInfo = first & 0x1f;
  let pos = offset + 1;

  if (addInfo < 24) {
    return { majorType, addInfo, value: addInfo, nextOffset: pos };
  }
  if (addInfo === 24) {
    if (pos + 1 > buf.length) throw new Error('CBOR_EOF');
    return { majorType, addInfo, value: buf[pos], nextOffset: pos + 1 };
  }
  if (addInfo === 25) {
    if (pos + 2 > buf.length) throw new Error('CBOR_EOF');
    const val = (buf[pos] << 8) | buf[pos + 1];
    return { majorType, addInfo, value: val, nextOffset: pos + 2 };
  }
  if (addInfo === 26) {
    if (pos + 4 > buf.length) throw new Error('CBOR_EOF');
    const val =
      ((buf[pos] << 24) >>> 0) +
      (buf[pos + 1] << 16) +
      (buf[pos + 2] << 8) +
      buf[pos + 3];
    return { majorType, addInfo, value: val, nextOffset: pos + 4 };
  }
  if (addInfo === 27) {
    if (pos + 8 > buf.length) throw new Error('CBOR_EOF');
    let big = 0n;
    for (let i = 0; i < 8; i++) {
      big = (big << 8n) | BigInt(buf[pos + i]);
    }
    return { majorType, addInfo, value: Number(big), nextOffset: pos + 8 };
  }
  throw new Error('CBOR_INDEFINITE_UNSUPPORTED');
}

const MAX_CBOR_DEPTH = 64;

function skipCborItem(buf: Uint8Array, offset: number, depth = 0): number {
  if (depth > MAX_CBOR_DEPTH) {
    throw new Error('CBOR_MAX_DEPTH_EXCEEDED');
  }
  const { majorType, value, nextOffset } = readCborHeader(buf, offset);
  let pos = nextOffset;
  if (majorType === 0 || majorType === 1 || majorType === 7) {
    return pos;
  }
  if (majorType === 2 || majorType === 3) {
    if (!Number.isSafeInteger(value) || value < 0 || value > buf.length - pos) {
      throw new Error('CBOR_EOF');
    }
    return pos + value;
  }
  if (majorType === 4) {
    if (!Number.isSafeInteger(value) || value < 0 || value > buf.length - pos) {
      throw new Error('CBOR_EOF');
    }
    for (let i = 0; i < value; i++) {
      pos = skipCborItem(buf, pos, depth + 1);
    }
    return pos;
  }
  if (majorType === 5) {
    if (!Number.isSafeInteger(value) || value < 0 || value * 2 > buf.length - pos) {
      throw new Error('CBOR_EOF');
    }
    for (let i = 0; i < value; i++) {
      pos = skipCborItem(buf, pos, depth + 1);
      pos = skipCborItem(buf, pos, depth + 1);
    }
    return pos;
  }
  if (majorType === 6) {
    return skipCborItem(buf, pos, depth + 1);
  }
  throw new Error('CBOR_UNKNOWN_MAJOR');
}

export interface VkeyWitnessEntry {
  vkeyBytes: Uint8Array;
  signatureBytes: Uint8Array;
}

function extractVkeyWitnessEntries(
  buf: Uint8Array,
  witnessStart: number
): VkeyWitnessEntry[] {
  const { majorType, value: mapLen, nextOffset } = readCborHeader(buf, witnessStart);
  if (majorType !== 5) {
    throw new Error('INVALID_WITNESS_SET_CBOR');
  }

  let pos = nextOffset;
  for (let i = 0; i < mapLen; i++) {
    const keyHdr = readCborHeader(buf, pos);
    const valStart = keyHdr.nextOffset;
    if (keyHdr.majorType === 0 && keyHdr.value === 0) {
      let arrPos = valStart;
      let arrHdr = readCborHeader(buf, arrPos);
      // Tag 258 (non-empty set) in Conway if present
      if (arrHdr.majorType === 6) {
        arrPos = arrHdr.nextOffset;
        arrHdr = readCborHeader(buf, arrPos);
      }
      if (arrHdr.majorType !== 4) {
        throw new Error('INVALID_VKEY_WITNESSES');
      }
      const entries: VkeyWitnessEntry[] = [];
      let itemPos = arrHdr.nextOffset;
      for (let j = 0; j < arrHdr.value; j++) {
        const pairHdr = readCborHeader(buf, itemPos);
        if (pairHdr.majorType !== 4 || pairHdr.value !== 2) {
          throw new Error('INVALID_VKEY_WITNESS_ENTRY');
        }
        const vkeyHdr = readCborHeader(buf, pairHdr.nextOffset);
        if (vkeyHdr.majorType !== 2 || vkeyHdr.value !== 32) {
          throw new Error('INVALID_VKEY_LENGTH');
        }
        const vkeyBytes = buf.slice(vkeyHdr.nextOffset, vkeyHdr.nextOffset + 32);
        const sigHdr = readCborHeader(buf, vkeyHdr.nextOffset + vkeyHdr.value);
        if (sigHdr.majorType !== 2 || sigHdr.value !== 64) {
          throw new Error('INVALID_SIG_LENGTH');
        }
        const signatureBytes = buf.slice(sigHdr.nextOffset, sigHdr.nextOffset + 64);
        entries.push({ vkeyBytes, signatureBytes });
        itemPos = sigHdr.nextOffset + sigHdr.value;
      }
      return entries;
    }
    pos = skipCborItem(buf, valStart);
  }

  return [];
}

function countVkeyWitnessesInWitnessMap(
  buf: Uint8Array,
  witnessStart: number
): number {
  return extractVkeyWitnessEntries(buf, witnessStart).length;
}

function toArrayBufferViewBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.length));
  copy.set(bytes);
  return copy;
}

/**
 * Xác minh toán học toàn bộ chữ ký Ed25519 trong Signed Tx bằng WebCrypto API chuẩn trình duyệt / Node.
 */
export async function verifySignedTxWitnessesWebCrypto(
  signedTxHex: string
): Promise<{
  valid: boolean;
  txHashHex: string;
  witnessCount: number;
  reason?: string;
}> {
  const cleanHex = signedTxHex.trim().toLowerCase();
  if (!cleanHex || cleanHex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(cleanHex)) {
    return { valid: false, txHashHex: '', witnessCount: 0, reason: 'INVALID_SIGNED_TX_HEX' };
  }

  let txBytes: Uint8Array;
  let bodySlice: Uint8Array;
  let txHashBytes: Uint8Array;
  let entries: VkeyWitnessEntry[];
  try {
    txBytes = hexToBytes(cleanHex);
    const top = readCborHeader(txBytes, 0);
    if (top.majorType !== 4 || top.value < 2 || top.value > 4) {
      return { valid: false, txHashHex: '', witnessCount: 0, reason: 'INVALID_SIGNED_TX_CBOR' };
    }
    const bodyStart = top.nextOffset;
    const bodyEnd = skipCborItem(txBytes, bodyStart);
    bodySlice = txBytes.slice(bodyStart, bodyEnd);
    txHashBytes = blake2b(bodySlice, { dkLen: 32 });
    entries = extractVkeyWitnessEntries(txBytes, bodyEnd);
  } catch (err) {
    return {
      valid: false,
      txHashHex: '',
      witnessCount: 0,
      reason: err instanceof Error ? err.message : 'CBOR_PARSE_ERROR',
    };
  }

  const txHashHex = bytesToHex(txHashBytes);
  if (entries.length === 0) {
    return {
      valid: false,
      txHashHex,
      witnessCount: 0,
      reason: 'NO_VKEY_WITNESS_FOUND',
    };
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return {
      valid: false,
      txHashHex,
      witnessCount: entries.length,
      reason: 'WEBCRYPTO_UNAVAILABLE: Môi trường không có crypto.subtle để xác minh Ed25519.',
    };
  }

  const msgBuf = toArrayBufferViewBytes(txHashBytes);
  const seenNonceOwnerByR = new Map<string, string>();
  for (let i = 0; i < entries.length; i++) {
    try {
      const pubKey = await subtle.importKey(
        'raw',
        toArrayBufferViewBytes(entries[i].vkeyBytes),
        { name: 'Ed25519' },
        false,
        ['verify']
      );
      const ok = await subtle.verify(
        'Ed25519',
        pubKey,
        toArrayBufferViewBytes(entries[i].signatureBytes),
        msgBuf
      );
      if (!ok) {
        return {
          valid: false,
          txHashHex,
          witnessCount: entries.length,
          reason: `ED25519_VERIFY_FAILED: Chữ ký witness #${i} không hợp lệ với TxHash.`,
        };
      }
      try {
        verifyVkeyWitnessIntegrity({
          txBodyHashBytes: txHashBytes,
          signatureBytes: entries[i].signatureBytes,
          vkeyPublicKeyHex: bytesToHex(entries[i].vkeyBytes),
          verifySignatureFn: () => ok,
          seenNonceOwnerByR,
        });
      } catch (integrityErr) {
        return {
          valid: false,
          txHashHex,
          witnessCount: entries.length,
          reason: integrityErr instanceof Error ? integrityErr.message : String(integrityErr),
        };
      }
    } catch (err) {
      return {
        valid: false,
        txHashHex,
        witnessCount: entries.length,
        reason: `WEBCRYPTO_ED25519_ERROR: ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }
  }

  return {
    valid: true,
    txHashHex,
    witnessCount: entries.length,
  };
}

/**
 * Xác thực độc lập QR 2 (`CARDANO_SIGNED_TX`) bằng CBOR thuần JS & Blake2b-256.
 */
export function inspectExtensionSignedQr(
  rawQrText: string,
  options: {
    expectedNetwork?: CardanoNetwork;
    expectedTxBodyHashHex?: string;
  } = {}
): SignedQrCheckResult {
  const trimmed = rawQrText.trim();
  if (!trimmed) {
    return { valid: false, reason: 'Dữ liệu QR 2 đang trống.' };
  }

  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(trimmed) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { valid: false, reason: 'QR 2 không phải JSON object hợp lệ.' };
    }
    parsed = raw as Record<string, unknown>;
  } catch {
    return { valid: false, reason: 'Không parse được JSON của QR 2.' };
  }

  if (parsed.kind !== 'CARDANO_SIGNED_TX') {
    return {
      valid: false,
      reason: `Loại QR không đúng: ${String(parsed.kind ?? 'undefined')}, cần CARDANO_SIGNED_TX.`,
    };
  }

  const network = parsed.network;
  if (network !== 'mainnet' && network !== 'testnet') {
    return { valid: false, reason: 'Trường network trong QR 2 không hợp lệ.' };
  }
  if (options.expectedNetwork && network !== options.expectedNetwork) {
    return {
      valid: false,
      network,
      reason: `QR 2 thuộc mạng ${network}, không khớp mạng đang chọn (${options.expectedNetwork}).`,
    };
  }

  const signedTxHex = typeof parsed.signedTxHex === 'string' ? parsed.signedTxHex.trim() : '';
  if (!signedTxHex || signedTxHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(signedTxHex)) {
    return { valid: false, network, reason: 'Thiếu hoặc sai hex signedTxHex.' };
  }

  try {
    const txBytes = hexToBytes(signedTxHex);
    const topHdr = readCborHeader(txBytes, 0);
    if (topHdr.majorType !== 4 || topHdr.value !== 4) {
      return {
        valid: false,
        network,
        reason: 'Cấu trúc CBOR Signed Tx không phải mảng 4 phần tử.',
      };
    }

    const bodyStart = topHdr.nextOffset;
    const bodyEnd = skipCborItem(txBytes, bodyStart);
    const bodySlice = txBytes.slice(bodyStart, bodyEnd);
    const computedTxHashHex = bytesToHex(blake2b(bodySlice, { dkLen: 32 }));

    verifySignedTxBodyNetworks(txBytes, bodyStart, options.expectedNetwork ?? network);

    const witnessCount = countVkeyWitnessesInWitnessMap(txBytes, bodyEnd);
    if (witnessCount === 0) {
      return {
        valid: false,
        network,
        reason: 'Giao dịch đã ký chưa chứa chữ ký witness nào.',
      };
    }

    if (
      typeof parsed.txHashHex === 'string' &&
      parsed.txHashHex.trim().toLowerCase() !== computedTxHashHex.toLowerCase()
    ) {
      return {
        valid: false,
        network,
        reason: 'txHashHex trong JSON không khớp hash thực tế của CBOR Signed Tx.',
      };
    }

    if (
      options.expectedTxBodyHashHex &&
      options.expectedTxBodyHashHex.trim().toLowerCase() !== computedTxHashHex.toLowerCase()
    ) {
      return {
        valid: false,
        network,
        txHashHex: computedTxHashHex,
        reason: `Hash QR 2 (${computedTxHashHex.slice(
          0,
          12
        )}...) không khớp với QR 1 hiện tại (${options.expectedTxBodyHashHex.slice(0, 12)}...).`,
      };
    }

    return {
      valid: true,
      network,
      signedTxHex: signedTxHex.toLowerCase(),
      txHashHex: computedTxHashHex,
      witnessCount,
    };
  } catch (err) {
    return {
      valid: false,
      network,
      reason: `Lỗi giải mã CBOR Signed Tx: ${
        err instanceof Error ? err.message : String(err)
      }`,
    };
  }
}

// ============================================================================
// CIP-30 CBOR Helpers (Extension dApp Bridge - Watch-Only)
// ============================================================================

export function bech32AddressToHex(bech32Addr: string): string {
  const decoded = decodeBech32(bech32Addr.trim());
  if (!decoded) {
    throw new Error(`INVALID_BECH32_ADDRESS: ${bech32Addr}`);
  }
  return bytesToHex(decoded.bytes);
}

function encodeValueCbor(
  coinLovelace: bigint,
  multiAssetMap?: Map<string, AssetBucket>
): Uint8Array {
  const coinCbor = cborUint(coinLovelace);
  if (!multiAssetMap || multiAssetMap.size === 0) {
    return coinCbor;
  }
  const sortedPolicies = Array.from(multiAssetMap.values()).sort((a, b) =>
    compareBytesLex(a.policyIdBytes, b.policyIdBytes)
  );
  const policyEntries: Array<[Uint8Array, Uint8Array]> = sortedPolicies.map(
    (bucket) => {
      const sortedAssets = Array.from(bucket.assets.values()).sort((a, b) =>
        compareBytesLex(a.nameBytes, b.nameBytes)
      );
      const assetEntries: Array<[Uint8Array, Uint8Array]> = sortedAssets.map(
        (a) => [cborBytes(a.nameBytes), cborUint(a.amount)]
      );
      return [cborBytes(bucket.policyIdBytes), cborMap(assetEntries)];
    }
  );
  return cborArray([coinCbor, cborMap(policyEntries)]);
}

export function encodeBalanceValueCborHex(utxos: UtxoInputItem[]): string {
  let totalAda = 0n;
  const assetMap = new Map<string, AssetBucket>();
  for (const u of utxos) {
    if (/^\d+$/.test(u.coinLovelace)) {
      totalAda += BigInt(u.coinLovelace);
    }
    addUtxoAssetsToMap(assetMap, u);
  }
  return bytesToHex(encodeValueCbor(totalAda, assetMap));
}

export function encodeUtxosToCip30HexList(utxos: UtxoInputItem[]): string[] {
  return utxos.map((u) => {
    const hashBytes = hexToBytes(u.txHashHex.trim().toLowerCase());
    const addrDecoded = decodeBech32(u.address.trim());
    if (!addrDecoded) {
      throw new Error(`INVALID_UTXO_ADDRESS: ${u.address}`);
    }
    const inputCbor = cborArray([cborBytes(hashBytes), cborUint(u.index)]);
    const assets = new Map<string, AssetBucket>();
    addUtxoAssetsToMap(assets, u);
    const outputCbor = encodeOutputCbor(
      addrDecoded.bytes,
      BigInt(u.coinLovelace),
      assets
    );
    return bytesToHex(cborArray([inputCbor, outputCbor]));
  });
}

export interface Cip30AssetPreview {
  policyIdHex: string;
  assetNameHex: string;
  assetNameDisplay: string;
  amount: string;
}

export interface Cip30CertPreview {
  type:
    | 'STAKE_REGISTRATION'
    | 'STAKE_DEREGISTRATION'
    | 'STAKE_DELEGATION'
    | 'VOTE_DELEGATION'
    | 'UNSUPPORTED';
  certTag: number;
  stakeKeyHashHex?: string;
  poolKeyHashHex?: string;
  poolIdBech32?: string;
  drepTargetType?: 'ABSTAIN' | 'NO_CONFIDENCE' | 'KEY_HASH' | 'SCRIPT_HASH';
  drepHashHex?: string;
  drepBech32?: string;
}

export interface Cip30WithdrawalPreview {
  rewardAddressBech32: string;
  amountLovelace: string;
}

export interface Cip30OwnWalletContext {
  ownedAddresses?: string[];
  ownedPaymentKeyHashes?: string[];
  expectedStakeKeyHashHex?: string;
  pathByAddress?: Record<string, { role: 0 | 1; addressIndex: number }>;
}

export interface Cip30TxOutputPreview {
  addressBech32: string;
  lovelace: string;
  hasAssets: boolean;
  assets: Cip30AssetPreview[];
  networkMismatch?: boolean;
  isOwnAddress?: boolean;
  isAddressMangling?: boolean;
  derivationLabel?: string;
}

export interface Cip30RawTxInspection {
  rawTxHex: string;
  txBodyHashHex: string;
  inputCount: number;
  inputRefs?: Array<{ txHashHex: string; index: number }>;
  outputs: Cip30TxOutputPreview[];
  feeLovelace: string;
  ttlSlot?: number;
  validityStartInterval?: number;
  certificates: Cip30CertPreview[];
  withdrawals: Cip30WithdrawalPreview[];
  mintAssets: Cip30AssetPreview[];
  hasCerts: boolean;
  hasWithdrawals: boolean;
  hasMint: boolean;
  hasScriptOrCollateral: boolean;
  hasScriptsInWitness: boolean;
  hasGovernance: boolean;
  hasUpdateProposal: boolean;
  hasAuxiliaryData: boolean;
  hasRequiredSigners: boolean;
  hasUnsupportedCerts: boolean;
  hasMixedNetworks: boolean;
  hasAddressMangling: boolean;
  hasOwnChangeOutput: boolean;
  txBodyNetwork?: CardanoNetwork;
  canColdWalletSign: boolean;
  coldWalletBlockReasons: string[];
  warnings: string[];
}

function readCborUintBigInt(
  buf: Uint8Array,
  offset: number
): { value: bigint; nextOffset: number } {
  const hdr = readCborHeader(buf, offset);
  if (hdr.majorType !== 0) throw new Error('EXPECTED_CBOR_UINT');
  if (hdr.addInfo === 27) {
    let big = 0n;
    for (let i = 0; i < 8; i++) {
      big = (big << 8n) | BigInt(buf[offset + 1 + i]);
    }
    return { value: big, nextOffset: hdr.nextOffset };
  }
  return { value: BigInt(hdr.value), nextOffset: hdr.nextOffset };
}

function readCborSignedBigInt(
  buf: Uint8Array,
  offset: number
): { value: bigint; nextOffset: number } {
  const hdr = readCborHeader(buf, offset);
  if (hdr.majorType !== 0 && hdr.majorType !== 1) {
    throw new Error('EXPECTED_CBOR_INT');
  }
  let magnitude: bigint;
  if (hdr.addInfo === 27) {
    let big = 0n;
    for (let i = 0; i < 8; i++) {
      big = (big << 8n) | BigInt(buf[offset + 1 + i]);
    }
    magnitude = big;
  } else {
    magnitude = BigInt(hdr.value);
  }
  return {
    value: hdr.majorType === 0 ? magnitude : -1n - magnitude,
    nextOffset: hdr.nextOffset,
  };
}

function readCborBytesSlice(
  buf: Uint8Array,
  offset: number
): { bytes: Uint8Array; nextOffset: number } {
  const hdr = readCborHeader(buf, offset);
  if (hdr.majorType !== 2) throw new Error('EXPECTED_CBOR_BYTES');
  const end = hdr.nextOffset + hdr.value;
  if (end > buf.length) throw new Error('CBOR_EOF');
  return { bytes: buf.slice(hdr.nextOffset, end), nextOffset: end };
}

function decodeAssetNameDisplay(bytes: Uint8Array): string {
  if (bytes.length === 0) return '(empty)';
  const isPrintable = bytes.every((b) => b >= 0x20 && b <= 0x7e);
  if (isPrintable) {
    return new TextDecoder().decode(bytes);
  }
  return `0x${bytesToHex(bytes)}`;
}

function decodeMultiAssetEntries(
  buf: Uint8Array,
  offset: number,
  allowNegative = false
): { assets: Cip30AssetPreview[]; nextOffset: number } {
  const policyMapHdr = readCborHeader(buf, offset);
  if (policyMapHdr.majorType !== 5) {
    throw new Error('INVALID_MULTIASSET_MAP');
  }
  const assets: Cip30AssetPreview[] = [];
  let pos = policyMapHdr.nextOffset;
  for (let p = 0; p < policyMapHdr.value; p++) {
    const policy = readCborBytesSlice(buf, pos);
    const policyIdHex = bytesToHex(policy.bytes);
    const assetMapHdr = readCborHeader(buf, policy.nextOffset);
    if (assetMapHdr.majorType !== 5) {
      throw new Error('INVALID_POLICY_ASSETS_MAP');
    }
    pos = assetMapHdr.nextOffset;
    for (let a = 0; a < assetMapHdr.value; a++) {
      const name = readCborBytesSlice(buf, pos);
      const qtyRes = allowNegative
        ? readCborSignedBigInt(buf, name.nextOffset)
        : readCborUintBigInt(buf, name.nextOffset);
      pos = qtyRes.nextOffset;
      assets.push({
        policyIdHex,
        assetNameHex: bytesToHex(name.bytes),
        assetNameDisplay: decodeAssetNameDisplay(name.bytes),
        amount: qtyRes.value.toString(),
      });
    }
  }
  return { assets, nextOffset: pos };
}

function decodeValueCborItem(
  buf: Uint8Array,
  offset: number
): { coin: bigint; assets: Cip30AssetPreview[]; nextOffset: number } {
  const hdr = readCborHeader(buf, offset);
  if (hdr.majorType === 0) {
    const u = readCborUintBigInt(buf, offset);
    return { coin: u.value, assets: [], nextOffset: u.nextOffset };
  }
  if (hdr.majorType === 4 && hdr.value >= 2) {
    const u = readCborUintBigInt(buf, hdr.nextOffset);
    const ma = decodeMultiAssetEntries(buf, u.nextOffset, false);
    return { coin: u.value, assets: ma.assets, nextOffset: ma.nextOffset };
  }
  throw new Error('INVALID_VALUE_CBOR');
}

function detectAddressBytesNetwork(addrBytes: Uint8Array): CardanoNetwork | undefined {
  if (addrBytes.length < 1) return undefined;
  const header = addrBytes[0];
  const addrType = (header >>> 4) & 0x0f;
  // Địa chỉ Byron bootstrap bắt đầu bằng 0x82 (CBOR array 2 phần tử), không phải header Shelley
  if (addrType === 8) return undefined;
  const netTag = header & 0x0f;
  if (netTag === 1) return 'mainnet';
  if (netTag === 0) return 'testnet';
  return undefined;
}

function encodeAddressBytesToBech32(
  addrBytes: Uint8Array,
  fallbackNetwork: CardanoNetwork
): string {
  if (addrBytes.length < 2) return bytesToHex(addrBytes);
  const header = addrBytes[0];
  const addrType = (header >>> 4) & 0x0f;
  const netTag = header & 0x0f;
  if (addrType === 8 || (netTag !== 0 && netTag !== 1)) {
    return `byron_or_unsupported:${bytesToHex(addrBytes.slice(0, 16))}...`;
  }
  const isMainnet = netTag === 1 || (netTag !== 0 && fallbackNetwork === 'mainnet');
  const isReward = addrType === 14 || addrType === 15;
  const hrp = isReward
    ? isMainnet
      ? 'stake'
      : 'stake_test'
    : isMainnet
    ? 'addr'
    : 'addr_test';
  return encodeBech32(hrp, addrBytes);
}

function verifySignedTxBodyNetworks(
  buf: Uint8Array,
  bodyStart: number,
  expectedNetwork?: CardanoNetwork
): void {
  const bodyMap = readCborHeader(buf, bodyStart);
  if (bodyMap.majorType !== 5) {
    throw new Error('INVALID_TX_BODY_MAP');
  }
  const detected = new Set<CardanoNetwork>();
  let pos = bodyMap.nextOffset;

  for (let i = 0; i < bodyMap.value; i++) {
    const k = readCborUintBigInt(buf, pos);
    const valStart = k.nextOffset;
    const keyNum = Number(k.value);

    if (keyNum === 1) {
      let arrPos = valStart;
      let arrHdr = readCborHeader(buf, arrPos);
      if (arrHdr.majorType === 6) {
        arrPos = arrHdr.nextOffset;
        arrHdr = readCborHeader(buf, arrPos);
      }
      if (arrHdr.majorType === 4) {
        let outPos = arrHdr.nextOffset;
        for (let o = 0; o < arrHdr.value; o++) {
          const outHdr = readCborHeader(buf, outPos);
          let addrBytes: Uint8Array | null = null;
          if (outHdr.majorType === 4) {
            addrBytes = readCborBytesSlice(buf, outHdr.nextOffset).bytes;
          } else if (outHdr.majorType === 5) {
            let mPos = outHdr.nextOffset;
            for (let m = 0; m < outHdr.value; m++) {
              const mk = readCborUintBigInt(buf, mPos);
              if (mk.value === 0n) {
                addrBytes = readCborBytesSlice(buf, mk.nextOffset).bytes;
                break;
              }
              mPos = skipCborItem(buf, mk.nextOffset);
            }
          }
          if (addrBytes) {
            const n = detectAddressBytesNetwork(addrBytes);
            if (n) detected.add(n);
          }
          outPos = skipCborItem(buf, outPos);
        }
      }
    } else if (keyNum === 5) {
      const wds = decodeWithdrawalsCbor(buf, valStart, expectedNetwork ?? 'mainnet');
      for (const n of wds.networks) detected.add(n);
    } else if (keyNum === 15) {
      const nid = readCborUintBigInt(buf, valStart).value;
      detected.add(nid === 1n ? 'mainnet' : 'testnet');
    }

    pos = skipCborItem(buf, valStart);
  }

  if (detected.size > 1) {
    throw new Error('MIXED_NETWORK_SIGNED_TX: Giao dịch đã ký trộn lẫn Mainnet và Testnet.');
  }
  if (expectedNetwork && detected.size === 1 && !detected.has(expectedNetwork)) {
    const actual = Array.from(detected)[0];
    throw new Error(
      `SIGNED_TX_NETWORK_MISMATCH: Giao dịch đã ký thuộc ${actual}, không khớp mạng ${expectedNetwork}.`
    );
  }
}

function decodeCertificatesCbor(
  buf: Uint8Array,
  valStart: number
): { certificates: Cip30CertPreview[]; hasUnsupported: boolean } {
  let arrPos = valStart;
  let arrHdr = readCborHeader(buf, arrPos);
  if (arrHdr.majorType === 6) {
    arrPos = arrHdr.nextOffset;
    arrHdr = readCborHeader(buf, arrPos);
  }
  if (arrHdr.majorType !== 4) {
    throw new Error('INVALID_CERTIFICATES_CBOR');
  }

  const certificates: Cip30CertPreview[] = [];
  let hasUnsupported = false;
  let pos = arrHdr.nextOffset;

  for (let i = 0; i < arrHdr.value; i++) {
    const certHdr = readCborHeader(buf, pos);
    if (certHdr.majorType !== 4 || certHdr.value < 2) {
      hasUnsupported = true;
      certificates.push({ type: 'UNSUPPORTED', certTag: -1 });
      pos = skipCborItem(buf, pos);
      continue;
    }

    const certTagRes = readCborUintBigInt(buf, certHdr.nextOffset);
    const certTag = Number(certTagRes.value);
    const credHdr = readCborHeader(buf, certTagRes.nextOffset);

    let stakeKeyHashHex: string | undefined;
    let isKeyHashCred = false;
    if (credHdr.majorType === 4 && credHdr.value === 2) {
      const credType = readCborUintBigInt(buf, credHdr.nextOffset);
      if (credType.value === 0n) {
        const hashSlice = readCborBytesSlice(buf, credType.nextOffset);
        if (hashSlice.bytes.length === 28) {
          isKeyHashCred = true;
          stakeKeyHashHex = bytesToHex(hashSlice.bytes);
        }
      }
    }

    if (certTag === 0 && isKeyHashCred) {
      certificates.push({
        type: 'STAKE_REGISTRATION',
        certTag,
        stakeKeyHashHex,
      });
    } else if (certTag === 1 && isKeyHashCred) {
      certificates.push({
        type: 'STAKE_DEREGISTRATION',
        certTag,
        stakeKeyHashHex,
      });
    } else if (certTag === 2 && isKeyHashCred && certHdr.value >= 3) {
      const poolOffset = skipCborItem(buf, certTagRes.nextOffset);
      const poolSlice = readCborBytesSlice(buf, poolOffset);
      if (poolSlice.bytes.length === 28) {
        certificates.push({
          type: 'STAKE_DELEGATION',
          certTag,
          stakeKeyHashHex,
          poolKeyHashHex: bytesToHex(poolSlice.bytes),
          poolIdBech32: encodeBech32('pool', poolSlice.bytes),
        });
      } else {
        hasUnsupported = true;
        certificates.push({ type: 'UNSUPPORTED', certTag, stakeKeyHashHex });
      }
    } else if (certTag === 9 && isKeyHashCred && certHdr.value >= 3) {
      const drepOffset = skipCborItem(buf, certTagRes.nextOffset);
      const drepHdr = readCborHeader(buf, drepOffset);
      if (drepHdr.majorType === 4 && drepHdr.value >= 1) {
        const dType = Number(readCborUintBigInt(buf, drepHdr.nextOffset).value);
        if (dType === 2) {
          certificates.push({
            type: 'VOTE_DELEGATION',
            certTag,
            stakeKeyHashHex,
            drepTargetType: 'ABSTAIN',
          });
        } else if (dType === 3) {
          certificates.push({
            type: 'VOTE_DELEGATION',
            certTag,
            stakeKeyHashHex,
            drepTargetType: 'NO_CONFIDENCE',
          });
        } else if ((dType === 0 || dType === 1) && drepHdr.value >= 2) {
          const dHash = readCborBytesSlice(
            buf,
            readCborUintBigInt(buf, drepHdr.nextOffset).nextOffset
          );
          if (dHash.bytes.length === 28) {
            certificates.push({
              type: 'VOTE_DELEGATION',
              certTag,
              stakeKeyHashHex,
              drepTargetType: dType === 0 ? 'KEY_HASH' : 'SCRIPT_HASH',
              drepHashHex: bytesToHex(dHash.bytes),
              drepBech32: encodeBech32(dType === 0 ? 'drep' : 'drep_script', dHash.bytes),
            });
          } else {
            hasUnsupported = true;
            certificates.push({ type: 'UNSUPPORTED', certTag, stakeKeyHashHex });
          }
        } else {
          hasUnsupported = true;
          certificates.push({ type: 'UNSUPPORTED', certTag, stakeKeyHashHex });
        }
      } else {
        hasUnsupported = true;
        certificates.push({ type: 'UNSUPPORTED', certTag, stakeKeyHashHex });
      }
    } else {
      hasUnsupported = true;
      certificates.push({ type: 'UNSUPPORTED', certTag, stakeKeyHashHex });
    }

    pos = skipCborItem(buf, pos);
  }

  return { certificates, hasUnsupported };
}

function decodeWithdrawalsCbor(
  buf: Uint8Array,
  valStart: number,
  fallbackNetwork: CardanoNetwork
): { withdrawals: Cip30WithdrawalPreview[]; networks: CardanoNetwork[] } {
  const mapHdr = readCborHeader(buf, valStart);
  if (mapHdr.majorType !== 5) {
    throw new Error('INVALID_WITHDRAWALS_CBOR');
  }
  const withdrawals: Cip30WithdrawalPreview[] = [];
  const networks: CardanoNetwork[] = [];
  let pos = mapHdr.nextOffset;
  for (let i = 0; i < mapHdr.value; i++) {
    const addrSlice = readCborBytesSlice(buf, pos);
    const amountRes = readCborUintBigInt(buf, addrSlice.nextOffset);
    pos = amountRes.nextOffset;
    const net = detectAddressBytesNetwork(addrSlice.bytes);
    if (net) networks.push(net);
    withdrawals.push({
      rewardAddressBech32: encodeAddressBytesToBech32(addrSlice.bytes, fallbackNetwork),
      amountLovelace: amountRes.value.toString(),
    });
  }
  return { withdrawals, networks };
}

function inspectWitnessSetForScripts(buf: Uint8Array, witnessStart: number): boolean {
  const mapHdr = readCborHeader(buf, witnessStart);
  if (mapHdr.majorType !== 5) return false;
  let pos = mapHdr.nextOffset;
  for (let i = 0; i < mapHdr.value; i++) {
    const k = readCborUintBigInt(buf, pos);
    const keyNum = Number(k.value);
    // 1: native_scripts, 2: bootstrap_witnesses, 3: plutus_v1, 4: plutus_data, 5: redeemers, 6: plutus_v2, 7: plutus_v3
    if (keyNum >= 1 && keyNum <= 7) {
      return true;
    }
    pos = skipCborItem(buf, k.nextOffset);
  }
  return false;
}

/**
 * Chọn tập con UTXO tối thiểu theo chuẩn CIP-30 `getUtxos(amount?)`.
 * Trả về `null` nếu ví không đủ ADA hoặc Native Token yêu cầu.
 */
export function selectUtxosForCip30Amount(
  utxos: UtxoInputItem[],
  amountCborHex?: unknown
): UtxoInputItem[] | null {
  if (typeof amountCborHex !== 'string' || !amountCborHex.trim()) {
    return utxos;
  }
  const cleanHex = amountCborHex.trim().toLowerCase();
  if (cleanHex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(cleanHex)) {
    throw new Error('INVALID_CIP30_AMOUNT_HEX');
  }

  const decoded = decodeValueCborItem(hexToBytes(cleanHex), 0);
  const minCoin = decoded.coin;
  const requiredAssets = new Map<string, bigint>();
  for (const a of decoded.assets) {
    const key = `${a.policyIdHex}:${a.assetNameHex}`;
    requiredAssets.set(key, (requiredAssets.get(key) ?? 0n) + BigInt(a.amount));
  }

  const selected: UtxoInputItem[] = [];
  const usedKeys = new Set<string>();
  let selectedCoin = 0n;
  const selectedAssets = new Map<string, bigint>();

  const addUtxo = (u: UtxoInputItem) => {
    const id = `${u.txHashHex}:${u.index}`;
    if (usedKeys.has(id)) return;
    usedKeys.add(id);
    selected.push(u);
    selectedCoin += BigInt(u.coinLovelace);
    if (u.assets) {
      for (const a of u.assets) {
        const key = `${a.policyIdHex.toLowerCase()}:${a.assetNameHex.toLowerCase()}`;
        selectedAssets.set(key, (selectedAssets.get(key) ?? 0n) + BigInt(a.amount));
      }
    }
  };

  // 1) Ưu tiên các UTXO chứa token đang cần
  if (requiredAssets.size > 0) {
    const assetScored = utxos
      .map((u) => {
        let matchCount = 0;
        if (u.assets) {
          for (const a of u.assets) {
            const key = `${a.policyIdHex.toLowerCase()}:${a.assetNameHex.toLowerCase()}`;
            if ((requiredAssets.get(key) ?? 0n) > (selectedAssets.get(key) ?? 0n)) {
              matchCount++;
            }
          }
        }
        return { u, matchCount };
      })
      .filter((x) => x.matchCount > 0)
      .sort((a, b) => {
        if (b.matchCount !== a.matchCount) return b.matchCount - a.matchCount;
        const diff = BigInt(b.u.coinLovelace) - BigInt(a.u.coinLovelace);
        return diff > 0n ? 1 : diff < 0n ? -1 : 0;
      });

    for (const item of assetScored) {
      const stillNeedsAsset = Array.from(requiredAssets.entries()).some(
        ([k, reqQty]) => (selectedAssets.get(k) ?? 0n) < reqQty
      );
      if (!stillNeedsAsset) break;
      addUtxo(item.u);
    }

    const missingAsset = Array.from(requiredAssets.entries()).some(
      ([k, reqQty]) => (selectedAssets.get(k) ?? 0n) < reqQty
    );
    if (missingAsset) {
      return null;
    }
  }

  // 2) Bổ sung UTXO đến khi đủ ADA (ưu tiên UTXO không chứa token trước)
  if (selectedCoin < minCoin) {
    const remaining = utxos
      .filter((u) => !usedKeys.has(`${u.txHashHex}:${u.index}`))
      .sort((a, b) => {
        const aHas = Boolean(a.assets && a.assets.length > 0);
        const bHas = Boolean(b.assets && b.assets.length > 0);
        if (aHas !== bHas) return aHas ? 1 : -1;
        const diff = BigInt(b.coinLovelace) - BigInt(a.coinLovelace);
        return diff > 0n ? 1 : diff < 0n ? -1 : 0;
      });

    for (const u of remaining) {
      if (selectedCoin >= minCoin) break;
      addUtxo(u);
    }
  }

  if (selectedCoin < minCoin) {
    return null;
  }
  return selected;
}

/**
 * Giải mã độc lập Tx CBOR do dApp gửi qua CIP-30 trước khi xuất QR 1 cho Ví Lạnh.
 * Hỗ trợ đối chiếu Anti-Change-Hijack & Address Mangling theo Account xPub nếu có.
 */
export function inspectRawTxForCip30(
  txHex: string,
  network: CardanoNetwork,
  ownContext?: Cip30OwnWalletContext
): Cip30RawTxInspection {
  const cleanHex = txHex.trim().toLowerCase();
  if (!cleanHex || cleanHex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(cleanHex)) {
    throw new Error('INVALID_CIP30_TX_HEX');
  }
  const txBytes = hexToBytes(cleanHex);
  const top = readCborHeader(txBytes, 0);
  if (top.majorType !== 4 || top.value < 2 || top.value > 4) {
    throw new Error('INVALID_CARDANO_TX_ARRAY');
  }

  const bodyStart = top.nextOffset;
  const bodyEnd = skipCborItem(txBytes, bodyStart);
  const bodySlice = txBytes.slice(bodyStart, bodyEnd);
  const txBodyHashHex = bytesToHex(blake2b(bodySlice, { dkLen: 32 }));

  let hasScriptsInWitness = false;
  let hasAuxiliaryData = false;
  const witnessEnd = skipCborItem(txBytes, bodyEnd);
  hasScriptsInWitness = inspectWitnessSetForScripts(txBytes, bodyEnd);
  if (top.value === 4) {
    const afterBool = skipCborItem(txBytes, witnessEnd);
    if (afterBool < txBytes.length && txBytes[afterBool] !== 0xf6) {
      hasAuxiliaryData = true;
    }
  } else if (top.value === 3 && witnessEnd < txBytes.length) {
    if (txBytes[witnessEnd] !== 0xf6 && txBytes[witnessEnd] !== 0xf5 && txBytes[witnessEnd] !== 0xf4) {
      hasAuxiliaryData = true;
    }
  }

  const bodyMap = readCborHeader(txBytes, bodyStart);
  if (bodyMap.majorType !== 5) {
    throw new Error('INVALID_TX_BODY_MAP');
  }

  let pos = bodyMap.nextOffset;
  let inputCount = 0;
  const inputRefs: Array<{ txHashHex: string; index: number }> = [];
  const outputs: Cip30TxOutputPreview[] = [];
  const certificates: Cip30CertPreview[] = [];
  const withdrawals: Cip30WithdrawalPreview[] = [];
  const mintAssets: Cip30AssetPreview[] = [];
  let feeLovelace = '0';
  let ttlSlot: number | undefined;
  let validityStartInterval: number | undefined;
  let hasCerts = false;
  let hasWithdrawals = false;
  let hasMint = false;
  let hasScriptOrCollateral = false;
  let hasGovernance = false;
  let hasUpdateProposal = false;
  let hasRequiredSigners = false;
  let hasUnsupportedCerts = false;
  let hasUnsupportedAddress = false;
  let txBodyNetwork: CardanoNetwork | undefined;
  const detectedNetworks = new Set<CardanoNetwork>();

  const ownAddressSet = new Set(
    (ownContext?.ownedAddresses ?? []).map((a) => a.trim()).filter(Boolean)
  );
  const ownPaymentKeyHashSet = new Set(
    (ownContext?.ownedPaymentKeyHashes ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean)
  );
  const expectedStakeHash = ownContext?.expectedStakeKeyHashHex?.trim().toLowerCase() ?? '';
  let hasAddressMangling = false;

  const classifyOutputAddress = (
    addrBytes: Uint8Array,
    addrBech32: string
  ): {
    isOwnAddress: boolean;
    isAddressMangling: boolean;
    derivationLabel?: string;
  } => {
    const isOwn = ownAddressSet.has(addrBech32);
    const pathInfo = ownContext?.pathByAddress?.[addrBech32];
    const derivationLabel = pathInfo
      ? `m/1852'/1815'/0'/${pathInfo.role}/${pathInfo.addressIndex}`
      : undefined;

    let mangled = false;
    if (!isOwn && addrBytes.length === 57) {
      const addrType = (addrBytes[0] >>> 4) & 0x0f;
      if (addrType <= 3 && ownPaymentKeyHashSet.size > 0 && expectedStakeHash) {
        const payHash = bytesToHex(addrBytes.slice(1, 29));
        const stkHash = bytesToHex(addrBytes.slice(29, 57));
        if (ownPaymentKeyHashSet.has(payHash) && stkHash !== expectedStakeHash) {
          mangled = true;
          hasAddressMangling = true;
        }
      }
    }

    return {
      isOwnAddress: isOwn,
      isAddressMangling: mangled,
      derivationLabel,
    };
  };

  for (let i = 0; i < bodyMap.value; i++) {
    const key = readCborUintBigInt(txBytes, pos);
    const valStart = key.nextOffset;
    const k = Number(key.value);

    if (k === 0) {
      let arrPos = valStart;
      let arrHdr = readCborHeader(txBytes, arrPos);
      if (arrHdr.majorType === 6) {
        arrPos = arrHdr.nextOffset;
        arrHdr = readCborHeader(txBytes, arrPos);
      }
      if (arrHdr.majorType === 4) {
        inputCount = arrHdr.value;
        let inPos = arrHdr.nextOffset;
        for (let idx = 0; idx < arrHdr.value; idx++) {
          const itemHdr = readCborHeader(txBytes, inPos);
          if (itemHdr.majorType === 4 && itemHdr.value >= 2) {
            const txIdSlice = readCborBytesSlice(txBytes, itemHdr.nextOffset);
            const outIdxVal = readCborUintBigInt(txBytes, txIdSlice.nextOffset);
            inputRefs.push({
              txHashHex: bytesToHex(txIdSlice.bytes),
              index: Number(outIdxVal.value),
            });
          }
          inPos = skipCborItem(txBytes, inPos);
        }
      }
    } else if (k === 1) {
      let arrPos = valStart;
      let arrHdr = readCborHeader(txBytes, arrPos);
      if (arrHdr.majorType === 6) {
        arrPos = arrHdr.nextOffset;
        arrHdr = readCborHeader(txBytes, arrPos);
      }
      if (arrHdr.majorType === 4) {
        let outPos = arrHdr.nextOffset;
        for (let o = 0; o < arrHdr.value; o++) {
          const outHdr = readCborHeader(txBytes, outPos);
          if (outHdr.majorType === 4) {
            // Shelley/Alonzo array output [addr, value]
            const addr = readCborBytesSlice(txBytes, outHdr.nextOffset);
            const decodedVal = decodeValueCborItem(txBytes, addr.nextOffset);
            const outNet = detectAddressBytesNetwork(addr.bytes);
            if (outNet) detectedNetworks.add(outNet);
            else hasUnsupportedAddress = true;
            const addressBech32 = encodeAddressBytesToBech32(addr.bytes, network);
            const ownership = classifyOutputAddress(addr.bytes, addressBech32);
            outputs.push({
              addressBech32,
              lovelace: decodedVal.coin.toString(),
              hasAssets: decodedVal.assets.length > 0,
              assets: decodedVal.assets,
              networkMismatch: Boolean(outNet && outNet !== network),
              ...ownership,
            });
          } else if (outHdr.majorType === 5) {
            // Babbage/Conway map output {0: addr, 1: value, ...}
            let mPos = outHdr.nextOffset;
            let addrBytes: Uint8Array | null = null;
            let coin = 0n;
            let assets: Cip30AssetPreview[] = [];
            for (let m = 0; m < outHdr.value; m++) {
              const mk = readCborUintBigInt(txBytes, mPos);
              const mvStart = mk.nextOffset;
              if (mk.value === 0n) {
                addrBytes = readCborBytesSlice(txBytes, mvStart).bytes;
              } else if (mk.value === 1n) {
                const decodedVal = decodeValueCborItem(txBytes, mvStart);
                coin = decodedVal.coin;
                assets = decodedVal.assets;
              }
              mPos = skipCborItem(txBytes, mvStart);
            }
            if (addrBytes) {
              const outNet = detectAddressBytesNetwork(addrBytes);
              if (outNet) detectedNetworks.add(outNet);
              else hasUnsupportedAddress = true;
              const addressBech32 = encodeAddressBytesToBech32(addrBytes, network);
              const ownership = classifyOutputAddress(addrBytes, addressBech32);
              outputs.push({
                addressBech32,
                lovelace: coin.toString(),
                hasAssets: assets.length > 0,
                assets,
                networkMismatch: Boolean(outNet && outNet !== network),
                ...ownership,
              });
            }
          }
          outPos = skipCborItem(txBytes, outPos);
        }
      }
    } else if (k === 2) {
      feeLovelace = readCborUintBigInt(txBytes, valStart).value.toString();
    } else if (k === 3) {
      ttlSlot = Number(readCborUintBigInt(txBytes, valStart).value);
    } else if (k === 4) {
      hasCerts = true;
      const decodedCerts = decodeCertificatesCbor(txBytes, valStart);
      certificates.push(...decodedCerts.certificates);
      if (decodedCerts.hasUnsupported) hasUnsupportedCerts = true;
    } else if (k === 5) {
      hasWithdrawals = true;
      const decodedWds = decodeWithdrawalsCbor(txBytes, valStart, network);
      withdrawals.push(...decodedWds.withdrawals);
      for (const n of decodedWds.networks) detectedNetworks.add(n);
    } else if (k === 6) {
      hasUpdateProposal = true;
    } else if (k === 7) {
      hasAuxiliaryData = true;
    } else if (k === 8) {
      validityStartInterval = Number(readCborUintBigInt(txBytes, valStart).value);
    } else if (k === 9) {
      hasMint = true;
      const decodedMint = decodeMultiAssetEntries(txBytes, valStart, true);
      mintAssets.push(...decodedMint.assets);
    } else if (k === 14) {
      let arrPos = valStart;
      let arrHdr = readCborHeader(txBytes, arrPos);
      if (arrHdr.majorType === 6) {
        arrPos = arrHdr.nextOffset;
        arrHdr = readCborHeader(txBytes, arrPos);
      }
      if (arrHdr.majorType === 4 && arrHdr.value > 0) {
        hasRequiredSigners = true;
      }
    } else if (k === 15) {
      const nid = readCborUintBigInt(txBytes, valStart).value;
      txBodyNetwork = nid === 1n ? 'mainnet' : 'testnet';
      detectedNetworks.add(txBodyNetwork);
    } else if (k === 11 || k === 13 || k === 16 || k === 17 || k === 18) {
      hasScriptOrCollateral = true;
    } else if (k === 19 || k === 20 || k === 21 || k === 22) {
      hasGovernance = true;
    }

    pos = skipCborItem(txBytes, valStart);
  }

  const hasMixedNetworks = detectedNetworks.size > 1;
  const hasWrongNetwork =
    (txBodyNetwork !== undefined && txBodyNetwork !== network) ||
    outputs.some((o) => o.networkMismatch) ||
    (detectedNetworks.size === 1 && !detectedNetworks.has(network));

  const coldWalletBlockReasons: string[] = [];
  if (hasMixedNetworks) {
    coldWalletBlockReasons.push(
      'NGUY HIỂM: Giao dịch trộn lẫn địa chỉ hoặc network_id giữa Mainnet và Testnet.'
    );
  } else if (hasWrongNetwork) {
    coldWalletBlockReasons.push(
      `Lệch mạng: Giao dịch không khớp mạng ${network.toUpperCase()} đang chọn trên Extension.`
    );
  }
  if (hasAddressMangling) {
    coldWalletBlockReasons.push(
      'NGUY HIỂM (Anti-Change-Hijack / Address Mangling): Phát hiện output dùng Payment Key của bạn nhưng gắn Stake Key lạ!'
    );
  }
  if (hasMint) {
    coldWalletBlockReasons.push(
      'Chống ký mù: Giao dịch có thao tác mint/burn token — Ví Lạnh không cho phép ký.'
    );
  }
  if (hasScriptOrCollateral || hasScriptsInWitness) {
    coldWalletBlockReasons.push(
      'Chống ký mù: Giao dịch chứa Smart Contract / Plutus / Collateral / Redeemer — Ví Lạnh chặn ký.'
    );
  }
  if (hasGovernance) {
    coldWalletBlockReasons.push(
      'Chống ký mù: Giao dịch chứa trường quản trị Conway — Ví Lạnh chưa hỗ trợ hiển thị 100%.'
    );
  }
  if (hasUpdateProposal) {
    coldWalletBlockReasons.push(
      'Chống ký mù: Giao dịch chứa đề xuất cập nhật tham số giao thức (update).'
    );
  }
  if (hasUnsupportedAddress) {
    coldWalletBlockReasons.push(
      'Chống ký mù: Giao dịch chứa địa chỉ Byron hoặc định dạng địa chỉ không xác định được mạng.'
    );
  }
  if (hasUnsupportedCerts) {
    coldWalletBlockReasons.push(
      'Chống ký mù: Giao dịch chứa Certificate chưa được Ví Lạnh hỗ trợ minh bạch.'
    );
  }
  if (hasRequiredSigners) {
    coldWalletBlockReasons.push(
      'Chống ký mù: Giao dịch yêu cầu chữ ký bổ sung (required_signers).'
    );
  }

  const hasOwnChangeOutput = outputs.some((o) => o.isOwnAddress);
  const warnings: string[] = [...coldWalletBlockReasons];
  if (ownAddressSet.size > 0 && outputs.length > 0 && !hasOwnChangeOutput) {
    warnings.push(
      'Lưu ý (Anti-Change-Hijack): Giao dịch không trả tiền thối về địa chỉ trong Account xPub của bạn — hãy kiểm tra kỹ tất cả địa chỉ nhận.'
    );
  }
  if (outputs.some((o) => o.hasAssets)) {
    warnings.push('Giao dịch dApp có chứa Native Token / NFT trong output — hãy kiểm tra kỹ Policy ID.');
  }
  if (hasAuxiliaryData) {
    warnings.push('Lưu ý: Giao dịch có đính kèm Metadata / Auxiliary Data.');
  }

  return {
    rawTxHex: cleanHex,
    txBodyHashHex,
    inputCount,
    inputRefs,
    outputs,
    feeLovelace,
    ttlSlot,
    validityStartInterval,
    certificates,
    withdrawals,
    mintAssets,
    hasCerts,
    hasWithdrawals,
    hasMint,
    hasScriptOrCollateral,
    hasScriptsInWitness,
    hasGovernance,
    hasUpdateProposal,
    hasAuxiliaryData,
    hasRequiredSigners,
    hasUnsupportedCerts,
    hasMixedNetworks,
    hasAddressMangling,
    hasOwnChangeOutput,
    txBodyNetwork,
    canColdWalletSign: coldWalletBlockReasons.length === 0,
    coldWalletBlockReasons,
    warnings,
  };
}

/**
 * Trích xuất đúng CBOR hex của `TransactionWitnessSet` từ QR 2 để trả cho dApp theo chuẩn CIP-30 `signTx`.
 */
export function extractWitnessSetHexFromSignedTx(
  signedTxHex: string,
  expectedTxBodyHashHex?: string,
  expectedNetwork?: CardanoNetwork
): { witnessSetHex: string; txHashHex: string; witnessCount: number } {
  const txBytes = hexToBytes(signedTxHex.trim().toLowerCase());
  const top = readCborHeader(txBytes, 0);
  if (top.majorType !== 4 || top.value !== 4) {
    throw new Error('INVALID_SIGNED_TX_CBOR');
  }
  const bodyStart = top.nextOffset;
  const bodyEnd = skipCborItem(txBytes, bodyStart);
  const txHashHex = bytesToHex(blake2b(txBytes.slice(bodyStart, bodyEnd), { dkLen: 32 }));

  if (expectedNetwork) {
    verifySignedTxBodyNetworks(txBytes, bodyStart, expectedNetwork);
  }

  if (
    expectedTxBodyHashHex &&
    expectedTxBodyHashHex.trim().toLowerCase() !== txHashHex.toLowerCase()
  ) {
    throw new Error('TX_HASH_MISMATCH_WITH_CIP30_REQUEST');
  }

  const witnessStart = bodyEnd;
  const witnessEnd = skipCborItem(txBytes, witnessStart);
  const witnessCount = countVkeyWitnessesInWitnessMap(txBytes, witnessStart);
  if (witnessCount === 0) {
    throw new Error('NO_VKEY_WITNESS_FOUND');
  }

  return {
    witnessSetHex: bytesToHex(txBytes.slice(witnessStart, witnessEnd)),
    txHashHex,
    witnessCount,
  };
}

