import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import type { CardanoNetwork } from './address.ts';
import { validateCardanoAddress } from './address.ts';
import type { Cip1852Role } from './xpubPublic.ts';
import type { RewardWithdrawalInput } from './staking.ts';
import { buildRewardWithdrawalItem } from './staking.ts';

export interface UtxoAssetItem {
  policyIdHex: string;
  assetNameHex: string;
  amount: string;
}

export interface UtxoInputItem {
  txHashHex: string;
  index: number;
  address: string;
  coinLovelace: string;
  assets?: UtxoAssetItem[];
}

export interface TxOutputItem {
  recipientAddress: string;
  amountLovelace: string;
  assets?: UtxoAssetItem[];
}

export interface ProtocolParamsInput {
  minFeeA: string;
  minFeeB: string;
  poolDepositLovelace: string;
  keyDepositLovelace: string;
  maxValueSize: number;
  maxTxSize: number;
  coinsPerUtxoByte: string;
}

export interface WitnessPathDescriptor {
  role: Cip1852Role;
  addressIndex: number;
}

export interface BuildRawTxInput {
  network: CardanoNetwork;
  changeAddress: string;
  utxos: UtxoInputItem[];
  outputs: TxOutputItem[];
  protocolParams: ProtocolParamsInput;
  ttlSlot: number;
  certificates?: CardanoWasm.Certificate[];
  withdrawals?: RewardWithdrawalInput[];
  metadata?: Record<string, unknown>;
  /**
   * Bản đồ địa chỉ -> đường dẫn CIP-1852 (role 0/1, addressIndex) để tự động tính requiredWitnessPaths.
   */
  addressPathMap?: Record<string, WitnessPathDescriptor>;
}

export interface RawTxQrPayload {
  kind: 'CARDANO_RAW_TX';
  network: CardanoNetwork;
  rawTxHex: string;
  txBodyHashHex: string;
  feeLovelace: string;
  ttlSlot: number;
  createdAtIso: string;
  requiredWitnessPaths?: WitnessPathDescriptor[];
}

export interface SignedTxQrPayload {
  kind: 'CARDANO_SIGNED_TX';
  network: CardanoNetwork;
  signedTxHex: string;
  txHashHex: string;
  witnessCount: number;
  signedAtIso: string;
}

export interface RawTxAssetSummary {
  policyIdHex: string;
  assetNameHex: string;
  assetNameDisplay: string;
  amount: string;
}

export interface RawTxOutputSummary {
  address: string;
  lovelace: string;
  adaAmount: string;
  assets: RawTxAssetSummary[];
}

export interface RawTxSecurityFlags {
  hasMint: boolean;
  hasCollateral: boolean;
  hasReferenceInputs: boolean;
  hasRequiredSigners: boolean;
  hasScriptDataHash: boolean;
  hasAuxiliaryData: boolean;
  hasGovernance: boolean;
  hasScriptsOrRedeemersInWitness: boolean;
}

export interface RawTxSummary {
  outputs: RawTxOutputSummary[];
  changeOutputs: RawTxOutputSummary[];
  inputCount: number;
  feeLovelace: string;
  ttlSlot?: number;
  validityStartInterval?: string;
  bodyNetwork?: CardanoNetwork;
  inferredNetwork?: CardanoNetwork;
  hasNativeAssets: boolean;
  securityFlags: RawTxSecurityFlags;
  securityWarnings: string[];
}

/**
 * Tính danh sách đường dẫn CIP-1852 thực sự cần ký (theo phong cách getRequiredWitnesses() của typhonjs).
 */
export function getRequiredWitnesses(options: {
  txBody: CardanoWasm.TransactionBody;
  utxos: UtxoInputItem[];
  addressPathMap?: Record<string, WitnessPathDescriptor>;
  requiresStakingKey?: boolean;
}): WitnessPathDescriptor[] {
  const utxoAddressByOutRef = new Map<string, string>();
  for (const u of options.utxos) {
    const key = `${u.txHashHex.trim().toLowerCase()}:${u.index}`;
    utxoAddressByOutRef.set(key, u.address.trim());
  }

  const seen = new Set<string>();
  const result: WitnessPathDescriptor[] = [];
  const addPath = (role: Cip1852Role, addressIndex: number) => {
    const id = `${role}/${addressIndex}`;
    if (!seen.has(id)) {
      seen.add(id);
      result.push({ role, addressIndex });
    }
  };

  if (options.addressPathMap) {
    const inputs = options.txBody.inputs();
    for (let i = 0; i < inputs.len(); i++) {
      const inp = inputs.get(i);
      const txId = Buffer.from(inp.transaction_id().to_bytes()).toString('hex');
      const idx = inp.index();
      const addr = utxoAddressByOutRef.get(`${txId}:${idx}`);
      if (addr && options.addressPathMap[addr]) {
        const p = options.addressPathMap[addr];
        addPath(p.role, p.addressIndex);
      }
      safeFree(inp);
    }
    safeFree(inputs);
  }

  const hasStakingNeed =
    Boolean(options.requiresStakingKey) ||
    Boolean(options.txBody.withdrawals() && options.txBody.withdrawals()!.len() > 0) ||
    (() => {
      const certs = options.txBody.certs();
      if (!certs) return false;
      for (let i = 0; i < certs.len(); i++) {
        const k = certs.get(i).kind();
        if (k !== CardanoWasm.CertificateKind.StakeRegistration) {
          return true;
        }
      }
      return false;
    })();

  if (hasStakingNeed) {
    addPath(2, 0);
  }

  return result;
}

export function safeFree(obj: { free?: () => void } | null | undefined): void {
  try {
    obj?.free?.();
  } catch {
    // Bỏ qua nếu đã giải phóng hoặc chạy qua stub
  }
}

function lovelaceToAdaString(lovelaceStr: string): string {
  const val = BigInt(lovelaceStr);
  const whole = val / 1_000_000n;
  const frac = (val % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

function createTxBuilder(params: ProtocolParamsInput): CardanoWasm.TransactionBuilder {
  const linearFee = CardanoWasm.LinearFee.new(
    CardanoWasm.BigNum.from_str(params.minFeeA),
    CardanoWasm.BigNum.from_str(params.minFeeB)
  );

  const cfg = CardanoWasm.TransactionBuilderConfigBuilder.new()
    .fee_algo(linearFee)
    .pool_deposit(CardanoWasm.BigNum.from_str(params.poolDepositLovelace))
    .key_deposit(CardanoWasm.BigNum.from_str(params.keyDepositLovelace))
    .max_value_size(params.maxValueSize)
    .max_tx_size(params.maxTxSize)
    .coins_per_utxo_byte(CardanoWasm.BigNum.from_str(params.coinsPerUtxoByte))
    .build();

  return CardanoWasm.TransactionBuilder.new(cfg);
}

function addUtxosToBuilder(
  txBuilder: CardanoWasm.TransactionBuilder,
  utxos: UtxoInputItem[]
): void {
  const unspentOutputs = CardanoWasm.TransactionUnspentOutputs.new();

  for (const u of utxos) {
    const cleanHash = u.txHashHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
      throw new Error(`INVALID_UTXO_HASH: ${u.txHashHex}`);
    }

    const txHash = CardanoWasm.TransactionHash.from_hex(cleanHash);
    const input = CardanoWasm.TransactionInput.new(txHash, u.index);
    const addr = CardanoWasm.Address.from_bech32(u.address.trim());
    const coin = CardanoWasm.BigNum.from_str(u.coinLovelace.trim());

    let value: CardanoWasm.Value;
    if (u.assets && u.assets.length > 0) {
      const multiAsset = CardanoWasm.MultiAsset.new();
      for (const a of u.assets) {
        const policyId = CardanoWasm.ScriptHash.from_hex(a.policyIdHex.trim().toLowerCase());
        const assetName = CardanoWasm.AssetName.new(
          new Uint8Array(Buffer.from(a.assetNameHex.trim().toLowerCase(), 'hex'))
        );
        const amount = CardanoWasm.BigNum.from_str(a.amount.trim());

        let assetsMap = multiAsset.get(policyId);
        if (!assetsMap) {
          assetsMap = CardanoWasm.Assets.new();
        }
        assetsMap.insert(assetName, amount);
        multiAsset.insert(policyId, assetsMap);
      }
      value = CardanoWasm.Value.new_with_assets(coin, multiAsset);
    } else {
      value = CardanoWasm.Value.new(coin);
    }

    const txOut = CardanoWasm.TransactionOutput.new(addr, value);
    unspentOutputs.add(CardanoWasm.TransactionUnspentOutput.new(input, txOut));
  }

  const builderFn = txBuilder as unknown as {
    add_inputs_from?: (
      inputs: CardanoWasm.TransactionUnspentOutputs,
      strategy?: CardanoWasm.CoinSelectionStrategyCIP2
    ) => void;
  };

  if (typeof builderFn.add_inputs_from === 'function') {
    const largestFirst = CardanoWasm.CoinSelectionStrategyCIP2?.LargestFirst;
    const largestFirstMultiAsset = CardanoWasm.CoinSelectionStrategyCIP2?.LargestFirstMultiAsset;
    try {
      if (largestFirst !== undefined) {
        builderFn.add_inputs_from(unspentOutputs, largestFirst);
      } else {
        builderFn.add_inputs_from(unspentOutputs);
      }
      return;
    } catch (err) {
      if (largestFirstMultiAsset !== undefined) {
        builderFn.add_inputs_from(unspentOutputs, largestFirstMultiAsset);
        return;
      }
      throw err;
    }
  }

  throw new Error('UNSUPPORTED_CSL_TX_INPUT_API: Không tìm thấy phương thức add_inputs_from.');
}

function addOutputsToBuilder(
  txBuilder: CardanoWasm.TransactionBuilder,
  outputs: TxOutputItem[],
  network: CardanoNetwork
): void {
  for (const out of outputs) {
    const addrCheck = validateCardanoAddress(out.recipientAddress, network);
    if (!addrCheck.valid) {
      throw new Error(
        `INVALID_RECIPIENT_ADDRESS: ${addrCheck.reason ?? out.recipientAddress}`
      );
    }

    const cleanCoin = out.amountLovelace.trim();
    if (!/^\d+$/.test(cleanCoin) || BigInt(cleanCoin) <= 0n) {
      throw new Error(`INVALID_OUTPUT_AMOUNT: ${out.amountLovelace}`);
    }

    const addr = CardanoWasm.Address.from_bech32(out.recipientAddress.trim());
    const coin = CardanoWasm.BigNum.from_str(cleanCoin);

    let value: CardanoWasm.Value;
    if (out.assets && out.assets.length > 0) {
      const multiAsset = CardanoWasm.MultiAsset.new();
      for (const a of out.assets) {
        const policyId = CardanoWasm.ScriptHash.from_hex(a.policyIdHex.trim().toLowerCase());
        const assetName = CardanoWasm.AssetName.new(
          new Uint8Array(Buffer.from(a.assetNameHex.trim().toLowerCase(), 'hex'))
        );
        const amount = CardanoWasm.BigNum.from_str(a.amount.trim());

        let assetsMap = multiAsset.get(policyId);
        if (!assetsMap) {
          assetsMap = CardanoWasm.Assets.new();
        }
        assetsMap.insert(assetName, amount);
        multiAsset.insert(policyId, assetsMap);
      }
      value = CardanoWasm.Value.new_with_assets(coin, multiAsset);
    } else {
      value = CardanoWasm.Value.new(coin);
    }

    const txOutput = CardanoWasm.TransactionOutput.new(addr, value);
    txBuilder.add_output(txOutput);
  }
}

/**
 * Dựng giao dịch chưa ký (Raw Tx) trên Ví Nóng để xuất ra Mã QR 1.
 */
export function buildRawTransaction(input: BuildRawTxInput): RawTxQrPayload {
  const changeCheck = validateCardanoAddress(input.changeAddress, input.network);
  if (!changeCheck.valid) {
    throw new Error(
      `INVALID_CHANGE_ADDRESS: ${changeCheck.reason ?? input.changeAddress}`
    );
  }

  if (!input.utxos || input.utxos.length === 0) {
    throw new Error('NO_UTXOS_AVAILABLE: Không có UTXO khả dụng để dựng giao dịch.');
  }

  const txBuilder = createTxBuilder(input.protocolParams);
  txBuilder.set_ttl(input.ttlSlot);

  addOutputsToBuilder(txBuilder, input.outputs, input.network);

  if (input.certificates && input.certificates.length > 0) {
    const certs = CardanoWasm.Certificates.new();
    for (const cert of input.certificates) {
      certs.add(cert);
    }
    txBuilder.set_certs(certs);
  }

  if (input.withdrawals && input.withdrawals.length > 0) {
    const withdrawals = CardanoWasm.Withdrawals.new();
    for (const w of input.withdrawals) {
      const item = buildRewardWithdrawalItem(w.rewardAddressBech32, w.amountLovelace);
      withdrawals.insert(item.address, item.coin);
    }
    txBuilder.set_withdrawals(withdrawals);
  }

  let auxData: CardanoWasm.AuxiliaryData | undefined;
  if (input.metadata && Object.keys(input.metadata).length > 0) {
    auxData = CardanoWasm.AuxiliaryData.new();
    const generalMetadata = CardanoWasm.GeneralTransactionMetadata.new();
    const jsonStr = JSON.stringify(input.metadata);
    const datum = CardanoWasm.encode_json_str_to_metadatum(
      jsonStr,
      CardanoWasm.MetadataJsonSchema.BasicConversions
    );
    generalMetadata.insert(CardanoWasm.BigNum.from_str('674'), datum);
    auxData.set_metadata(generalMetadata);
    txBuilder.set_auxiliary_data(auxData);
  }

  // CSL coin selection (add_inputs_from) evaluates outputs/certs/withdrawals already on txBuilder,
  // so UTXOs must be selected AFTER those are attached.
  addUtxosToBuilder(txBuilder, input.utxos);

  const changeAddr = CardanoWasm.Address.from_bech32(input.changeAddress.trim());
  txBuilder.add_change_if_needed(changeAddr);

  const txBody = txBuilder.build();
  const txBodyHash = CardanoWasm.hash_transaction(txBody);
  const feeLovelace = txBuilder.get_fee_if_set()?.to_str() ?? txBuilder.min_fee().to_str();

  const requiredWitnessPaths = input.addressPathMap
    ? getRequiredWitnesses({
        txBody,
        utxos: input.utxos,
        addressPathMap: input.addressPathMap,
      })
    : undefined;

  const emptyWitnessSet = CardanoWasm.TransactionWitnessSet.new();
  const unsignedTx = CardanoWasm.Transaction.new(txBody, emptyWitnessSet, auxData);

  return {
    kind: 'CARDANO_RAW_TX',
    network: input.network,
    rawTxHex: Buffer.from(unsignedTx.to_bytes()).toString('hex'),
    txBodyHashHex: Buffer.from(txBodyHash.to_bytes()).toString('hex'),
    feeLovelace,
    ttlSlot: input.ttlSlot,
    createdAtIso: new Date().toISOString(),
    ...(requiredWitnessPaths && requiredWitnessPaths.length > 0
      ? { requiredWitnessPaths }
      : {}),
  };
}

function formatAssetNameDisplay(rawBytes: Uint8Array, assetNameHex: string): string {
  if (rawBytes.length === 0) return '(empty)';
  const isPrintableAscii = rawBytes.every((b) => b >= 0x20 && b <= 0x7e);
  if (isPrintableAscii) {
    return Buffer.from(rawBytes).toString('utf8');
  }
  return `0x${assetNameHex}`;
}

function extractMultiAssetSummary(
  multiAsset: CardanoWasm.MultiAsset | undefined
): RawTxAssetSummary[] {
  if (!multiAsset) return [];
  const items: RawTxAssetSummary[] = [];
  const policies = multiAsset.keys();
  for (let i = 0; i < policies.len(); i++) {
    const policyId = policies.get(i);
    const policyIdHex = Buffer.from(policyId.to_bytes()).toString('hex');
    const assetsMap = multiAsset.get(policyId);
    if (!assetsMap) continue;
    const assetNames = assetsMap.keys();
    for (let j = 0; j < assetNames.len(); j++) {
      const assetName = assetNames.get(j);
      const rawBytes = assetName.name();
      const assetNameHex = Buffer.from(rawBytes).toString('hex');
      const amount = assetsMap.get(assetName)?.to_str() ?? '0';
      items.push({
        policyIdHex,
        assetNameHex,
        assetNameDisplay: formatAssetNameDisplay(rawBytes, assetNameHex),
        amount,
      });
    }
  }
  return items;
}

function networkFromIdNum(netId: number): CardanoNetwork {
  return netId === 1 ? 'mainnet' : 'testnet';
}

export function detectNetworksFromTx(tx: CardanoWasm.Transaction): {
  bodyNetwork?: CardanoNetwork;
  inferredNetwork?: CardanoNetwork;
  hasMixedNetworks: boolean;
} {
  const body = tx.body();
  const netObj = body.network_id();
  const bodyNetwork: CardanoNetwork | undefined = netObj
    ? netObj.kind() === CardanoWasm.NetworkIdKind.Mainnet
      ? 'mainnet'
      : 'testnet'
    : undefined;

  const detected = new Set<CardanoNetwork>();
  if (bodyNetwork) {
    detected.add(bodyNetwork);
  }

  const txOuts = body.outputs();
  for (let i = 0; i < txOuts.len(); i++) {
    detected.add(networkFromIdNum(txOuts.get(i).address().network_id()));
  }

  const collateralReturn = body.collateral_return();
  if (collateralReturn) {
    detected.add(networkFromIdNum(collateralReturn.address().network_id()));
  }

  const wds = body.withdrawals();
  if (wds) {
    const keys = wds.keys();
    for (let i = 0; i < keys.len(); i++) {
      detected.add(networkFromIdNum(keys.get(i).to_address().network_id()));
    }
  }

  const hasMixedNetworks = detected.size > 1;
  const inferredNetwork =
    bodyNetwork ?? (detected.size === 1 ? Array.from(detected)[0] : undefined);

  return { bodyNetwork, inferredNetwork, hasMixedNetworks };
}

/**
 * Đọc tóm tắt đầu ra (bao gồm Native Assets), phí, TTL và các cờ chống ký mù của Raw Tx hex trên Ví Lạnh.
 */
export function inspectRawTransactionHex(
  rawTxHex: string,
  ownAddressOrAddresses?: string | string[] | Set<string>
): RawTxSummary {
  const tx = CardanoWasm.Transaction.from_hex(rawTxHex.trim());
  const body = tx.body();
  const witnessSet = tx.witness_set();

  try {
    const outputs: RawTxOutputSummary[] = [];
    const changeOutputs: RawTxOutputSummary[] = [];
    const txOuts = body.outputs();

    const ownSet = new Set<string>();
    if (typeof ownAddressOrAddresses === 'string') {
      const t = ownAddressOrAddresses.trim();
      if (t) ownSet.add(t);
    } else if (ownAddressOrAddresses) {
      for (const a of ownAddressOrAddresses) {
        const t = a.trim();
        if (t) ownSet.add(t);
      }
    }
    const hasOwnSet = ownSet.size > 0;

    let hasNativeAssets = false;
    let hasAddressMangling = false;

    const ownPaymentKeyHexSet = new Set<string>();
    let ownStakeKeyHex: string | undefined;
    for (const ownAddrStr of ownSet) {
      try {
        const ownParsed = CardanoWasm.Address.from_bech32(ownAddrStr);
        const ownBase = CardanoWasm.BaseAddress.from_address(ownParsed);
        if (ownBase) {
          ownPaymentKeyHexSet.add(
            Buffer.from(ownBase.payment_cred().to_bytes()).toString('hex')
          );
          if (!ownStakeKeyHex) {
            ownStakeKeyHex = Buffer.from(ownBase.stake_cred().to_bytes()).toString('hex');
          }
          safeFree(ownBase);
        }
        safeFree(ownParsed);
      } catch {
        // Bỏ qua nếu địa chỉ không parse được
      }
    }

    for (let i = 0; i < txOuts.len(); i++) {
      const out = txOuts.get(i);
      const outAddr = out.address();
      const addrBech32 = outAddr.to_bech32();
      const amountVal = out.amount();
      const coinStr = amountVal.coin().to_str();
      const assets = extractMultiAssetSummary(amountVal.multiasset());
      if (assets.length > 0) {
        hasNativeAssets = true;
      }

      const item: RawTxOutputSummary = {
        address: addrBech32,
        lovelace: coinStr,
        adaAmount: lovelaceToAdaString(coinStr),
        assets,
      };

      if (hasOwnSet && ownSet.has(addrBech32)) {
        changeOutputs.push(item);
      } else {
        if (ownPaymentKeyHexSet.size > 0) {
          const outBase = CardanoWasm.BaseAddress.from_address(outAddr);
          const outEnt = CardanoWasm.EnterpriseAddress.from_address(outAddr);
          const outPayHex = outBase
            ? Buffer.from(outBase.payment_cred().to_bytes()).toString('hex')
            : outEnt
            ? Buffer.from(outEnt.payment_cred().to_bytes()).toString('hex')
            : undefined;
          const outStakeHex = outBase
            ? Buffer.from(outBase.stake_cred().to_bytes()).toString('hex')
            : undefined;
          if (
            outPayHex &&
            ownPaymentKeyHexSet.has(outPayHex) &&
            outStakeHex !== ownStakeKeyHex
          ) {
            hasAddressMangling = true;
          }
          safeFree(outBase);
          safeFree(outEnt);
        }
        outputs.push(item);
      }

      safeFree(outAddr);
      safeFree(amountVal);
      safeFree(out);
    }

  const securityFlags: RawTxSecurityFlags = {
    hasMint: Boolean(body.mint()),
    hasCollateral: Boolean(
      (body.collateral()?.len() ?? 0) > 0 ||
        body.collateral_return() ||
        body.total_collateral()
    ),
    hasReferenceInputs: (body.reference_inputs()?.len() ?? 0) > 0,
    hasRequiredSigners: (body.required_signers()?.len() ?? 0) > 0,
    hasScriptDataHash: Boolean(body.script_data_hash()),
    hasAuxiliaryData: Boolean(body.auxiliary_data_hash() || tx.auxiliary_data()),
    hasGovernance: Boolean(
      body.voting_procedures() ||
        body.voting_proposals() ||
        body.donation() ||
        body.current_treasury_value()
    ),
    hasScriptsOrRedeemersInWitness: Boolean(
      (witnessSet.native_scripts()?.len() ?? 0) > 0 ||
        (witnessSet.plutus_scripts()?.len() ?? 0) > 0 ||
        (witnessSet.plutus_data()?.len() ?? 0) > 0 ||
        (witnessSet.redeemers()?.len() ?? 0) > 0 ||
        (witnessSet.bootstraps()?.len() ?? 0) > 0
    ),
  };

  const { bodyNetwork, inferredNetwork, hasMixedNetworks } = detectNetworksFromTx(tx);
  const securityWarnings: string[] = [];

  if (hasMixedNetworks) {
    securityWarnings.push(
      'NGUY HIỂM: Giao dịch chứa địa chỉ hoặc network_id lẫn lộn giữa Mainnet và Testnet.'
    );
  }
  if (hasAddressMangling) {
    securityWarnings.push(
      'NGUY HIỂM: Phát hiện địa chỉ output dùng chung Payment Key của ví nhưng gắn Stake Key khác (Address Mangling).'
    );
  }
  if (!hasOwnSet) {
    securityWarnings.push(
      'Chưa dẫn xuất địa chỉ công khai trên Ví Lạnh — không thể tự động tách tiền thừa (Change) với địa chỉ nhận.'
    );
  }
  if (outputs.some((o) => o.assets.length > 0)) {
    securityWarnings.push(
      'Giao dịch có gửi Native Token / NFT ra địa chỉ bên ngoài — hãy kiểm tra kỹ Policy ID và số lượng.'
    );
  }
  if (securityFlags.hasMint) {
    securityWarnings.push('Cảnh báo: Giao dịch có thao tác đúc/hủy token (mint).');
  }
  if (
    securityFlags.hasCollateral ||
    securityFlags.hasReferenceInputs ||
    securityFlags.hasScriptDataHash ||
    securityFlags.hasScriptsOrRedeemersInWitness
  ) {
    securityWarnings.push(
      'Cảnh báo: Giao dịch liên quan tới Smart Contract / Plutus Script / Collateral — Ví Lạnh chưa giải mã chi tiết datum/redeemer.'
    );
  }
  if (securityFlags.hasRequiredSigners) {
    securityWarnings.push('Cảnh báo: Giao dịch yêu cầu chữ ký bổ sung (required_signers).');
  }
  if (securityFlags.hasAuxiliaryData) {
    securityWarnings.push('Lưu ý: Giao dịch có đính kèm Metadata / Auxiliary Data.');
  }
  if (securityFlags.hasGovernance) {
    securityWarnings.push(
      'Cảnh báo: Giao dịch chứa trường quản trị Conway (voting / treasury / donation).'
    );
  }

  return {
    outputs,
    changeOutputs,
    inputCount: body.inputs().len(),
    feeLovelace: body.fee().to_str(),
    ttlSlot: body.ttl(),
    validityStartInterval: body.validity_start_interval_bignum()?.to_str(),
    bodyNetwork,
    inferredNetwork,
    hasNativeAssets,
    securityFlags,
    securityWarnings,
  };
  } finally {
    safeFree(witnessSet);
    safeFree(body);
    safeFree(tx);
  }
}