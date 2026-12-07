import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import { CardanoNetwork, validateCardanoAddress } from './address';
import { DerivedAccountKeys } from './crypto';
import {
  RewardWithdrawalInput,
  buildRewardWithdrawalItem,
} from './staking';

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
}

export interface RawTxQrPayload {
  kind: 'CARDANO_RAW_TX';
  network: CardanoNetwork;
  rawTxHex: string;
  txBodyHashHex: string;
  feeLovelace: string;
  ttlSlot: number;
  createdAtIso: string;
}

export interface SignedTxQrPayload {
  kind: 'CARDANO_SIGNED_TX';
  network: CardanoNetwork;
  signedTxHex: string;
  txHashHex: string;
  witnessCount: number;
  signedAtIso: string;
}

export interface RawTxSummary {
  outputs: Array<{
    address: string;
    lovelace: string;
    adaAmount: string;
  }>;
  feeLovelace: string;
  ttlSlot?: number;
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
    const strategy = CardanoWasm.CoinSelectionStrategyCIP2
      ? CardanoWasm.CoinSelectionStrategyCIP2.LargestFirst
      : undefined;
    try {
      if (strategy !== undefined) {
        builderFn.add_inputs_from(unspentOutputs, strategy);
      } else {
        builderFn.add_inputs_from(unspentOutputs);
      }
      return;
    } catch {
      builderFn.add_inputs_from(unspentOutputs);
      return;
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

  addUtxosToBuilder(txBuilder, input.utxos);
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

  const changeAddr = CardanoWasm.Address.from_bech32(input.changeAddress.trim());
  txBuilder.add_change_if_needed(changeAddr);

  const txBody = txBuilder.build();
  const txBodyHash = CardanoWasm.hash_transaction(txBody);
  const feeLovelace = txBuilder.get_fee_if_set()?.to_str() ?? txBuilder.min_fee().to_str();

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
  };
}

/**
 * Đọc tóm tắt đầu ra, phí và TTL của Raw Tx hex trên Ví Lạnh trước khi ký.
 */
export function inspectRawTransactionHex(
  rawTxHex: string,
  ownAddress?: string
): RawTxSummary {
  const tx = CardanoWasm.Transaction.from_hex(rawTxHex.trim());
  const body = tx.body();

  const outputs: RawTxSummary['outputs'] = [];
  const txOuts = body.outputs();
  const normalizedOwn = ownAddress?.trim();

  for (let i = 0; i < txOuts.len(); i++) {
    const out = txOuts.get(i);
    const addrBech32 = out.address().to_bech32();
    if (normalizedOwn && addrBech32 === normalizedOwn) {
      continue;
    }

    const coinStr = out.amount().coin().to_str();
    outputs.push({
      address: addrBech32,
      lovelace: coinStr,
      adaAmount: lovelaceToAdaString(coinStr),
    });
  }

  return {
    outputs,
    feeLovelace: body.fee().to_str(),
    ttlSlot: body.ttl(),
  };
}

export interface SignRawTxOptions {
  signWithStakingKey?: boolean;
}

/**
 * Ký giao dịch ngoại tuyến trên Ví Lạnh (iPad) để tạo Mã QR 2.
 */
export function signRawTransactionOffline(
  rawTxHex: string,
  accountKeys: DerivedAccountKeys,
  options: SignRawTxOptions = {}
): SignedTxQrPayload {
  const tx = CardanoWasm.Transaction.from_hex(rawTxHex.trim());
  const txBody = tx.body();
  const txBodyHash = CardanoWasm.hash_transaction(txBody);

  const witnessSet = tx.witness_set();
  let vkeyWitnesses = witnessSet.vkeys();
  if (!vkeyWitnesses) {
    vkeyWitnesses = CardanoWasm.Vkeywitnesses.new();
  }

  const paymentWitness = CardanoWasm.make_vkey_witness(
    txBodyHash,
    accountKeys.paymentSigningKey
  );
  vkeyWitnesses.add(paymentWitness);

  if (options.signWithStakingKey) {
    const stakingWitness = CardanoWasm.make_vkey_witness(
      txBodyHash,
      accountKeys.stakingSigningKey
    );
    vkeyWitnesses.add(stakingWitness);
  }

  witnessSet.set_vkeys(vkeyWitnesses);

  const auxData = tx.auxiliary_data();
  const signedTx = CardanoWasm.Transaction.new(txBody, witnessSet, auxData);
  const signedBytes = signedTx.to_bytes();
  const txHash = CardanoWasm.hash_transaction(signedTx.body());

  const network: CardanoNetwork =
    txBody.outputs().len() > 0 && txBody.outputs().get(0).address().network_id() === 1
      ? 'mainnet'
      : 'testnet';

  return {
    kind: 'CARDANO_SIGNED_TX',
    network,
    signedTxHex: Buffer.from(signedBytes).toString('hex'),
    txHashHex: Buffer.from(txHash.to_bytes()).toString('hex'),
    witnessCount: vkeyWitnesses.len(),
    signedAtIso: new Date().toISOString(),
  };
}