import assert from 'node:assert/strict';
import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import {
  isValidSeedPhrase,
  mnemonicToRootKey,
  deriveAccountKeys,
  wipeDerivedKeys,
} from '../core/crypto.ts';
import { deriveWalletAddresses, validateCardanoAddress } from '../core/address.ts';
import {
  buildStakeRegistrationCert,
  buildStakeDelegationCert,
  buildStakeDeregistrationCert,
  inspectStakingFromRawTxHex,
} from '../core/staking.ts';
import type { UtxoInputItem } from '../core/transaction.ts';
import { signRawTransactionOffline } from '../core/coldSigner.ts';
import { validateScannedQrData } from '../security/qrValidator.ts';
import {
  fetchHotWalletSnapshot,
  submitSignedTransaction,
} from '../services/cardanoNode.ts';
import type { CardanoNodeConfig } from '../services/cardanoNode.ts';

interface KoiosPoolItem {
  pool_id_bech32?: string;
  pool_status?: string;
}

async function fetchActivePreprodPoolId(baseUrl: string): Promise<string> {
  const res = await fetch(`${baseUrl}/pool_list?pool_status=eq.registered&limit=10`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Không lấy được danh sách pool Preprod (${res.status}).`);
  }
  const list = (await res.json()) as KoiosPoolItem[];
  const found = list.find(
    (p) =>
      typeof p.pool_id_bech32 === 'string' &&
      p.pool_id_bech32.startsWith('pool1') &&
      (!p.pool_status || p.pool_status === 'registered')
  );
  if (!found?.pool_id_bech32) {
    throw new Error('Không tìm thấy pool_id_bech32 đang hoạt động (registered) trên Preprod.');
  }
  return found.pool_id_bech32;
}

function buildStakingTxHex(params: {
  changeAddressBech32: string;
  utxos: UtxoInputItem[];
  certs: CardanoWasm.Certificate[];
  keyDepositLovelace: string;
  minFeeA: string;
  minFeeB: string;
  ttlSlot: number;
}): { rawTxHex: string; feeLovelace: string } {
  const txBuilderCfg = CardanoWasm.TransactionBuilderConfigBuilder.new()
    .fee_algo(
      CardanoWasm.LinearFee.new(
        CardanoWasm.BigNum.from_str(params.minFeeA),
        CardanoWasm.BigNum.from_str(params.minFeeB)
      )
    )
    .pool_deposit(CardanoWasm.BigNum.from_str('500000000'))
    .key_deposit(CardanoWasm.BigNum.from_str(params.keyDepositLovelace))
    .max_value_size(5000)
    .max_tx_size(16384)
    .coins_per_utxo_byte(CardanoWasm.BigNum.from_str('4310'))
    .build();

  const txBuilder = CardanoWasm.TransactionBuilder.new(txBuilderCfg);

  const changeAddr = CardanoWasm.Address.from_bech32(params.changeAddressBech32);
  const baseAddr = CardanoWasm.BaseAddress.from_address(changeAddr);
  const paymentKeyHash = baseAddr?.payment_cred().to_keyhash();
  assert.ok(paymentKeyHash, 'Không lấy được payment key hash từ địa chỉ ví.');

  for (const u of params.utxos) {
    assert.ok(
      /^[0-9a-f]{64}$/i.test(u.txHashHex),
      `txHashHex không hợp lệ trong UTXO: ${u.txHashHex}`
    );
    assert.ok(
      Number.isInteger(u.index) && u.index >= 0,
      `index không hợp lệ trong UTXO: ${u.index}`
    );
    assert.ok(
      /^\d+$/.test(u.coinLovelace) && BigInt(u.coinLovelace) > 0n,
      `coinLovelace không hợp lệ trong UTXO: ${u.coinLovelace}`
    );

    const input = CardanoWasm.TransactionInput.new(
      CardanoWasm.TransactionHash.from_hex(u.txHashHex),
      u.index
    );
    const value = CardanoWasm.Value.new(CardanoWasm.BigNum.from_str(u.coinLovelace));
    txBuilder.add_key_input(paymentKeyHash, input, value);
  }

  const certList = CardanoWasm.Certificates.new();
  for (const c of params.certs) {
    certList.add(c);
  }
  txBuilder.set_certs(certList);
  txBuilder.set_ttl(params.ttlSlot);

  txBuilder.add_change_if_needed(changeAddr);

  const txBody = txBuilder.build();
  const feeLovelace = txBody.fee().to_str();
  const witnessSet = CardanoWasm.TransactionWitnessSet.new();
  const unsignedTx = CardanoWasm.Transaction.new(txBody, witnessSet);

  return {
    rawTxHex: Buffer.from(unsignedTx.to_bytes()).toString('hex'),
    feeLovelace,
  };
}

async function runTestnetStakingCheck() {
  const mnemonic = process.env.TESTNET_MNEMONIC?.trim();
  assert.ok(
    mnemonic && isValidSeedPhrase(mnemonic),
    'Hãy đặt biến môi trường TESTNET_MNEMONIC (seed phrase riêng cho mạng Testnet).'
  );

  const baseUrl =
    process.env.KOIOS_TESTNET_URL?.trim() || 'https://preprod.koios.rest/api/v1';

  const nodeConfig: CardanoNodeConfig = {
    network: 'testnet',
    baseUrl,
  };

  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const addrsTest = deriveWalletAddresses(acc0, 'testnet');
  assert.equal(validateCardanoAddress(addrsTest.baseAddress, 'testnet').valid, true);

  const stakeKeyHashHex = Buffer.from(
    acc0.stakingPublicKey.hash().to_bytes()
  ).toString('hex');

  const [snapshot, poolId] = await Promise.all([
    fetchHotWalletSnapshot(nodeConfig, addrsTest.baseAddress, {
      stakeAddress: addrsTest.stakeAddress,
      ttlOffsetSlots: 7200,
    }),
    process.env.TESTNET_POOL_ID?.trim()
      ? Promise.resolve(process.env.TESTNET_POOL_ID.trim())
      : fetchActivePreprodPoolId(baseUrl),
  ]);

  const isRegistered = Boolean(snapshot.stakingInfo?.isRegistered);
  const currentPool = snapshot.stakingInfo?.delegatedPoolId ?? 'None';

  console.log('Testnet Base Address:', addrsTest.baseAddress);
  console.log('Testnet Stake Address:', addrsTest.stakeAddress);
  console.log('Stake Key Hash:', stakeKeyHashHex);
  console.log('Target Preprod Pool ID:', poolId);
  console.log(
    'Stake Status:',
    isRegistered ? 'REGISTERED' : 'NOT_REGISTERED',
    '| Current Pool:',
    currentPool
  );
  console.log('Testnet UTXO count:', snapshot.utxos.length);

  assert.ok(
    snapshot.utxos.length > 0,
    'Địa chỉ testnet chưa có UTXO (hãy nạp tADA từ faucet cho địa chỉ Testnet Base Address).'
  );

  const certs: CardanoWasm.Certificate[] = [];
  if (!isRegistered) {
    certs.push(buildStakeRegistrationCert(stakeKeyHashHex));
  }
  certs.push(buildStakeDelegationCert(stakeKeyHashHex, poolId));

  const keyDeposit = snapshot.protocolParams.keyDepositLovelace ?? '2000000';
  const minFeeA = snapshot.protocolParams.minFeeA ?? '44';
  const minFeeB = snapshot.protocolParams.minFeeB ?? '155381';

  const built = buildStakingTxHex({
    changeAddressBech32: addrsTest.baseAddress,
    utxos: snapshot.utxos,
    certs,
    keyDepositLovelace: keyDeposit,
    minFeeA,
    minFeeB,
    ttlSlot: snapshot.recommendedTtlSlot,
  });

  const inspected = inspectStakingFromRawTxHex(built.rawTxHex);
  console.log(
    'Inspected Certs:',
    inspected.certificates.map((c) => c.type).join(' + '),
    '| Requires Staking Witness:',
    inspected.requiresStakingKeyWitness,
    '| Fee (lovelace):',
    built.feeLovelace
  );

  const rawPayload = {
    kind: 'CARDANO_RAW_TX',
    network: 'testnet',
    rawTxHex: built.rawTxHex,
  };

  const qr1Check = validateScannedQrData(JSON.stringify(rawPayload), {
    expectedKind: 'CARDANO_RAW_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(qr1Check.valid, true);

  const signedPayload = signRawTransactionOffline(built.rawTxHex, acc0, {
    signWithStakingKey: true,
    network: 'testnet',
  });

  const qr2Check = validateScannedQrData(JSON.stringify(signedPayload), {
    expectedKind: 'CARDANO_SIGNED_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(qr2Check.valid, true);

  let signedDeregPayload: ReturnType<typeof signRawTransactionOffline> | null = null;

  if (process.env.TESTNET_DEREGISTER === '1') {
    assert.equal(
      isRegistered,
      true,
      'Stake key hiện chưa đăng ký trên Preprod nên không thể gửi DEREGISTER.'
    );

    const availableRewards = BigInt(snapshot.stakingInfo?.availableRewardsLovelace ?? '0');
    assert.equal(
      availableRewards,
      0n,
      `Stake address còn ${availableRewards} lovelace reward chưa rút. Hãy rút reward trước khi hủy đăng ký.`
    );

    const deregBuilt = buildStakingTxHex({
      changeAddressBech32: addrsTest.baseAddress,
      utxos: snapshot.utxos,
      certs: [buildStakeDeregistrationCert(stakeKeyHashHex)],
      keyDepositLovelace: keyDeposit,
      minFeeA,
      minFeeB,
      ttlSlot: snapshot.recommendedTtlSlot,
    });
    const deregInspected = inspectStakingFromRawTxHex(deregBuilt.rawTxHex);
    console.log(
      'Deregister Certs:',
      deregInspected.certificates.map((c) => c.type).join(' + '),
      '| Requires Staking Witness:',
      deregInspected.requiresStakingKeyWitness,
      '| Fee (lovelace):',
      deregBuilt.feeLovelace
    );
    assert.equal(deregInspected.requiresStakingKeyWitness, true);

    const deregRawQr = {
      kind: 'CARDANO_RAW_TX',
      network: 'testnet',
      rawTxHex: deregBuilt.rawTxHex,
    };
    const deregQr1Check = validateScannedQrData(JSON.stringify(deregRawQr), {
      expectedKind: 'CARDANO_RAW_TX',
      expectedNetwork: 'testnet',
    });
    assert.equal(deregQr1Check.valid, true);

    signedDeregPayload = signRawTransactionOffline(deregBuilt.rawTxHex, acc0, {
      signWithStakingKey: true,
      network: 'testnet',
    });
    assert.equal(
      signedDeregPayload.witnessCount,
      2,
      'Giao dịch DEREGISTER phải có đủ 2 witness (payment + staking)'
    );

    const deregQr2Check = validateScannedQrData(JSON.stringify(signedDeregPayload), {
      expectedKind: 'CARDANO_SIGNED_TX',
      expectedNetwork: 'testnet',
    });
    assert.equal(deregQr2Check.valid, true);
  }

  if (process.env.SUBMIT_TESTNET === '1') {
    const targetSigned =
      process.env.TESTNET_DEREGISTER === '1' && signedDeregPayload
        ? signedDeregPayload
        : signedPayload;

    const submitted = await submitSignedTransaction(
      nodeConfig,
      targetSigned.signedTxHex
    );
    console.log(
      process.env.TESTNET_DEREGISTER === '1'
        ? 'Submitted Testnet DEREGISTER Tx Hash:'
        : 'Submitted Testnet Staking Tx Hash:',
      submitted.txHash
    );
  } else {
    console.log(
      'Dry-check Staking hoàn tất (chưa gửi lên mạng). Đặt SUBMIT_TESTNET=1 để phát sóng thật.'
    );
  }

  wipeDerivedKeys(acc0);
  rootKey.free();
}

runTestnetStakingCheck().catch((err) => {
  console.error(err);
  process.exit(1);
});