import assert from 'node:assert/strict';
import {
  generateSeedPhrase,
  isValidSeedPhrase,
  mnemonicToRootKey,
  deriveAccountKeys,
  wipeDerivedKeys,
} from '../core/crypto';
import {
  deriveWalletAddresses,
  validateCardanoAddress,
  normalizeAndValidatePoolId,
} from '../core/address';
import {
  buildRawTransaction,
  inspectRawTransactionHex,
  signRawTransactionOffline,
} from '../core/transaction';
import {
  buildStakeDelegationCert,
  inspectStakingFromRawTxHex,
} from '../core/staking';
import { validateScannedQrData } from '../security/qrValidator';

// Tạo một UTXO hash 32 bytes (64 hex chars) mẫu cho test cục bộ
const SAMPLE_UTXO_TX_HASH = '11'.repeat(32);
// Pool key hash 28 bytes (56 hex chars) mẫu để kiểm thử định dạng pool
const SAMPLE_POOL_KEY_HASH_HEX = '22'.repeat(28);

const protocolParams = {
  minFeeA: '44',
  minFeeB: '155381',
  poolDepositLovelace: '500000000',
  keyDepositLovelace: '2000000',
  maxValueSize: 5000,
  maxTxSize: 16384,
  coinsPerUtxoByte: '4310',
};

function runWalletTests() {
  // 1. Kiểm thử BIP-39 & CIP-1852 + dẫn xuất địa chỉ mainnet/testnet
  const mnemonic = generateSeedPhrase(256);
  assert.equal(isValidSeedPhrase(mnemonic), true, 'Seed phrase 24 từ phải hợp lệ');

  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const acc1 = deriveAccountKeys(rootKey, 1, 0);

  const addrsMainnet = deriveWalletAddresses(acc0, 'mainnet');
  const addrsTestnet = deriveWalletAddresses(acc0, 'testnet');
  const recipientMainnet = deriveWalletAddresses(acc1, 'mainnet');

  assert.equal(addrsMainnet.baseAddress.startsWith('addr1'), true);
  assert.equal(addrsMainnet.stakeAddress.startsWith('stake1'), true);
  assert.equal(addrsTestnet.baseAddress.startsWith('addr_test1'), true);
  assert.equal(addrsTestnet.stakeAddress.startsWith('stake_test1'), true);

  const addrCheck = validateCardanoAddress(addrsMainnet.baseAddress, 'mainnet');
  assert.equal(addrCheck.valid, true);

  // 2. Kiểm thử dựng Raw Tx (QR 1), kiểm tra trực quan, ký offline (QR 2) & qrValidator
  const rawPayload = buildRawTransaction({
    network: 'mainnet',
    changeAddress: addrsMainnet.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: addrsMainnet.baseAddress,
        coinLovelace: '10000000', // 10 ADA
      },
    ],
    outputs: [
      {
        recipientAddress: recipientMainnet.baseAddress,
        amountLovelace: '2000000', // 2 ADA
      },
    ],
    protocolParams,
    ttlSlot: 120_000_000,
  });

  const qr1Json = JSON.stringify(rawPayload);
  const qr1Check = validateScannedQrData(qr1Json, {
    expectedKind: 'CARDANO_RAW_TX',
    expectedNetwork: 'mainnet',
  });
  assert.equal(qr1Check.valid, true, 'Mã QR 1 CARDANO_RAW_TX phải vượt qua qrValidator');

  const summary = inspectRawTransactionHex(rawPayload.rawTxHex, addrsMainnet.baseAddress);
  assert.equal(summary.outputs.length, 1);
  assert.equal(summary.outputs[0].address, recipientMainnet.baseAddress);
  assert.equal(summary.outputs[0].adaAmount, '2');

  const signedPayload = signRawTransactionOffline(rawPayload.rawTxHex, acc0, {
    signWithStakingKey: false,
  });
  assert.equal(signedPayload.witnessCount, 1);

  const qr2Json = JSON.stringify(signedPayload);
  const qr2Check = validateScannedQrData(qr2Json, {
    expectedKind: 'CARDANO_SIGNED_TX',
    expectedNetwork: 'mainnet',
  });
  assert.equal(qr2Check.valid, true, 'Mã QR 2 CARDANO_SIGNED_TX phải vượt qua qrValidator');

  // 3. Kiểm thử Staking Delegation (pool1... & hex) + witness stakingKey
  const poolInfo = normalizeAndValidatePoolId(SAMPLE_POOL_KEY_HASH_HEX);
  assert.equal(poolInfo.valid, true);
  assert.equal(poolInfo.bech32PoolId?.startsWith('pool1'), true);

  const delegationCert = buildStakeDelegationCert(
    addrsMainnet.stakeKeyHashHex,
    poolInfo.bech32PoolId!
  );

  const stakeRawTx = buildRawTransaction({
    network: 'mainnet',
    changeAddress: addrsMainnet.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 1,
        address: addrsMainnet.baseAddress,
        coinLovelace: '15000000', // 15 ADA
      },
    ],
    outputs: [],
    protocolParams,
    ttlSlot: 120_000_000,
    certificates: [delegationCert],
  });

  const stakingInspection = inspectStakingFromRawTxHex(stakeRawTx.rawTxHex);
  assert.equal(stakingInspection.requiresStakingKeyWitness, true);
  assert.equal(stakingInspection.certificates[0]?.type, 'STAKE_DELEGATION');
  assert.equal(
    stakingInspection.certificates[0]?.poolIdBech32,
    poolInfo.bech32PoolId
  );

  const signedStakeTx = signRawTransactionOffline(stakeRawTx.rawTxHex, acc0, {
    signWithStakingKey: true,
  });
  assert.equal(
    signedStakeTx.witnessCount,
    2,
    'Giao dịch delegation phải có 2 witness (payment + staking)'
  );

  // Dọn khóa khỏi bộ nhớ sau test
  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();

  console.log('ALL WALLET CORE & QR TESTS PASSED!');
}

runWalletTests();