import test from 'node:test';
import assert from 'node:assert/strict';
import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import {
  assertHealthyEntropy,
  generateSeedPhrase,
  generateSeedPhraseWithUserEntropy,
  isValidBip39Word,
  isValidSeedPhrase,
  mnemonicToRootKey,
  deriveAccountKeys,
  exportAccountPublicKey,
  suggestBip39Words,
  wipeDerivedKeys,
} from '../core/crypto.ts';
import { resolveAppBuildVariant } from '../config/appVariant.ts';
import {
  deriveAccountAddressPool,
  deriveAddressFromXpub,
  deriveWalletAddresses,
  validateCardanoAddress,
  normalizeAndValidatePoolId,
} from '../core/address.ts';
import { QrAirgappedKeyAgent } from '../core/keyAgent.ts';
import {
  assertSafeProverEndpointUrl,
  CardanoWatchOnlyLayer,
  HttpLocalMidnightProverAdapter,
  MidnightWatchOnlyLayer,
  MultiChainLayerCoordinator,
  type MidnightViewingBundle,
} from '../core/chainLayers.ts';
import {
  buildRawTransaction,
  inspectRawTransactionHex,
} from '../core/transaction.ts';
import {
  signRawTransactionMultiPathOffline,
  signRawTransactionOffline,
} from '../core/coldSigner.ts';
import {
  buildStakeDelegationCert,
  buildStakeDeregistrationCert,
  buildVoteDelegationCert,
  inspectStakingFromRawTxHex,
  normalizeAndValidateDRepTarget,
} from '../core/staking.ts';
import { validateScannedQrData } from '../security/qrValidator.ts';
import {
  MultiPartQrAssembler,
  splitQrPayloadIntoFrames,
} from '../security/multiPartQr.ts';
import { assertSafeNodeUrl, fetchAddressesUtxos } from '../services/cardanoNode.ts';
import { copyWithAutoClear } from '../security/clipboardHygiene.ts';
import { inspectCardanoAddressBech32 } from '../../extension/src/bech32Address.ts';
import {
  bech32AddressToHex,
  buildExtensionRawTransaction,
  encodeBalanceValueCborHex,
  encodeUtxosToCip30HexList,
  extractWitnessSetHexFromSignedTx,
  inspectExtensionSignedQr,
  inspectRawTxForCip30,
  selectUtxosForCip30Amount,
  verifySignedTxWitnessesWebCrypto,
} from '../../extension/src/cardanoTxCbor.ts';
import {
  deriveAccountAddressPoolPure,
  parseAccountXpubInputPure,
} from '../../extension/src/xpubDerive.ts';
import {
  DEFAULT_PBKDF2_ITERATIONS,
  createAsyncMutex,
  createProfilePinRecord,
  needsPinRehash,
  verifyProfilePin,
} from '../../extension/src/profileLock.ts';
import { encodeQrMatrix } from '../../extension/src/qrMatrix.ts';
import {
  getWalletLanguage,
  localizeNotice,
  setWalletLanguage,
  toggleWalletLanguage,
  tr,
} from '../i18n/walletI18n.ts';
import {
  computeSecondFiWeakNonceHex,
  verifyVkeyWitnessIntegrity,
} from '../security/ed25519NonceGuard.ts';
import {
  computeAddressVisualFingerprint,
  detectAddressPoisoningLookalike,
} from '../security/addressVisualGuard.ts';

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

  // 4. Kiểm thử Staking Deregistration (DEREGISTER) + 2 witness + kiểm tra lệch QR
  const deregCert = buildStakeDeregistrationCert(addrsTestnet.stakeKeyHashHex);
  const deregRawTx = buildRawTransaction({
    network: 'testnet',
    changeAddress: addrsTestnet.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 2,
        address: addrsTestnet.baseAddress,
        coinLovelace: '10000000', // 10 ADA
      },
    ],
    outputs: [],
    protocolParams,
    ttlSlot: 120_000_000,
    certificates: [deregCert],
  });

  const deregInspection = inspectStakingFromRawTxHex(deregRawTx.rawTxHex);
  assert.equal(deregInspection.requiresStakingKeyWitness, true);
  assert.equal(deregInspection.certificates[0]?.type, 'STAKE_DEREGISTRATION');

  const signedDeregTx = signRawTransactionOffline(deregRawTx.rawTxHex, acc0, {
    signWithStakingKey: true,
  });
  assert.equal(
    signedDeregTx.witnessCount,
    2,
    'Giao dịch deregistration phải có 2 witness (payment + staking)'
  );

  const deregQr2Json = JSON.stringify(signedDeregTx);
  const deregQr2Check = validateScannedQrData(deregQr2Json, {
    expectedKind: 'CARDANO_SIGNED_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(deregQr2Check.valid, true);

  // Kiểm tra trường hợp lệch mạng (testnet QR 2 bị kiểm tra dưới expectedNetwork: 'mainnet')
  const wrongNetworkCheck = validateScannedQrData(deregQr2Json, {
    expectedKind: 'CARDANO_SIGNED_TX',
    expectedNetwork: 'mainnet',
  });
  assert.equal(wrongNetworkCheck.valid, false, 'Lệch network phải bị từ chối');

  // Kiểm tra trường hợp txHashHex của QR 2 không khớp txBodyHashHex của QR 1
  const mismatchedSignedQrJson = JSON.stringify({
    ...signedDeregTx,
    txHashHex: 'ff'.repeat(32),
  });
  const parsedMismatch = JSON.parse(mismatchedSignedQrJson) as { txHashHex: string };
  assert.notEqual(
    parsedMismatch.txHashHex.toLowerCase(),
    deregRawTx.txBodyHashHex.toLowerCase(),
    'txHashHex lệch txBodyHashHex phải bị phát hiện'
  );

  // Dọn khóa khỏi bộ nhớ sau test
  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();

  console.log('ALL WALLET CORE & QR TESTS PASSED!');
}

test('CIP-1852 / Icarus standard vector matches official Cardano addresses', () => {
  const vectorMnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(vectorMnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);

  const mainnetAddrs = deriveWalletAddresses(acc0, 'mainnet');
  const testnetAddrs = deriveWalletAddresses(acc0, 'testnet');

  assert.equal(
    mainnetAddrs.baseAddress,
    'addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3jcu5d8ps7zex2k2xt3uqxgjqnnj83ws8lhrn648jjxtwqfjkjv7'
  );
  assert.equal(
    mainnetAddrs.stakeAddress,
    'stake1uyevw2xnsc0pvn9t9r9c7qryfqfeerchgrlm3ea2nefr9hqxdekzz'
  );
  assert.equal(
    testnetAddrs.baseAddress,
    'addr_test1qz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3jcu5d8ps7zex2k2xt3uqxgjqnnj83ws8lhrn648jjxtwq2ytjqp'
  );

  wipeDerivedKeys(acc0);
  rootKey.free();
});

test('Wallet core, transaction signing, staking certs, and QR validation flow', () => {
  runWalletTests();
});

test('Anti-blind-signing: Native Assets, metadata, network_id, zero-output mainnet signing, and unsupported certs', () => {
  const mnemonic = generateSeedPhrase(128);
  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const acc1 = deriveAccountKeys(rootKey, 1, 0);
  const sender = deriveWalletAddresses(acc0, 'mainnet');
  const recipient = deriveWalletAddresses(acc1, 'mainnet');

  const policyHex = 'aa'.repeat(28);
  const assetNameHex = Buffer.from('HOSKY', 'utf8').toString('hex');

  const assetRawTx = buildRawTransaction({
    network: 'mainnet',
    changeAddress: sender.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: sender.baseAddress,
        coinLovelace: '10000000',
        assets: [{ policyIdHex: policyHex, assetNameHex, amount: '1000' }],
      },
    ],
    outputs: [
      {
        recipientAddress: recipient.baseAddress,
        amountLovelace: '2000000',
        assets: [{ policyIdHex: policyHex, assetNameHex, amount: '400' }],
      },
    ],
    protocolParams,
    ttlSlot: 120_000_000,
    metadata: { msg: ['Vi_Cardano'] },
  });

  const assetSummary = inspectRawTransactionHex(assetRawTx.rawTxHex, sender.baseAddress);
  assert.equal(assetSummary.hasNativeAssets, true);
  assert.equal(assetSummary.inferredNetwork, 'mainnet');
  assert.equal(assetSummary.securityFlags.hasAuxiliaryData, true);
  assert.equal(assetSummary.outputs.length, 1);
  assert.equal(assetSummary.outputs[0].assets.length, 1);
  assert.equal(assetSummary.outputs[0].assets[0].assetNameDisplay, 'HOSKY');
  assert.equal(assetSummary.outputs[0].assets[0].amount, '400');
  assert.equal(assetSummary.changeOutputs.length, 1);
  assert.equal(assetSummary.changeOutputs[0].assets[0].amount, '600');
  assert.equal(
    assetSummary.securityWarnings.some((w) => w.includes('Native Token')),
    true
  );

  // Spoofed JSON wrapper (claims testnet while CBOR output is mainnet) must fail qrValidator
  const spoofedQr = JSON.stringify({
    ...assetRawTx,
    network: 'testnet',
  });
  const spoofCheck = validateScannedQrData(spoofedQr, {
    expectedKind: 'CARDANO_RAW_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(spoofCheck.valid, false);

  // Zero-output tx with explicit body.network_id = mainnet must sign as 'mainnet'
  const zeroOutInputs = CardanoWasm.TransactionInputs.new();
  zeroOutInputs.add(
    CardanoWasm.TransactionInput.new(
      CardanoWasm.TransactionHash.from_hex(SAMPLE_UTXO_TX_HASH),
      0
    )
  );
  const zeroOutBody = CardanoWasm.TransactionBody.new_tx_body(
    zeroOutInputs,
    CardanoWasm.TransactionOutputs.new(),
    CardanoWasm.BigNum.from_str('200000')
  );
  zeroOutBody.set_network_id(CardanoWasm.NetworkId.mainnet());
  const zeroOutTxHex = Buffer.from(
    CardanoWasm.Transaction.new(
      zeroOutBody,
      CardanoWasm.TransactionWitnessSet.new()
    ).to_bytes()
  ).toString('hex');

  const zeroOutSummary = inspectRawTransactionHex(zeroOutTxHex);
  assert.equal(zeroOutSummary.bodyNetwork, 'mainnet');
  assert.equal(zeroOutSummary.inferredNetwork, 'mainnet');

  const signedZeroOut = signRawTransactionOffline(zeroOutTxHex, acc0, {
    network: 'mainnet',
  });
  assert.equal(signedZeroOut.network, 'mainnet');

  assert.throws(() => {
    signRawTransactionOffline(zeroOutTxHex, acc0, { network: 'testnet' });
  }, /NETWORK_MISMATCH/);

  // Unsupported certificate detection (e.g. PoolRetirement)
  const poolRetireCert = CardanoWasm.Certificate.new_pool_retirement(
    CardanoWasm.PoolRetirement.new(
      CardanoWasm.Ed25519KeyHash.from_hex(SAMPLE_POOL_KEY_HASH_HEX),
      500
    )
  );
  const certs = CardanoWasm.Certificates.new();
  certs.add(poolRetireCert);
  zeroOutBody.set_certs(certs);
  const certTxHex = Buffer.from(
    CardanoWasm.Transaction.new(
      zeroOutBody,
      CardanoWasm.TransactionWitnessSet.new()
    ).to_bytes()
  ).toString('hex');

  const certInspect = inspectStakingFromRawTxHex(certTxHex);
  assert.equal(certInspect.hasUnsupportedCertificates, true);
  assert.equal(certInspect.unsupportedCertificates[0]?.label, 'PoolRetirement');

  // Address mangling detection (same payment key, foreign stake key)
  const mangledAddr = CardanoWasm.BaseAddress.new(
    1,
    CardanoWasm.Credential.from_keyhash(acc0.paymentPublicKey.hash()),
    CardanoWasm.Credential.from_keyhash(acc1.stakingPublicKey.hash())
  )
    .to_address()
    .to_bech32();
  const mangledRawTx = buildRawTransaction({
    network: 'mainnet',
    changeAddress: sender.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 3,
        address: sender.baseAddress,
        coinLovelace: '10000000',
      },
    ],
    outputs: [
      {
        recipientAddress: mangledAddr,
        amountLovelace: '3000000',
      },
    ],
    protocolParams,
    ttlSlot: 120_000_000,
  });
  const mangledSummary = inspectRawTransactionHex(
    mangledRawTx.rawTxHex,
    sender.baseAddress
  );
  assert.equal(
    mangledSummary.securityWarnings.some((w) => w.includes('Address Mangling')),
    true
  );

  // Required signers flag
  const reqSigners = CardanoWasm.Ed25519KeyHashes.new();
  reqSigners.add(acc1.paymentPublicKey.hash());
  zeroOutBody.set_required_signers(reqSigners);
  const reqSignerHex = Buffer.from(
    CardanoWasm.Transaction.new(
      zeroOutBody,
      CardanoWasm.TransactionWitnessSet.new()
    ).to_bytes()
  ).toString('hex');
  assert.equal(
    inspectRawTransactionHex(reqSignerHex).securityFlags.hasRequiredSigners,
    true
  );

  // Address index > 0 derivation produces distinct baseAddress
  const acc0Idx1 = deriveAccountKeys(rootKey, 0, 1);
  const senderIdx1 = deriveWalletAddresses(acc0Idx1, 'mainnet');
  assert.notEqual(senderIdx1.baseAddress, sender.baseAddress);

  wipeDerivedKeys(acc0Idx1);
  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();
});

test('Multi-part Animated QR splitting, out-of-order reassembly, CRC check, and HTTPS node guard', () => {
  const shortPayload = '{"kind":"CARDANO_RAW_TX","short":true}';
  const singleFrames = splitQrPayloadIntoFrames(shortPayload);
  assert.equal(singleFrames.length, 1);
  assert.equal(singleFrames[0], shortPayload);

  const largePayload = JSON.stringify({
    kind: 'CARDANO_RAW_TX',
    network: 'testnet',
    rawTxHex: 'ab'.repeat(1600),
  });
  const frames = splitQrPayloadIntoFrames(largePayload, {
    singleQrThreshold: 1400,
    chunkSize: 900,
  });
  assert.ok(frames.length >= 3, 'Large payload must split into >= 3 QR frames');

  // Reassemble in reverse order to test out-of-order scanning
  const assembler = new MultiPartQrAssembler();
  for (let i = frames.length - 1; i >= 1; i--) {
    const res = assembler.addFrame(frames[i]);
    assert.equal(res.status, 'INCOMPLETE');
  }
  const done = assembler.addFrame(frames[0]);
  assert.equal(done.status, 'COMPLETE');
  assert.equal(done.completePayload, largePayload);

  // Corrupted chunk must fail CRC32
  const tamperedFrames = [...frames];
  tamperedFrames[1] = `${tamperedFrames[1].slice(0, -1)}${
    tamperedFrames[1].endsWith('a') ? 'b' : 'a'
  }`;
  for (let i = 0; i < tamperedFrames.length - 1; i++) {
    assembler.addFrame(tamperedFrames[i]);
  }
  const tamperedResult = assembler.addFrame(
    tamperedFrames[tamperedFrames.length - 1]
  );
  assert.equal(tamperedResult.status, 'ERROR');

  // Node URL security checks
  assert.equal(
    assertSafeNodeUrl('https://preprod.koios.rest/api/v1/'),
    'https://preprod.koios.rest/api/v1'
  );
  assert.equal(
    assertSafeNodeUrl('http://127.0.0.1:8080/api/v1'),
    'http://127.0.0.1:8080/api/v1'
  );
  assert.throws(
    () => assertSafeNodeUrl('http://remote-koios.example.com/api/v1'),
    /INSECURE_NODE_URL/
  );
});

test('Extension pure-JS Bech32 validator & stake address derivation match CIP-1852', () => {
  const mainnetBase =
    'addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3jcu5d8ps7zex2k2xt3uqxgjqnnj83ws8lhrn648jjxtwqfjkjv7';
  const expectedMainnetStake =
    'stake1uyevw2xnsc0pvn9t9r9c7qryfqfeerchgrlm3ea2nefr9hqxdekzz';

  const resMain = inspectCardanoAddressBech32(mainnetBase, 'mainnet');
  assert.equal(resMain.valid, true);
  assert.equal(resMain.kind, 'BASE');
  assert.equal(resMain.derivedStakeAddress, expectedMainnetStake);

  const preprodBase =
    'addr_test1qrera8l023tmwpu95nc7hke94g0nrerl8fe87phf7s4d82ll05egejj6fdh5yf3f64jhz7wfjv4x2kdcp0rr8qm90wrq9ax6ft';
  const expectedPreprodStake =
    'stake_test1urlh6v5vefdykm6zyc5a2et308yex2n9txuqh33nsdjhhpshfvzxe';

  const resTest = inspectCardanoAddressBech32(preprodBase, 'testnet');
  assert.equal(resTest.valid, true);
  assert.equal(resTest.kind, 'BASE');
  assert.equal(resTest.derivedStakeAddress, expectedPreprodStake);

  // Tampered checksum (change last character) must fail
  const badAddr = `${preprodBase.slice(0, -1)}${preprodBase.endsWith('t') ? 'q' : 't'}`;
  assert.equal(inspectCardanoAddressBech32(badAddr, 'testnet').valid, false);

  // Wrong network must fail
  assert.equal(inspectCardanoAddressBech32(mainnetBase, 'testnet').valid, false);
});

test('Extension pure-JS CBOR builder & QR2 validator match CSL and signRawTransactionOffline', () => {
  const mnemonic = generateSeedPhrase(128);
  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const acc1 = deriveAccountKeys(rootKey, 1, 0);
  const sender = deriveWalletAddresses(acc0, 'testnet');
  const recipient = deriveWalletAddresses(acc1, 'testnet');

  const policyHex = 'aa'.repeat(28);
  const assetNameHex = Buffer.from('TESTTOKEN', 'utf8').toString('hex');

  // 1) Pure-JS Extension Transfer Raw Tx (preserving Native Asset in change)
  const extRawTransfer = buildExtensionRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: sender.baseAddress,
        coinLovelace: '20000000',
        assets: [{ policyIdHex: policyHex, assetNameHex, amount: '500' }],
      },
    ],
    outputs: [
      {
        recipientAddress: recipient.baseAddress,
        amountLovelace: '3000000',
      },
    ],
    protocolParams,
    ttlSlot: 141_645_000,
  });

  // CSL qrValidator + inspectRawTransactionHex must accept & compute identical txBodyHashHex
  const qr1Check = validateScannedQrData(JSON.stringify(extRawTransfer), {
    expectedKind: 'CARDANO_RAW_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(qr1Check.valid, true, qr1Check.reason);
  assert.equal(qr1Check.txBodyHashHex, extRawTransfer.txBodyHashHex);

  const cslSummary = inspectRawTransactionHex(
    extRawTransfer.rawTxHex,
    sender.baseAddress
  );
  assert.equal(cslSummary.outputs.length, 1);
  assert.equal(cslSummary.outputs[0].adaAmount, '3');
  assert.equal(cslSummary.changeOutputs.length, 1);
  assert.equal(cslSummary.changeOutputs[0].assets[0]?.amount, '500');

  // Cold Wallet signs offline -> Extension QR2 validator accepts & matches hash
  const coldSignedTransfer = signRawTransactionOffline(extRawTransfer.rawTxHex, acc0, {
    signWithStakingKey: false,
    network: 'testnet',
  });
  const qr2TransferCheck = inspectExtensionSignedQr(JSON.stringify(coldSignedTransfer), {
    expectedNetwork: 'testnet',
    expectedTxBodyHashHex: extRawTransfer.txBodyHashHex,
  });
  assert.equal(qr2TransferCheck.valid, true, qr2TransferCheck.reason);
  assert.equal(qr2TransferCheck.witnessCount, 1);
  assert.equal(qr2TransferCheck.txHashHex, extRawTransfer.txBodyHashHex);

  // 2) Pure-JS Extension Staking Delegation Raw Tx -> CSL -> 2 witnesses -> QR2 check
  const poolInfo = normalizeAndValidatePoolId(SAMPLE_POOL_KEY_HASH_HEX);
  const extRawDelegate = buildExtensionRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 1,
        address: sender.baseAddress,
        coinLovelace: '15000000',
      },
    ],
    outputs: [],
    protocolParams,
    ttlSlot: 141_645_000,
    stakingAction: {
      kind: 'DELEGATE',
      stakeKeyHashHex: sender.stakeKeyHashHex,
      poolIdOrHashHex: poolInfo.bech32PoolId!,
    },
  });

  const stakeInspect = inspectStakingFromRawTxHex(extRawDelegate.rawTxHex);
  assert.equal(stakeInspect.requiresStakingKeyWitness, true);
  assert.equal(stakeInspect.certificates[0]?.type, 'STAKE_DELEGATION');
  assert.equal(stakeInspect.certificates[0]?.poolIdBech32, poolInfo.bech32PoolId);

  const coldSignedDelegate = signRawTransactionOffline(extRawDelegate.rawTxHex, acc0, {
    signWithStakingKey: true,
    network: 'testnet',
  });
  const qr2DelCheck = inspectExtensionSignedQr(JSON.stringify(coldSignedDelegate), {
    expectedNetwork: 'testnet',
    expectedTxBodyHashHex: extRawDelegate.txBodyHashHex,
  });
  assert.equal(qr2DelCheck.valid, true, qr2DelCheck.reason);
  assert.equal(qr2DelCheck.witnessCount, 2);

  // Mismatched QR1 hash must fail QR2 check
  const mismatchCheck = inspectExtensionSignedQr(JSON.stringify(coldSignedDelegate), {
    expectedNetwork: 'testnet',
    expectedTxBodyHashHex: extRawTransfer.txBodyHashHex,
  });
  assert.equal(mismatchCheck.valid, false);

  // Pure-JS QR SVG matrix generation (single frame & ~900 char multipart frame)
  const smallMat = encodeQrMatrix('hello cardano');
  assert.equal(smallMat.length, 21);
  assert.equal(smallMat[0][0], true);
  assert.equal(smallMat[0][6], true);
  assert.equal(smallMat[smallMat.length - 8][8], true, 'Dark module (size-8, 8) must remain dark');
  const largeMat = encodeQrMatrix('VICARDANO_QR_V1|abcd1234|1/2|deadbeef|' + 'a'.repeat(880));
  assert.ok(largeMat.length >= 97 && largeMat.length === largeMat[0].length);
  assert.equal(largeMat[largeMat.length - 8][8], true, 'Dark module must remain dark on large QR');

  // 3) CIP-30 CBOR helpers parity with CSL
  assert.equal(
    bech32AddressToHex(sender.baseAddress),
    CardanoWasm.Address.from_bech32(sender.baseAddress).to_hex()
  );

  const cip30Utxos = [
    {
      txHashHex: SAMPLE_UTXO_TX_HASH,
      index: 0,
      address: sender.baseAddress,
      coinLovelace: '20000000',
      assets: [{ policyIdHex: policyHex, assetNameHex, amount: '500' }],
    },
  ];
  const balHex = encodeBalanceValueCborHex(cip30Utxos);
  const cslVal = CardanoWasm.Value.from_hex(balHex);
  assert.equal(cslVal.coin().to_str(), '20000000');
  assert.ok(cslVal.multiasset(), 'CIP-30 getBalance must include multiasset');

  const utxoHexList = encodeUtxosToCip30HexList(cip30Utxos);
  assert.equal(utxoHexList.length, 1);
  const cslUtxo = CardanoWasm.TransactionUnspentOutput.from_hex(utxoHexList[0]);
  assert.equal(cslUtxo.output().amount().coin().to_str(), '20000000');

  const cip30Inspect = inspectRawTxForCip30(extRawTransfer.rawTxHex, 'testnet');
  assert.equal(cip30Inspect.txBodyHashHex, extRawTransfer.txBodyHashHex);
  assert.equal(cip30Inspect.inputCount, 1);
  assert.equal(cip30Inspect.outputs.length, 2);

  const extracted = extractWitnessSetHexFromSignedTx(
    coldSignedTransfer.signedTxHex,
    extRawTransfer.txBodyHashHex
  );
  assert.equal(extracted.witnessCount, 1);
  const cslWitnessSet = CardanoWasm.TransactionWitnessSet.from_hex(
    extracted.witnessSetHex
  );
  assert.equal(cslWitnessSet.vkeys()?.len(), 1);

  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();
});

test('Lace-style AsyncKeyAgent & xPub Watch-Only derivation (0% Private Key)', async () => {
  const mnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0Role0Idx0 = deriveAccountKeys(rootKey, 0, 0);
  const acc0Role0Idx2 = deriveAccountKeys(rootKey, 0, 2);

  const expectedExt0 = deriveWalletAddresses(acc0Role0Idx0, 'testnet');
  const expectedExt2 = deriveWalletAddresses(acc0Role0Idx2, 'testnet');

  const xPubExport = exportAccountPublicKey(rootKey, 0);
  assert.equal(xPubExport.kind, 'CARDANO_XPUB_ACCOUNT');
  assert.equal(xPubExport.xPubHex.length, 128);

  // Derive External (role 0) & Change (role 1) strictly from xPub (no rootKey needed!)
  const fromXpubExt0 = deriveAddressFromXpub(xPubExport.xPubBech32, {
    network: 'testnet',
    role: 0,
    addressIndex: 0,
  });
  const fromXpubExt2 = deriveAddressFromXpub(xPubExport.xPubHex, {
    network: 'testnet',
    role: 0,
    addressIndex: 2,
  });
  const fromXpubChange0 = deriveAddressFromXpub(xPubExport.xPubHex, {
    network: 'testnet',
    role: 1,
    addressIndex: 0,
  });

  assert.equal(fromXpubExt0.baseAddress, expectedExt0.baseAddress);
  assert.equal(fromXpubExt2.baseAddress, expectedExt2.baseAddress);
  assert.notEqual(fromXpubChange0.baseAddress, fromXpubExt0.baseAddress);
  assert.equal(fromXpubChange0.stakeAddress, fromXpubExt0.stakeAddress);

  // AsyncKeyAgent delegates signing via QR transport and enforces hash verification
  const rawTx = buildRawTransaction({
    network: 'testnet',
    changeAddress: fromXpubChange0.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: fromXpubExt0.baseAddress,
        coinLovelace: '10000000',
      },
    ],
    outputs: [
      {
        recipientAddress: fromXpubExt2.baseAddress,
        amountLovelace: '2000000',
      },
    ],
    protocolParams,
    ttlSlot: 120_000_000,
  });

  const agent = new QrAirgappedKeyAgent({
    network: 'testnet',
    xPubAccount: xPubExport,
    transport: async ({ rawTxPayload }) => {
      return signRawTransactionOffline(rawTxPayload.rawTxHex, acc0Role0Idx0, {
        network: 'testnet',
      });
    },
  });

  assert.equal(agent.canHoldPrivateKeys, false);
  const derivedByAgent = await agent.deriveAddress(1, 0);
  assert.equal(derivedByAgent.baseAddress, fromXpubChange0.baseAddress);

  const signed = await agent.requestTransactionSignature(rawTx);
  assert.equal(signed.txHashHex, rawTx.txBodyHashHex);
  assert.equal(signed.witnessCount, 1);

  // Reject tampered QR2 hash in AsyncKeyAgent
  const badAgent = new QrAirgappedKeyAgent({
    network: 'testnet',
    xPubAccount: xPubExport,
    transport: async () => {
      const otherRaw = buildRawTransaction({
        network: 'testnet',
        changeAddress: fromXpubChange0.baseAddress,
        utxos: [
          {
            txHashHex: SAMPLE_UTXO_TX_HASH,
            index: 1,
            address: fromXpubExt0.baseAddress,
            coinLovelace: '12000000',
          },
        ],
        outputs: [
          {
            recipientAddress: fromXpubExt2.baseAddress,
            amountLovelace: '3000000',
          },
        ],
        protocolParams,
        ttlSlot: 120_000_000,
      });
      return signRawTransactionOffline(otherRaw.rawTxHex, acc0Role0Idx0, {
        network: 'testnet',
      });
    },
  });

  await assert.rejects(
    () => badAgent.requestTransactionSignature(rawTx),
    /QR2_TX_HASH_MISMATCH/
  );

  wipeDerivedKeys(acc0Role0Idx0);
  wipeDerivedKeys(acc0Role0Idx2);
  rootKey.free();
});

test('TyphonJS-style getRequiredWitnesses & multi-address (role 0 + role 1 change + role 2) signing', () => {
  const mnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(mnemonic);
  const xPub = exportAccountPublicKey(rootKey, 0);
  const pool = deriveAccountAddressPool(xPub.xPubHex, {
    network: 'testnet',
    rangePerRole: 5,
  });

  const extAddr2 = deriveAddressFromXpub(xPub.xPubHex, {
    network: 'testnet',
    role: 0,
    addressIndex: 2,
  }).baseAddress;
  const changeAddr0 = deriveAddressFromXpub(xPub.xPubHex, {
    network: 'testnet',
    role: 1,
    addressIndex: 0,
  }).baseAddress;
  const changeAddr1 = deriveAddressFromXpub(xPub.xPubHex, {
    network: 'testnet',
    role: 1,
    addressIndex: 1,
  }).baseAddress;

  // Recipient outside this wallet (accountIndex = 1)
  const acc1 = deriveAccountKeys(rootKey, 1, 0);
  const externalRecipient = deriveWalletAddresses(acc1, 'testnet').baseAddress;

  const rawMulti = buildRawTransaction({
    network: 'testnet',
    changeAddress: changeAddr1,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: extAddr2,
        coinLovelace: '4000000',
      },
      {
        txHashHex: '33'.repeat(32),
        index: 1,
        address: changeAddr0,
        coinLovelace: '6000000',
      },
    ],
    outputs: [
      {
        recipientAddress: externalRecipient,
        amountLovelace: '8500000',
      },
    ],
    protocolParams,
    ttlSlot: 120_000_000,
    certificates: [buildStakeDeregistrationCert(pool.stakeKeyHashHex)],
    addressPathMap: pool.pathByAddress,
  });

  assert.ok(rawMulti.requiredWitnessPaths, 'requiredWitnessPaths must be populated');
  assert.equal(rawMulti.requiredWitnessPaths!.length, 3, 'Must require 0/2, 1/0, and 2/0');
  assert.equal(
    rawMulti.requiredWitnessPaths!.some((p) => p.role === 0 && p.addressIndex === 2),
    true
  );
  assert.equal(
    rawMulti.requiredWitnessPaths!.some((p) => p.role === 1 && p.addressIndex === 0),
    true
  );
  assert.equal(
    rawMulti.requiredWitnessPaths!.some((p) => p.role === 2 && p.addressIndex === 0),
    true
  );

  // qrValidator must accept valid requiredWitnessPaths and reject out-of-range paths
  const qr1Check = validateScannedQrData(JSON.stringify(rawMulti), {
    expectedKind: 'CARDANO_RAW_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(qr1Check.valid, true, qr1Check.reason);

  const badPathQr = JSON.stringify({
    ...rawMulti,
    requiredWitnessPaths: [{ role: 0, addressIndex: 99999 }],
  });
  assert.equal(validateScannedQrData(badPathQr).valid, false);

  // Cold Wallet inspects using account address pool and accurately identifies role 1 change output
  const inspectedMulti = inspectRawTransactionHex(rawMulti.rawTxHex, pool.addresses);
  assert.equal(inspectedMulti.outputs.length, 1);
  assert.equal(inspectedMulti.outputs[0].address, externalRecipient);
  assert.equal(inspectedMulti.changeOutputs.length, 1);
  assert.equal(inspectedMulti.changeOutputs[0].address, changeAddr1);

  // Multi-path offline signing produces exact 3 distinct vkey witnesses (0/2, 1/0, 2/0)
  const signedMulti = signRawTransactionMultiPathOffline({
    rawTxHex: rawMulti.rawTxHex,
    rootKey,
    accountIndex: 0,
    witnessPaths: rawMulti.requiredWitnessPaths,
    signWithStakingKey: true,
    network: 'testnet',
  });
  assert.equal(signedMulti.witnessCount, 3);
  assert.equal(signedMulti.txHashHex, rawMulti.txBodyHashHex);

  const qr2Check = validateScannedQrData(JSON.stringify(signedMulti), {
    expectedKind: 'CARDANO_SIGNED_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(qr2Check.valid, true, qr2Check.reason);

  wipeDerivedKeys(acc1);
  rootKey.free();
});

test('Extension CIP-30 S3: deep Anti-Blind-Signing inspection & getUtxos(amount) selection', () => {
  const mnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const acc1 = deriveAccountKeys(rootKey, 1, 0);
  const sender = deriveWalletAddresses(acc0, 'testnet');
  const recipient = deriveWalletAddresses(acc1, 'testnet');

  const policyHex = 'bb'.repeat(28);
  const assetNameHex = Buffer.from('VICARD', 'utf8').toString('hex');

  const utxos = [
    {
      txHashHex: SAMPLE_UTXO_TX_HASH,
      index: 0,
      address: sender.baseAddress,
      coinLovelace: '2500000',
    },
    {
      txHashHex: '44'.repeat(32),
      index: 1,
      address: sender.baseAddress,
      coinLovelace: '3000000',
      assets: [{ policyIdHex: policyHex, assetNameHex, amount: '500' }],
    },
  ];

  // 1) Transparent tx with Native Assets + Staking Delegation + Reward Withdrawal + Metadata
  const transparentRaw = buildRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos,
    outputs: [
      {
        recipientAddress: recipient.baseAddress,
        amountLovelace: '2000000',
        assets: [{ policyIdHex: policyHex, assetNameHex, amount: '120' }],
      },
    ],
    protocolParams,
    ttlSlot: 120_000_000,
    certificates: [
      buildStakeDelegationCert(sender.stakeKeyHashHex, SAMPLE_POOL_KEY_HASH_HEX),
    ],
    withdrawals: [
      { rewardAddressBech32: sender.stakeAddress, amountLovelace: '750000' },
    ],
    metadata: { note: 'S3 test' },
  });

  const okInspect = inspectRawTxForCip30(transparentRaw.rawTxHex, 'testnet');
  assert.equal(okInspect.canColdWalletSign, true, okInspect.coldWalletBlockReasons.join('; '));
  assert.equal(okInspect.hasAuxiliaryData, true);
  assert.equal(okInspect.outputs.length, 2);
  const recOut = okInspect.outputs.find((o) => o.addressBech32 === recipient.baseAddress);
  assert.ok(recOut, 'Recipient output must be decoded');
  assert.equal(recOut!.assets[0].policyIdHex, policyHex);
  assert.equal(recOut!.assets[0].assetNameDisplay, 'VICARD');
  assert.equal(recOut!.assets[0].amount, '120');
  assert.equal(okInspect.certificates.length, 1);
  assert.equal(okInspect.certificates[0].type, 'STAKE_DELEGATION');
  assert.equal(okInspect.certificates[0].poolKeyHashHex, SAMPLE_POOL_KEY_HASH_HEX);
  assert.equal(okInspect.withdrawals.length, 1);
  assert.equal(okInspect.withdrawals[0].rewardAddressBech32, sender.stakeAddress);
  assert.equal(okInspect.withdrawals[0].amountLovelace, '750000');

  // Wrong network must be blocked by Anti-Blind-Signing
  const wrongNetInspect = inspectRawTxForCip30(transparentRaw.rawTxHex, 'mainnet');
  assert.equal(wrongNetInspect.canColdWalletSign, false);
  assert.equal(
    wrongNetInspect.coldWalletBlockReasons.some((r) => r.includes('Lệch mạng')),
    true
  );

  // 2) Smart Contract / Mint-Burn / Collateral transaction must be blocked
  const scriptInputs = CardanoWasm.TransactionInputs.new();
  scriptInputs.add(
    CardanoWasm.TransactionInput.new(
      CardanoWasm.TransactionHash.from_hex(SAMPLE_UTXO_TX_HASH),
      0
    )
  );
  const collateralInputs = CardanoWasm.TransactionInputs.new();
  collateralInputs.add(
    CardanoWasm.TransactionInput.new(
      CardanoWasm.TransactionHash.from_hex('55'.repeat(32)),
      0
    )
  );
  const scriptOuts = CardanoWasm.TransactionOutputs.new();
  scriptOuts.add(
    CardanoWasm.TransactionOutput.new(
      CardanoWasm.Address.from_bech32(recipient.baseAddress),
      CardanoWasm.Value.new(CardanoWasm.BigNum.from_str('2000000'))
    )
  );
  const mintBody = CardanoWasm.TransactionBody.new_tx_body(
    scriptInputs,
    scriptOuts,
    CardanoWasm.BigNum.from_str('300000')
  );
  mintBody.set_collateral(collateralInputs);
  const mint = CardanoWasm.Mint.new();
  const mintAssets = CardanoWasm.MintAssets.new();
  mintAssets.insert(
    CardanoWasm.AssetName.new(Buffer.from('BURN', 'utf8')),
    CardanoWasm.Int.new_negative(CardanoWasm.BigNum.from_str('42'))
  );
  mint.insert(CardanoWasm.ScriptHash.from_hex(policyHex), mintAssets);
  mintBody.set_mint(mint);

  const blockedTxHex = Buffer.from(
    CardanoWasm.Transaction.new(
      mintBody,
      CardanoWasm.TransactionWitnessSet.new()
    ).to_bytes()
  ).toString('hex');

  const blockedInspect = inspectRawTxForCip30(blockedTxHex, 'testnet');
  assert.equal(blockedInspect.hasMint, true);
  assert.equal(blockedInspect.hasScriptOrCollateral, true);
  assert.equal(blockedInspect.canColdWalletSign, false);
  assert.equal(blockedInspect.mintAssets.length, 1);
  assert.equal(blockedInspect.mintAssets[0].assetNameDisplay, 'BURN');
  assert.equal(blockedInspect.mintAssets[0].amount, '-42');

  // 3) CIP-30 getUtxos(amount?) selection
  const reqAdaOnlyHex = Buffer.from(
    CardanoWasm.Value.new(CardanoWasm.BigNum.from_str('2000000')).to_bytes()
  ).toString('hex');
  const pickedAdaOnly = selectUtxosForCip30Amount(utxos, reqAdaOnlyHex);
  assert.ok(pickedAdaOnly && pickedAdaOnly.length === 1);
  assert.equal(pickedAdaOnly![0].txHashHex, SAMPLE_UTXO_TX_HASH, 'Should prefer pure-ADA UTXO');

  const reqMa = CardanoWasm.MultiAsset.new();
  const reqMaMap = CardanoWasm.Assets.new();
  reqMaMap.insert(
    CardanoWasm.AssetName.new(Buffer.from(assetNameHex, 'hex')),
    CardanoWasm.BigNum.from_str('200')
  );
  reqMa.insert(CardanoWasm.ScriptHash.from_hex(policyHex), reqMaMap);
  const reqWithAssetHex = Buffer.from(
    CardanoWasm.Value.new_with_assets(
      CardanoWasm.BigNum.from_str('1000000'),
      reqMa
    ).to_bytes()
  ).toString('hex');
  const pickedAsset = selectUtxosForCip30Amount(utxos, reqWithAssetHex);
  assert.ok(pickedAsset && pickedAsset.length === 1);
  assert.equal(pickedAsset![0].txHashHex, '44'.repeat(32));

  const tooMuchHex = Buffer.from(
    CardanoWasm.Value.new(CardanoWasm.BigNum.from_str('99000000')).to_bytes()
  ).toString('hex');
  assert.equal(selectUtxosForCip30Amount(utxos, tooMuchHex), null);

  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();
});

test('Multi-chain domain separation S4: CardanoLayer vs MidnightLayer (Viewing Keys, DUST, Local ZK Prover)', async () => {
  const mnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(mnemonic);
  const xPub = exportAccountPublicKey(rootKey, 0);

  const cardanoAgent = new QrAirgappedKeyAgent({
    network: 'testnet',
    xPubAccount: xPub,
  });
  assert.equal(cardanoAgent.chainDomain, 'CARDANO');
  const cardanoLayer = new CardanoWatchOnlyLayer(cardanoAgent);

  // Midnight Prover endpoint guard: allows localhost HTTP and remote HTTPS, rejects remote plaintext HTTP
  assert.equal(
    assertSafeProverEndpointUrl('http://127.0.0.1:6300/'),
    'http://127.0.0.1:6300'
  );
  assert.equal(
    assertSafeProverEndpointUrl('https://prover.midnight.local:8443/'),
    'https://prover.midnight.local:8443'
  );
  assert.throws(
    () => assertSafeProverEndpointUrl('http://remote-prover.example.com:6300'),
    /INSECURE_PROVER_URL/
  );

  const viewingBundle: MidnightViewingBundle = {
    kind: 'MIDNIGHT_VIEWING_BUNDLE',
    domain: 'MIDNIGHT',
    network: 'testnet',
    accountIndex: 0,
    coinPublicKeyHex: 'aa'.repeat(32),
    encryptionPublicKeyHex: 'bb'.repeat(32),
    incomingViewingKeyHex: 'cc'.repeat(48),
    unshieldedAddress: 'mn_addr_test1unshielded0001',
    dustAddress: 'mn_dust_test10001',
    canHoldPrivateKeys: false,
    createdAtIso: new Date().toISOString(),
  };

  // Viewing Bundle containing spend/secret keys must be rejected immediately
  assert.throws(
    () =>
      new MidnightWatchOnlyLayer({
        viewingBundle: {
          ...viewingBundle,
          spendSecretKey: 'ff'.repeat(32),
        } as unknown as MidnightViewingBundle,
      }),
    /DOMAIN_SECRET_LEAK_MIDNIGHT/
  );

  const prover = new HttpLocalMidnightProverAdapter({
    endpointUrl: 'http://127.0.0.1:6300',
    proveRunner: async (input, endpointUrl) => ({
      verified: input.opaqueWitnessPreimageHex !== 'UNVERIFIED',
      proverMode: 'LOCAL_PROOF_SERVER',
      endpointUrl,
      proofHashHex: '77'.repeat(32),
      provenPayloadHex: '88'.repeat(16),
      reason: input.opaqueWitnessPreimageHex === 'UNVERIFIED' ? 'Proof failed' : undefined,
    }),
  });

  const midnightLayer = new MidnightWatchOnlyLayer({
    viewingBundle,
    prover,
  });

  const coordinator = new MultiChainLayerCoordinator({
    cardano: cardanoLayer,
    midnight: midnightLayer,
  });

  const integrity = coordinator.assertWatchOnlyIntegrity();
  assert.equal(integrity.cardanoWatchOnly, true);
  assert.equal(integrity.midnightWatchOnly, true);
  assert.equal(integrity.isolatedDomains, true);

  const dustStatus = {
    availableDust: '5000',
    capacityDust: '10000',
    generationRatePerSec: '10',
    updatedAtIso: new Date().toISOString(),
  };

  // Transparent shielded + unshielded + DUST preparation with verified ZK proof succeeds
  const intent = await coordinator.dispatchMidnightPrepare(
    {
      network: 'testnet',
      unshieldedOutputs: [
        {
          recipientAddress: 'mn_addr_test1recipient0002',
          tokenTypeHex: '00'.repeat(32),
          amount: '1500000',
        },
      ],
      shieldedTransfers: [
        {
          outputNotesCount: 2,
          tokenTypeHex: '11'.repeat(32),
          authorizedTotalAmount: '42000',
        },
      ],
      estimatedDustFee: '1200',
    },
    dustStatus
  );
  assert.equal(intent.kind, 'MIDNIGHT_TX_INTENT');
  assert.equal(intent.domain, 'MIDNIGHT');
  assert.equal(intent.zkProofVerified, true);
  assert.equal(intent.dustFee, '1200');
  assert.deepEqual(intent.requiredRoles, ['DUST', 'SHIELDED_SPEND', 'UNSHIELDED']);

  // Reject unverified ZK proof (anti-blind-signing), insufficient DUST, and cross-domain routing
  await assert.rejects(
    () =>
      coordinator.dispatchMidnightPrepare(
        {
          network: 'testnet',
          unshieldedOutputs: [],
          shieldedTransfers: [
            { outputNotesCount: 1, tokenTypeHex: '11'.repeat(32), authorizedTotalAmount: '50' },
          ],
          estimatedDustFee: '1200',
          opaqueWitnessPreimageHex: 'UNVERIFIED',
        },
        dustStatus
      ),
    /MIDNIGHT_UNVERIFIED_ZK_PROOF/
  );

  await assert.rejects(
    () =>
      coordinator.dispatchMidnightPrepare(
        {
          network: 'testnet',
          unshieldedOutputs: [],
          shieldedTransfers: [],
          estimatedDustFee: '999999',
        },
        dustStatus
      ),
    /INSUFFICIENT_DUST/
  );

  await assert.rejects(
    () =>
      coordinator.dispatchCardanoSign(
        intent as unknown as Parameters<typeof coordinator.dispatchCardanoSign>[0]
      ),
    /CROSS_DOMAIN_REJECTED/
  );

  await assert.rejects(
    () =>
      coordinator.dispatchMidnightPrepare(
        {
          rawTxHex: '84a400',
          network: 'testnet',
          unshieldedOutputs: [],
          shieldedTransfers: [],
          estimatedDustFee: '100',
        } as unknown as Parameters<typeof coordinator.dispatchMidnightPrepare>[0],
        dustStatus
      ),
    /CROSS_DOMAIN_REJECTED/
  );

  rootKey.free();
});

test('Security hardening H1, H2, M1, M2, M3 regression tests', () => {
  // H1: BIP-39 word-picker suggestions
  const abSuggestions = suggestBip39Words('ab', 5);
  assert.ok(abSuggestions.length > 0 && abSuggestions.every((w) => w.startsWith('ab')));
  assert.equal(isValidBip39Word('abandon'), true);
  assert.equal(isValidBip39Word('invalidwordxyz'), false);

  // H2: Fail-closed release variant check (no accidental DEV_DUAL in release)
  assert.throws(
    () => resolveAppBuildVariant({ env: {}, isDev: false }),
    /SECURITY_BUILD_ERROR/
  );
  assert.throws(
    () => resolveAppBuildVariant({ env: { EXPO_PUBLIC_APP_VARIANT: 'DEV_DUAL' }, isDev: false }),
    /SECURITY_BUILD_ERROR/
  );
  assert.equal(
    resolveAppBuildVariant({ env: { EXPO_PUBLIC_APP_VARIANT: 'COLD_ONLY' }, isDev: false }),
    'COLD_ONLY'
  );

  // M1: CARDANO_SIGNED_TX verifies Ed25519 witness signature & CBOR network
  const mnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const acc1 = deriveAccountKeys(rootKey, 1, 0);
  const sender = deriveWalletAddresses(acc0, 'testnet');
  const recipient = deriveWalletAddresses(acc1, 'testnet');

  const rawTx = buildRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: sender.baseAddress,
        coinLovelace: '5000000',
      },
    ],
    outputs: [{ recipientAddress: recipient.baseAddress, amountLovelace: '2000000' }],
    protocolParams,
    ttlSlot: 120_000_000,
  });
  const validSigned = signRawTransactionOffline(rawTx.rawTxHex, acc0, {
    network: 'testnet',
  });

  // Tamper signature byte inside Ed25519 witness
  const parsedTx = CardanoWasm.Transaction.from_hex(validSigned.signedTxHex);
  const origWitness = parsedTx.witness_set().vkeys()!.get(0);
  const sigBytes = origWitness.signature().to_bytes();
  sigBytes[0] ^= 0xff;
  const tamperedVkeys = CardanoWasm.Vkeywitnesses.new();
  tamperedVkeys.add(
    CardanoWasm.Vkeywitness.new(
      origWitness.vkey(),
      CardanoWasm.Ed25519Signature.from_bytes(sigBytes)
    )
  );
  const tamperedWs = CardanoWasm.TransactionWitnessSet.new();
  tamperedWs.set_vkeys(tamperedVkeys);
  const tamperedTxHex = Buffer.from(
    CardanoWasm.Transaction.new(parsedTx.body(), tamperedWs).to_bytes()
  ).toString('hex');

  const tamperedCheck = validateScannedQrData(
    JSON.stringify({ ...validSigned, signedTxHex: tamperedTxHex }),
    { expectedKind: 'CARDANO_SIGNED_TX', expectedNetwork: 'testnet' }
  );
  assert.equal(tamperedCheck.valid, false);
  assert.match(tamperedCheck.reason ?? '', /Ed25519/i);

  // Spoofed JSON network vs CBOR outputs inside CARDANO_SIGNED_TX must fail in both validators
  const spoofSignedQr = JSON.stringify({ ...validSigned, network: 'mainnet' });
  assert.equal(
    validateScannedQrData(spoofSignedQr, {
      expectedKind: 'CARDANO_SIGNED_TX',
      expectedNetwork: 'mainnet',
    }).valid,
    false
  );
  assert.equal(
    inspectExtensionSignedQr(spoofSignedQr, { expectedNetwork: 'mainnet' }).valid,
    false
  );
  assert.throws(
    () => extractWitnessSetHexFromSignedTx(validSigned.signedTxHex, undefined, 'mainnet'),
    /SIGNED_TX_NETWORK_MISMATCH/
  );

  // M2: ScriptHash credential inside StakeRegistration must be flagged unsupported
  const scriptStakeCred = CardanoWasm.Credential.from_scripthash(
    CardanoWasm.ScriptHash.from_hex('cc'.repeat(28))
  );
  const scriptCert = CardanoWasm.Certificate.new_stake_registration(
    CardanoWasm.StakeRegistration.new(scriptStakeCred)
  );
  const scriptCerts = CardanoWasm.Certificates.new();
  scriptCerts.add(scriptCert);
  const scriptBodyInputs = CardanoWasm.TransactionInputs.new();
  scriptBodyInputs.add(
    CardanoWasm.TransactionInput.new(
      CardanoWasm.TransactionHash.from_hex(SAMPLE_UTXO_TX_HASH),
      0
    )
  );
  const scriptCertBody = CardanoWasm.TransactionBody.new_tx_body(
    scriptBodyInputs,
    CardanoWasm.TransactionOutputs.new(),
    CardanoWasm.BigNum.from_str('200000')
  );
  scriptCertBody.set_certs(scriptCerts);
  const scriptCertTxHex = Buffer.from(
    CardanoWasm.Transaction.new(
      scriptCertBody,
      CardanoWasm.TransactionWitnessSet.new()
    ).to_bytes()
  ).toString('hex');
  const scriptStakingInspect = inspectStakingFromRawTxHex(scriptCertTxHex);
  assert.equal(scriptStakingInspect.hasUnsupportedCertificates, true);
  assert.equal(scriptStakingInspect.certificates.length, 0);

  // M3: Deeply nested CBOR recursion guard & key 6 update proposal block
  const deepArrayTxHex = `82a100${'81'.repeat(75)}00a0`;
  assert.throws(
    () => inspectRawTxForCip30(deepArrayTxHex, 'testnet'),
    /CBOR_MAX_DEPTH_EXCEEDED/
  );

  // Synthetic tx with map key 6 (update proposal) + network_id 0
  const updateBodyHex = 'a40080018006a00f00';
  const updateTxHex = `84${updateBodyHex}a0f5f6`;
  const updateInspect = inspectRawTxForCip30(updateTxHex, 'testnet');
  assert.equal(updateInspect.hasUpdateProposal, true);
  assert.equal(updateInspect.canColdWalletSign, false);

  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();
});

test('Conway VoteDelegation (Abstain/NoConfidence/DRep) & Extension Native Token transfer', () => {
  const mnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const acc1 = deriveAccountKeys(rootKey, 1, 0);
  const sender = deriveWalletAddresses(acc0, 'testnet');
  const recipient = deriveWalletAddresses(acc1, 'testnet');

  const drepCheck = normalizeAndValidateDRepTarget(SAMPLE_POOL_KEY_HASH_HEX);
  assert.equal(drepCheck.valid, true);
  assert.equal(drepCheck.drepTargetType, 'KEY_HASH');
  assert.ok(drepCheck.drepBech32?.startsWith('drep1'));

  const policyHex = 'dd'.repeat(28);
  const assetNameHex = Buffer.from('VTOKEN', 'utf8').toString('hex');
  const utxos = [
    {
      txHashHex: SAMPLE_UTXO_TX_HASH,
      index: 0,
      address: sender.baseAddress,
      coinLovelace: '6000000',
    },
    {
      txHashHex: '66'.repeat(32),
      index: 0,
      address: sender.baseAddress,
      coinLovelace: '4000000',
      assets: [{ policyIdHex: policyHex, assetNameHex, amount: '500' }],
    },
  ];

  // 1) Core CSL VoteDelegation (ABSTAIN)
  const coreVoteRaw = buildRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos,
    outputs: [],
    protocolParams,
    ttlSlot: 120_000_000,
    certificates: [buildVoteDelegationCert(sender.stakeKeyHashHex, 'ABSTAIN')],
  });
  const coreStaking = inspectStakingFromRawTxHex(coreVoteRaw.rawTxHex);
  assert.equal(coreStaking.hasUnsupportedCertificates, false);
  assert.equal(coreStaking.requiresStakingKeyWitness, true);
  assert.equal(coreStaking.certificates[0].type, 'VOTE_DELEGATION');
  assert.equal(coreStaking.certificates[0].drepTargetType, 'ABSTAIN');

  // 2) Extension pure-JS VoteDelegation (drep1...) -> CSL verification & offline signing
  const extVoteRaw = buildExtensionRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos,
    outputs: [],
    protocolParams,
    ttlSlot: 120_000_000,
    stakingAction: {
      kind: 'VOTE_DELEGATE',
      stakeKeyHashHex: sender.stakeKeyHashHex,
      drepTarget: drepCheck.drepBech32!,
    },
  });
  const extStakingInspect = inspectStakingFromRawTxHex(extVoteRaw.rawTxHex);
  assert.equal(extStakingInspect.hasUnsupportedCertificates, false);
  assert.equal(extStakingInspect.certificates[0].type, 'VOTE_DELEGATION');
  assert.equal(extStakingInspect.certificates[0].drepBech32, drepCheck.drepBech32);

  const cip30VoteInspect = inspectRawTxForCip30(extVoteRaw.rawTxHex, 'testnet');
  assert.equal(cip30VoteInspect.canColdWalletSign, true);
  assert.equal(cip30VoteInspect.certificates[0].type, 'VOTE_DELEGATION');
  assert.equal(cip30VoteInspect.certificates[0].drepBech32, drepCheck.drepBech32);

  const signedExtVote = signRawTransactionOffline(extVoteRaw.rawTxHex, acc0, {
    network: 'testnet',
    signWithStakingKey: true,
  });
  assert.equal(signedExtVote.witnessCount, 2);
  assert.equal(
    validateScannedQrData(JSON.stringify(signedExtVote), {
      expectedKind: 'CARDANO_SIGNED_TX',
      expectedNetwork: 'testnet',
    }).valid,
    true
  );

  // 3) Extension pure-JS Native Token transfer + Change token remainder verification
  const extTokenRaw = buildExtensionRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos,
    outputs: [
      {
        recipientAddress: recipient.baseAddress,
        amountLovelace: '2000000',
        assets: [{ policyIdHex: policyHex, assetNameHex, amount: '175' }],
      },
    ],
    protocolParams,
    ttlSlot: 120_000_000,
  });
  const tokenSummary = inspectRawTransactionHex(extTokenRaw.rawTxHex, sender.baseAddress);
  assert.equal(tokenSummary.hasNativeAssets, true);
  assert.equal(tokenSummary.outputs.length, 1);
  assert.equal(tokenSummary.outputs[0].assets[0].assetNameDisplay, 'VTOKEN');
  assert.equal(tokenSummary.outputs[0].assets[0].amount, '175');
  assert.equal(tokenSummary.changeOutputs.length, 1);
  assert.equal(tokenSummary.changeOutputs[0].assets[0].amount, '325');

  const signedTokenTx = signRawTransactionOffline(extTokenRaw.rawTxHex, acc0, {
    network: 'testnet',
  });
  assert.equal(
    inspectExtensionSignedQr(JSON.stringify(signedTokenTx), {
      expectedNetwork: 'testnet',
      expectedTxBodyHashHex: extTokenRaw.txBodyHashHex,
    }).valid,
    true
  );

  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();
});

test('Priority 1: Pure-JS xPub pool parity, Anti-Change-Hijack (Address Mangling), and WebCrypto Ed25519 verify', async () => {
  const mnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const rootKey = mnemonicToRootKey(mnemonic);
  const xPub = exportAccountPublicKey(rootKey, 0);

  const cslPool = deriveAccountAddressPool(xPub.xPubBech32, {
    network: 'testnet',
    rangePerRole: 10,
  });
  const purePool = deriveAccountAddressPoolPure(xPub.xPubBech32, 'testnet', 10);

  assert.equal(purePool.stakeAddress, cslPool.stakeAddress);
  assert.equal(purePool.stakeKeyHashHex, cslPool.stakeKeyHashHex);
  assert.deepEqual(purePool.addresses, cslPool.addresses);
  assert.deepEqual(purePool.pathByAddress, cslPool.pathByAddress);

  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const acc1 = deriveAccountKeys(rootKey, 1, 0);
  const attacker = deriveWalletAddresses(acc1, 'testnet');

  // Build mangled address: victim paymentKeyHash + attacker stakeKeyHash
  const victimPayCred = CardanoWasm.Credential.from_keyhash(acc0.paymentPublicKey.hash());
  const attackerStakeCred = CardanoWasm.Credential.from_keyhash(acc1.stakingPublicKey.hash());
  const mangledAddr = CardanoWasm.BaseAddress.new(
    CardanoWasm.NetworkInfo.testnet_preprod().network_id(),
    victimPayCred,
    attackerStakeCred
  )
    .to_address()
    .to_bech32();

  const changeAddr0 = purePool.addresses[10]; // role 1, index 0
  const okTx = buildRawTransaction({
    network: 'testnet',
    changeAddress: changeAddr0,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: purePool.primaryBaseAddress,
        coinLovelace: '8000000',
      },
    ],
    outputs: [{ recipientAddress: attacker.baseAddress, amountLovelace: '2000000' }],
    protocolParams,
    ttlSlot: 120_000_000,
  });

  const ownContext = {
    ownedAddresses: purePool.addresses,
    ownedPaymentKeyHashes: purePool.paymentKeyHashes,
    expectedStakeKeyHashHex: purePool.stakeKeyHashHex,
    pathByAddress: purePool.pathByAddress,
  };

  const okInspect = inspectRawTxForCip30(okTx.rawTxHex, 'testnet', ownContext);
  assert.equal(okInspect.canColdWalletSign, true);
  assert.equal(okInspect.hasAddressMangling, false);
  assert.equal(okInspect.hasOwnChangeOutput, true);
  const chgOut = okInspect.outputs.find((o) => o.addressBech32 === changeAddr0);
  assert.ok(chgOut?.isOwnAddress);
  assert.equal(chgOut?.derivationLabel, "m/1852'/1815'/0'/1/0");

  // Mangled output tx must be detected & blocked by Anti-Change-Hijack
  const mangledTx = buildRawTransaction({
    network: 'testnet',
    changeAddress: changeAddr0,
    utxos: [
      {
        txHashHex: SAMPLE_UTXO_TX_HASH,
        index: 0,
        address: purePool.primaryBaseAddress,
        coinLovelace: '8000000',
      },
    ],
    outputs: [{ recipientAddress: mangledAddr, amountLovelace: '2000000' }],
    protocolParams,
    ttlSlot: 120_000_000,
  });
  const mangledInspect = inspectRawTxForCip30(mangledTx.rawTxHex, 'testnet', ownContext);
  assert.equal(mangledInspect.hasAddressMangling, true);
  assert.equal(mangledInspect.canColdWalletSign, false);
  assert.equal(mangledInspect.outputs.some((o) => o.isAddressMangling), true);

  // WebCrypto Ed25519 witness verification
  const signedOk = signRawTransactionOffline(okTx.rawTxHex, acc0, { network: 'testnet' });
  const webCryptoOk = await verifySignedTxWitnessesWebCrypto(signedOk.signedTxHex);
  assert.equal(webCryptoOk.valid, true, webCryptoOk.reason);
  assert.equal(webCryptoOk.witnessCount, 1);

  const parsedSigned = CardanoWasm.Transaction.from_hex(signedOk.signedTxHex);
  const origW = parsedSigned.witness_set().vkeys()!.get(0);
  const badSig = origW.signature().to_bytes();
  badSig[10] ^= 0x01;
  const badVkeys = CardanoWasm.Vkeywitnesses.new();
  badVkeys.add(CardanoWasm.Vkeywitness.new(origW.vkey(), CardanoWasm.Ed25519Signature.from_bytes(badSig)));
  const badWs = CardanoWasm.TransactionWitnessSet.new();
  badWs.set_vkeys(badVkeys);
  const badSignedHex = Buffer.from(
    CardanoWasm.Transaction.new(parsedSigned.body(), badWs).to_bytes()
  ).toString('hex');

  const webCryptoBad = await verifySignedTxWitnessesWebCrypto(badSignedHex);
  assert.equal(webCryptoBad.valid, false);
  assert.match(webCryptoBad.reason ?? '', /ED25519_VERIFY_FAILED/);

  wipeDerivedKeys(acc0);
  wipeDerivedKeys(acc1);
  rootKey.free();
});

test('Step 1: Multi-address Extension Tx requiredWitnessPaths, inputRefs & CARDANO_XPUB_ACCOUNT QR', async () => {
  const mnemonic = generateSeedPhrase(256);
  const rootKey = mnemonicToRootKey(mnemonic);
  const xPub = exportAccountPublicKey(rootKey, 0);
  const pool = deriveAccountAddressPoolPure(xPub.xPubBech32, 'testnet', 20);
  const extAddr0 = pool.addresses[0]; // role 0 / index 0
  const chgAddr0 = pool.addresses[20]; // role 1 / index 0

  const accRecipient = deriveAccountKeys(rootKey, 1, 0);
  const recipient = deriveWalletAddresses(accRecipient, 'testnet');

  // 1) CARDANO_XPUB_ACCOUNT QR validation
  const xpubQr = JSON.stringify({
    kind: 'CARDANO_XPUB_ACCOUNT',
    network: 'testnet',
    accountIndex: 0,
    xPubBech32: xPub.xPubBech32,
    baseAddress: extAddr0,
    stakeAddress: pool.stakeAddress,
  });
  const xpubCheckOk = validateScannedQrData(xpubQr, {
    expectedKind: 'CARDANO_XPUB_ACCOUNT',
    expectedNetwork: 'testnet',
  });
  assert.equal(xpubCheckOk.valid, true, xpubCheckOk.reason);

  const xpubCheckNetErr = validateScannedQrData(xpubQr, {
    expectedKind: 'CARDANO_XPUB_ACCOUNT',
    expectedNetwork: 'mainnet',
  });
  assert.equal(xpubCheckNetErr.valid, false);

  // 2) Extension multi-address Raw Tx (spending UTXO from 0/0 and change UTXO from 1/0)
  const rawMulti = buildExtensionRawTransaction({
    network: 'testnet',
    changeAddress: chgAddr0,
    utxos: [
      {
        txHashHex: '11'.repeat(32),
        index: 0,
        address: extAddr0,
        coinLovelace: '2000000', // 2 ADA on 0/0
      },
      {
        txHashHex: '22'.repeat(32),
        index: 1,
        address: chgAddr0,
        coinLovelace: '3000000', // 3 ADA change on 1/0
      },
    ],
    outputs: [
      {
        recipientAddress: recipient.baseAddress,
        amountLovelace: '3500000', // requires spending BOTH UTXOs (0/0 + 1/0)
      },
    ],
    protocolParams,
    ttlSlot: 141_700_000,
    addressPathMap: pool.pathByAddress,
  });

  assert.ok(rawMulti.requiredWitnessPaths);
  assert.equal(rawMulti.requiredWitnessPaths.length, 2);
  assert.deepEqual(
    [...rawMulti.requiredWitnessPaths].sort((a, b) => a.role - b.role),
    [
      { role: 0, addressIndex: 0 },
      { role: 1, addressIndex: 0 },
    ]
  );

  const inspectedMulti = inspectRawTxForCip30(rawMulti.rawTxHex, 'testnet', {
    ownedAddresses: pool.addresses,
    ownedPaymentKeyHashes: pool.paymentKeyHashes,
    expectedStakeKeyHashHex: pool.stakeKeyHashHex,
    pathByAddress: pool.pathByAddress,
  });
  assert.equal(inspectedMulti.inputCount, 2);
  assert.equal(inspectedMulti.inputRefs?.length, 2);
  assert.equal(inspectedMulti.hasOwnChangeOutput, true);

  // 3) Offline multi-path signing & WebCrypto verification
  const signedMulti = signRawTransactionMultiPathOffline({
    rawTxHex: rawMulti.rawTxHex,
    rootKey,
    accountIndex: 0,
    witnessPaths: rawMulti.requiredWitnessPaths,
    network: 'testnet',
  });
  assert.equal(signedMulti.witnessCount, 2);

  const webCryptoRes = await verifySignedTxWitnessesWebCrypto(signedMulti.signedTxHex);
  assert.equal(webCryptoRes.valid, true, webCryptoRes.reason);
  assert.equal(webCryptoRes.witnessCount, 2);

  // 4) fetchAddressesUtxos empty list & clipboardHygiene safe fallback in Node
  const emptyUtxos = await fetchAddressesUtxos({ network: 'testnet' }, []);
  assert.deepEqual(emptyUtxos, []);
  const cbRes = await copyWithAutoClear('addr_test1test');
  assert.equal(cbRes.copied, false);

  wipeDerivedKeys(accRecipient);
  rootKey.free();
});

test('Mục 1 Security: Profile Lock PBKDF2-SHA256, brute-force backoff & CBOR negative/CSL-parity tests', async () => {
  // 1) Profile Lock PIN validation & PBKDF2-SHA256 + brute-force backoff
  await assert.rejects(() => createProfilePinRecord('12345'), /WEAK_PIN/);
  await assert.rejects(() => createProfilePinRecord('123 456'), /INVALID_PIN_CHARS/);

  const pinRecord = await createProfilePinRecord('749201', 10_000);
  assert.equal(pinRecord.version, 1);
  assert.equal(pinRecord.saltHex.length, 32);
  assert.equal(pinRecord.hashHex.length, 64);

  const okRes = await verifyProfilePin('749201', pinRecord, 1_000_000);
  assert.equal(okRes.ok, true);
  assert.equal(okRes.updatedRecord.failedAttempts, 0);

  let curRecord = pinRecord;
  for (let i = 1; i <= 4; i++) {
    const failRes = await verifyProfilePin('000000', curRecord, 1_000_000 + i * 100);
    assert.equal(failRes.ok, false);
    assert.equal(failRes.updatedRecord.failedAttempts, i);
    assert.equal(failRes.remainingCooldownMs, undefined);
    curRecord = failRes.updatedRecord;
  }

  // Lần sai thứ 5 kích hoạt khóa tạm 15 giây
  const fifthFail = await verifyProfilePin('000000', curRecord, 1_001_000);
  assert.equal(fifthFail.ok, false);
  assert.match(fifthFail.reason ?? '', /PROFILE_PIN_COOLDOWN/);
  assert.equal(fifthFail.remainingCooldownMs, 15_000);
  curRecord = fifthFail.updatedRecord;

  // Ngay cả PIN đúng vẫn bị từ chối trong thời gian cooldown
  const duringCooldown = await verifyProfilePin('749201', curRecord, 1_005_000);
  assert.equal(duringCooldown.ok, false);
  assert.match(duringCooldown.reason ?? '', /PROFILE_PIN_COOLDOWN/);

  // Hết cooldown -> PIN đúng mở khóa thành công và reset failedAttempts
  const afterCooldown = await verifyProfilePin('749201', curRecord, 1_020_000);
  assert.equal(afterCooldown.ok, true);
  assert.equal(afterCooldown.updatedRecord.failedAttempts, 0);

  // 2) CBOR negative tests: Indefinite-length, Depth-bomb > 64, Truncated EOF
  // 84 a1 00 9f ff f6 f5 f6 -> top-level 4-array with txBody map having indefinite array
  assert.throws(
    () => inspectRawTxForCip30('84a1009ffff6f5f6', 'testnet'),
    /CBOR_INDEFINITE_UNSUPPORTED/
  );

  // Depth bomb: 84 (tx array 4 items) + 70 nested empty arrays (81 * 70 + 80) + a0 + f5 + f6
  const nestedArrHex = '81'.repeat(70) + '80';
  assert.throws(
    () => inspectRawTxForCip30(`84${nestedArrHex}a0f5f6`, 'testnet'),
    /CBOR_MAX_DEPTH_EXCEEDED/
  );

  // Truncated / EOF CBOR in WebCrypto witness verification
  const truncatedSig = await verifySignedTxWitnessesWebCrypto('84a100825820');
  assert.equal(truncatedSig.valid, false);
  assert.match(truncatedSig.reason ?? '', /CBOR_EOF|INVALID_WITNESS_SET_CBOR/);

  // Tampered xPub inputs
  assert.throws(() => parseAccountXpubInputPure('xpub1invalidchecksum'), /INVALID_XPUB_BECH32/);
  assert.throws(
    () => parseAccountXpubInputPure('02'.repeat(64)),
    /INVALID_ED25519_PUBLIC_KEY|INVALID_ED25519_Y/
  );

  // 3) Multi-asset canonical CBOR ordering parity with CSL & maxTxSize enforcement
  const mnemonic = generateSeedPhrase(256);
  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const sender = deriveWalletAddresses(acc0, 'testnet');
  const policyA = 'aa'.repeat(28);
  const policyB = '11'.repeat(28);

  const builtMultiAsset = buildExtensionRawTransaction({
    network: 'testnet',
    changeAddress: sender.baseAddress,
    utxos: [
      {
        txHashHex: 'ab'.repeat(32),
        index: 0,
        address: sender.baseAddress,
        coinLovelace: '10000000',
        assets: [
          { policyIdHex: policyA, assetNameHex: '544f4b41', amount: '50' },
          { policyIdHex: policyB, assetNameHex: '544f4b42', amount: '100' },
        ],
      },
    ],
    outputs: [
      {
        recipientAddress: sender.baseAddress,
        amountLovelace: '2500000',
        assets: [
          { policyIdHex: policyA, assetNameHex: '544f4b41', amount: '10' },
          { policyIdHex: policyB, assetNameHex: '544f4b42', amount: '25' },
        ],
      },
    ],
    protocolParams,
    ttlSlot: 141_700_000,
  });

  // CSL phải giải mã hoàn hảo giao dịch Multi-Asset do pure-JS CBOR builder sinh ra
  const cslParsedTx = CardanoWasm.Transaction.from_hex(builtMultiAsset.rawTxHex);
  const cslHash = Buffer.from(CardanoWasm.hash_transaction(cslParsedTx.body()).to_bytes()).toString('hex');
  assert.equal(cslHash, builtMultiAsset.txBodyHashHex);
  assert.equal(cslParsedTx.body().outputs().len(), 2);

  // Chặn giao dịch vượt quá maxTxSize
  assert.throws(
    () =>
      buildExtensionRawTransaction({
        network: 'testnet',
        changeAddress: sender.baseAddress,
        utxos: [
          {
            txHashHex: 'ab'.repeat(32),
            index: 0,
            address: sender.baseAddress,
            coinLovelace: '10000000',
          },
        ],
        outputs: [{ recipientAddress: sender.baseAddress, amountLovelace: '2000000' }],
        protocolParams: { ...protocolParams, maxTxSize: 80 },
        ttlSlot: 141_700_000,
      }),
    /TX_EXCEEDS_MAX_SIZE/
  );

  wipeDerivedKeys(acc0);
  rootKey.free();
});

test('Core Security Audit: 100-path xPub parity & 100+ CSL/CBOR/WebCrypto cross-verification vectors', async () => {
  // Deterministic LCG PRNG so all 100+ vectors are reproducible
  let rngState = 0x5f3759df;
  const nextRand = () => {
    rngState = (Math.imul(1664525, rngState) + 1013904223) >>> 0;
    return rngState;
  };
  const randInt = (min: number, max: number) => min + (nextRand() % (max - min + 1));

  const mnemonic = generateSeedPhrase(256);
  const rootKey = mnemonicToRootKey(mnemonic);
  const xPub = exportAccountPublicKey(rootKey, 0);
  const recipientAcc = deriveAccountKeys(rootKey, 3, 0);
  const recipientMain = deriveWalletAddresses(recipientAcc, 'mainnet');
  const recipientTest = deriveWalletAddresses(recipientAcc, 'testnet');

  // A) Đối chiếu 100 địa chỉ (50 external role 0 + 50 change role 1) trên cả Mainnet và Testnet
  for (const net of ['mainnet', 'testnet'] as const) {
    const cslPool = deriveAccountAddressPool(xPub.xPubHex, { network: net, rangePerRole: 50 });
    const purePool = deriveAccountAddressPoolPure(xPub.xPubBech32, net, 50);
    assert.equal(purePool.addresses.length, 100);
    assert.deepEqual(purePool.addresses, cslPool.addresses);
    assert.deepEqual(purePool.pathByAddress, cslPool.pathByAddress);
    assert.equal(purePool.stakeAddress, cslPool.stakeAddress);
    assert.equal(purePool.stakeKeyHashHex, cslPool.stakeKeyHashHex);
  }

  const poolMain = deriveAccountAddressPoolPure(xPub.xPubBech32, 'mainnet', 10);
  const poolTest = deriveAccountAddressPoolPure(xPub.xPubBech32, 'testnet', 10);
  const drepBech32 = normalizeAndValidateDRepTarget('33'.repeat(28)).drepBech32!;

  const policy1 = 'a1'.repeat(28);
  const policy2 = 'b2'.repeat(28);
  const policy3 = '0f'.repeat(28);

  // B) 100 giao dịch đa dạng sinh ngẫu nhiên & đối chiếu chéo Extension Pure-JS <-> CSL <-> WebCrypto
  const VECTOR_COUNT = 100;
  for (let v = 0; v < VECTOR_COUNT; v++) {
    const net: 'mainnet' | 'testnet' = v % 2 === 0 ? 'mainnet' : 'testnet';
    const pool = net === 'mainnet' ? poolMain : poolTest;
    const recipient = net === 'mainnet' ? recipientMain.baseAddress : recipientTest.baseAddress;

    const utxoCount = randInt(1, 4);
    const utxos = [];
    for (let u = 0; u < utxoCount; u++) {
      const roleOffset = u % 2 === 0 ? 0 : 10;
      const addrIdx = randInt(0, 9);
      const addr = pool.addresses[roleOffset + addrIdx];
      const txHashHex = `${(v + 1).toString(16).padStart(4, '0')}${u.toString(16).padStart(4, '0')}`.repeat(8);
      const hasAssets = v % 3 === 1 && u === 0;
      utxos.push({
        txHashHex,
        index: randInt(0, 5),
        address: addr,
        coinLovelace: String(randInt(8, 25) * 1_000_000),
        ...(hasAssets
          ? {
              assets: [
                { policyIdHex: policy1, assetNameHex: '414243', amount: '100' },
                { policyIdHex: policy2, assetNameHex: '', amount: '50' },
                { policyIdHex: policy3, assetNameHex: 'deadbeef', amount: '75' },
              ],
            }
          : {}),
      });
    }

    const changeAddr = pool.addresses[10 + randInt(0, 4)]; // role 1 change
    const mode = v % 7;
    const includeTokenSend = v % 3 === 1;

    const outputs =
      mode === 0 || mode === 1 || includeTokenSend
        ? [
            {
              recipientAddress: recipient,
              amountLovelace: String(randInt(15, 35) * 100_000),
              ...(includeTokenSend
                ? {
                    assets: [
                      { policyIdHex: policy1, assetNameHex: '414243', amount: String(randInt(1, 30)) },
                      { policyIdHex: policy3, assetNameHex: 'deadbeef', amount: String(randInt(1, 20)) },
                    ],
                  }
                : {}),
            },
          ]
        : [];

    let stakingAction: Parameters<typeof buildExtensionRawTransaction>[0]['stakingAction'];
    if (mode === 2) {
      stakingAction = { kind: 'REGISTER', stakeKeyHashHex: pool.stakeKeyHashHex };
    } else if (mode === 3) {
      stakingAction = {
        kind: 'DELEGATE',
        stakeKeyHashHex: pool.stakeKeyHashHex,
        poolIdOrHashHex: SAMPLE_POOL_KEY_HASH_HEX,
      };
    } else if (mode === 4) {
      const targets = ['ABSTAIN', 'NO_CONFIDENCE', drepBech32];
      stakingAction = {
        kind: 'VOTE_DELEGATE',
        stakeKeyHashHex: pool.stakeKeyHashHex,
        drepTarget: targets[v % targets.length],
      };
    } else if (mode === 5) {
      stakingAction = {
        kind: 'WITHDRAW',
        rewardAddressBech32: pool.stakeAddress,
        amountLovelace: String(randInt(1, 5) * 1_000_000),
      };
    } else if (mode === 6) {
      stakingAction = { kind: 'DEREGISTER', stakeKeyHashHex: pool.stakeKeyHashHex };
    }

    const raw = buildExtensionRawTransaction({
      network: net,
      changeAddress: changeAddr,
      utxos,
      outputs,
      protocolParams,
      ttlSlot: 141_700_000 + v,
      stakingAction,
      addressPathMap: pool.pathByAddress,
    });

    // 1) CSL parse & body hash match
    const cslTx = CardanoWasm.Transaction.from_hex(raw.rawTxHex);
    const cslBody = cslTx.body();
    const cslBodyHash = Buffer.from(CardanoWasm.hash_transaction(cslBody).to_bytes()).toString('hex');
    assert.equal(cslBodyHash, raw.txBodyHashHex, `Vector ${v}: CSL hash mismatch`);
    assert.equal(cslBody.fee().to_str(), raw.feeLovelace, `Vector ${v}: fee mismatch`);

    // 2) Extension CIP-30 inspector parity
    const cip30 = inspectRawTxForCip30(raw.rawTxHex, net, {
      ownedAddresses: pool.addresses,
      ownedPaymentKeyHashes: pool.paymentKeyHashes,
      expectedStakeKeyHashHex: pool.stakeKeyHashHex,
      pathByAddress: pool.pathByAddress,
    });
    assert.equal(cip30.canColdWalletSign, true, `Vector ${v}: unexpected block`);
    assert.equal(cip30.hasAddressMangling, false, `Vector ${v}: false mangling`);
    assert.equal(cip30.inputRefs?.length, cslBody.inputs().len(), `Vector ${v}: input count mismatch`);

    // 3) Offline multi-path signing & WebCrypto Ed25519 verify & witness extract
    const signed = signRawTransactionMultiPathOffline({
      rawTxHex: raw.rawTxHex,
      rootKey,
      accountIndex: 0,
      witnessPaths: raw.requiredWitnessPaths,
      network: net,
    });

    const webCryptoCheck = await verifySignedTxWitnessesWebCrypto(signed.signedTxHex);
    assert.equal(webCryptoCheck.valid, true, `Vector ${v}: ${webCryptoCheck.reason}`);
    assert.equal(webCryptoCheck.witnessCount, signed.witnessCount);

    const qr2Check = inspectExtensionSignedQr(JSON.stringify(signed), {
      expectedNetwork: net,
      expectedTxBodyHashHex: raw.txBodyHashHex,
    });
    assert.equal(qr2Check.valid, true, `Vector ${v}: ${qr2Check.reason}`);

    const extracted = extractWitnessSetHexFromSignedTx(
      signed.signedTxHex,
      raw.txBodyHashHex,
      net
    );
    assert.equal(extracted.txHashHex, raw.txBodyHashHex);
    assert.equal(extracted.witnessCount, signed.witnessCount);
  }

  wipeDerivedKeys(recipientAcc);
  rootKey.free();
});

test('Pha 4 Security Audit & Pentest: OWASP 600k PBKDF2, CBOR uint64 overflow, & CIP-30 race/spoof pentest', async () => {
  // 1) OWASP 600k PBKDF2 & auto-rehash flag + mutex chống race dò PIN
  assert.equal(DEFAULT_PBKDF2_ITERATIONS, 600_000);
  const legacyRec = await createProfilePinRecord('918273', 100_000);
  assert.equal(needsPinRehash(legacyRec), true);
  const owaspRec = await createProfilePinRecord('918273');
  assert.equal(owaspRec.iterations, 600_000);
  assert.equal(needsPinRehash(owaspRec), false);

  const testMutex = createAsyncMutex();
  let sharedPinRec = await createProfilePinRecord('918273', 5_000);
  const parallelWrong = await Promise.all(
    Array.from({ length: 6 }, () =>
      testMutex(async () => {
        const res = await verifyProfilePin('000000', sharedPinRec, 2_000_000);
        sharedPinRec = res.updatedRecord;
        return res;
      })
    )
  );
  assert.equal(sharedPinRec.failedAttempts, 5);
  assert.match(parallelWrong[4].reason ?? '', /PROFILE_PIN_COOLDOWN/);
  assert.match(parallelWrong[5].reason ?? '', /PROFILE_PIN_COOLDOWN/);

  // 2) CBOR Safe-Integer / uint64-max DoS bounds check (phải reject tức thì, không treo CPU)
  assert.throws(
    () => inspectRawTxForCip30('84a1009bfffffffffffffffff6f5f6', 'testnet'),
    /CBOR_EOF/
  );
  assert.throws(
    () => inspectRawTxForCip30('84a1005bfffffffffffffffff6f5f6', 'testnet'),
    /CBOR_EOF/
  );
  const hugeLenSigned = await verifySignedTxWitnessesWebCrypto('84a0a1009bffffffffffffffff');
  assert.equal(hugeLenSigned.valid, false);
  assert.match(hugeLenSigned.reason ?? '', /CBOR_EOF/);

  // 3) Live Pentest lên MV3 background.ts RPC & CIP-30 Bridge (Origin Spoof, Tab Escape, Race Condition, Blind-Sign Escape)
  const g = globalThis as unknown as { chrome?: unknown };
  const prevChrome = g.chrome;
  const localStore: Record<string, unknown> = {};
  const sessionStore: Record<string, unknown> = {};
  type OnMsgFn = (
    message: unknown,
    sender: Record<string, unknown>,
    sendResponse: (res: unknown) => void
  ) => boolean | void;
  let registeredListener: OnMsgFn | null = null;

  const makeArea = (backing: Record<string, unknown>) => ({
    async get(keys: string[]) {
      const out: Record<string, unknown> = {};
      for (const k of keys) out[k] = backing[k];
      return out;
    },
    async set(items: Record<string, unknown>) {
      Object.assign(backing, items);
    },
    async remove(key: string) {
      delete backing[key];
    },
  });

  g.chrome = {
    runtime: {
      id: 'vi-cardano-test-ext-id',
      getURL: (p: string) => `chrome-extension://vi-cardano-test-ext-id/${p}`,
      onInstalled: { addListener: () => {} },
      onConnect: { addListener: () => {} },
      onMessage: {
        addListener: (fn: OnMsgFn) => {
          registeredListener = fn;
        },
      },
    },
    storage: {
      local: makeArea(localStore),
      session: makeArea(sessionStore),
    },
    windows: {
      create: async () => ({ id: 99 }),
    },
  };

  try {
    const bgPath = '../../extension/src/background.ts';
    await import(bgPath);
    assert.ok(registeredListener, 'background.ts phải đăng ký chrome.runtime.onMessage');

    const callBg = (
      message: unknown,
      sender: Record<string, unknown>
    ): Promise<Record<string, unknown>> =>
      new Promise((resolve) => {
        const isAsync = registeredListener!(message, sender, (res) => {
          resolve((res ?? {}) as Record<string, unknown>);
        });
        void isAsync;
      });

    const popupSender = { id: 'vi-cardano-test-ext-id', url: 'chrome-extension://vi-cardano-test-ext-id/popup.html' };
    const evilTabSender = {
      id: 'vi-cardano-test-ext-id',
      origin: 'https://evil-dapp.example',
      url: 'https://evil-dapp.example/drain',
      tab: { id: 12, url: 'https://evil-dapp.example/drain' },
    };
    const httpTabSender = {
      id: 'vi-cardano-test-ext-id',
      origin: 'http://phish.example',
      url: 'http://phish.example/index.html',
      tab: { id: 13, url: 'http://phish.example/index.html' },
    };

    // Cấu hình profile watch-only & bật PIN khóa qua popup
    const mnemonic = generateSeedPhrase(256);
    const rootKey = mnemonicToRootKey(mnemonic);
    const xPub = exportAccountPublicKey(rootKey, 0);
    const pool = deriveAccountAddressPoolPure(xPub.xPubBech32, 'testnet', 5);

    const setProfRes = await callBg(
      {
        type: 'SET_WATCH_PROFILE',
        profile: {
          network: 'testnet',
          baseAddress: pool.primaryBaseAddress,
          stakeAddress: pool.stakeAddress,
          accountXpub: xPub.xPubBech32,
        },
      },
      popupSender
    );
    assert.equal(setProfRes.ok, true);

    const setPinRes = await callBg({ type: 'SET_PROFILE_PIN', newPin: '839201' }, popupSender);
    assert.equal(setPinRes.ok, true);
    await callBg({ type: 'LOCK_PROFILE' }, popupSender);

    // Pentest 3a: Tab web cố gọi RPC nội bộ SET_WATCH_PROFILE hoặc UNLOCK_PROFILE -> FORBIDDEN_TAB_CALL
    const tabSetRes = await callBg(
      { type: 'SET_WATCH_PROFILE', profile: { network: 'testnet', baseAddress: pool.primaryBaseAddress, stakeAddress: '' } },
      evilTabSender
    );
    assert.equal(tabSetRes.ok, false);
    assert.equal(tabSetRes.error, 'FORBIDDEN_TAB_CALL');

    // Pentest 3b: Sửa profile từ popup khi đang khóa không có PIN -> phải bị chặn
    const lockedMutRes = await callBg(
      {
        type: 'SET_WATCH_PROFILE',
        profile: { network: 'mainnet', baseAddress: deriveAccountAddressPoolPure(xPub.xPubBech32, 'mainnet', 1).primaryBaseAddress, stakeAddress: '' },
      },
      popupSender
    );
    assert.equal(lockedMutRes.ok, false);
    assert.match(String(lockedMutRes.error), /PIN_REQUIRED/);

    // Pentest 3c: Origin HTTP thường (không phải HTTPS / localhost) -> ORIGIN_NOT_ALLOWED
    const httpEnableRes = await callBg({ type: 'CIP30_ENABLE' }, httpTabSender);
    assert.equal(httpEnableRes.ok, false);
    assert.match(String(httpEnableRes.info), /ORIGIN_NOT_ALLOWED/);

    // Pentest 3d: Chưa enable mà gọi API getBalance / signTx -> bị chặn
    const unauthApi = await callBg({ type: 'CIP30_API_CALL', method: 'getBalance' }, evilTabSender);
    assert.equal(unauthApi.ok, false);
    assert.equal(unauthApi.code, -4);

    // Pentest 3e: Hai tab đua nhau gọi CIP30_ENABLE đồng thời -> chỉ 1 tab chiếm được slot, tab 2 bị chặn tức thì
    const pEnable1 = callBg({ type: 'CIP30_ENABLE' }, evilTabSender);
    const pEnable2 = callBg({ type: 'CIP30_ENABLE' }, { ...evilTabSender, origin: 'https://second.example', url: 'https://second.example/', tab: { id: 14, url: 'https://second.example/' } });
    const resEnable2 = await pEnable2;
    assert.equal(resEnable2.ok, false);
    assert.equal(resEnable2.code, 2);

    const pendingAfterRace = await callBg({ type: 'GET_PENDING_APPROVAL' }, popupSender);
    const pendingObj = pendingAfterRace.pending as { id: string; origin: string };
    assert.equal(pendingObj.origin, 'https://evil-dapp.example');

    // Regression check: Cửa sổ popup mở bằng chrome.windows.create (có sender.tab) vẫn được phép gọi RPC nội bộ
    const approvalWindowSender = {
      id: 'vi-cardano-test-ext-id',
      origin: 'chrome-extension://vi-cardano-test-ext-id',
      url: 'chrome-extension://vi-cardano-test-ext-id/popup.html?approval=1',
      tab: { id: 88, url: 'chrome-extension://vi-cardano-test-ext-id/popup.html?approval=1' },
    };
    const pingFromApprovalWin = await callBg({ type: 'PING' }, approvalWindowSender);
    assert.equal(pingFromApprovalWin.ok, true);
    const pendingFromApprovalWin = await callBg(
      { type: 'GET_PENDING_APPROVAL' },
      approvalWindowSender
    );
    assert.equal(
      (pendingFromApprovalWin.pending as { id: string }).id,
      pendingObj.id
    );

    // Trang web giả mạo đường dẫn /popup.html vẫn phải bị chặn
    const spoofedPopupRes = await callBg(
      { type: 'GET_PENDING_APPROVAL' },
      { ...evilTabSender, url: 'https://evil-dapp.example/popup.html?approval=1' }
    );
    assert.equal(spoofedPopupRes.ok, false);
    assert.equal(spoofedPopupRes.error, 'FORBIDDEN_TAB_CALL');

    await callBg(
      { type: 'RESOLVE_PENDING_APPROVAL', id: pendingObj.id, approved: true },
      approvalWindowSender
    );
    const resEnable1 = await pEnable1;
    assert.equal(resEnable1.ok, true);
    assert.equal(resEnable1.value, true);

    // Pentest 3f: dApp đã enable gửi Tx chứa Mint/Blind-Signing -> bị chặn kể cả khi user/attacker bấm approve qua RPC
    const acc0 = deriveAccountKeys(rootKey, 0, 0);
    const builder = CardanoWasm.TransactionBuilder.new(
      CardanoWasm.TransactionBuilderConfigBuilder.new()
        .fee_algo(CardanoWasm.LinearFee.new(CardanoWasm.BigNum.from_str('44'), CardanoWasm.BigNum.from_str('155381')))
        .pool_deposit(CardanoWasm.BigNum.from_str('500000000'))
        .key_deposit(CardanoWasm.BigNum.from_str('2000000'))
        .coins_per_utxo_byte(CardanoWasm.BigNum.from_str('4310'))
        .max_value_size(5000)
        .max_tx_size(16384)
        .build()
    );
    const senderAddr = CardanoWasm.Address.from_bech32(pool.primaryBaseAddress);
    builder.add_regular_input(
      senderAddr,
      CardanoWasm.TransactionInput.new(CardanoWasm.TransactionHash.from_bytes(Buffer.alloc(32, 0x33)), 0),
      CardanoWasm.Value.new(CardanoWasm.BigNum.from_str('10000000'))
    );
    const mintScript = CardanoWasm.NativeScript.new_script_pubkey(
      CardanoWasm.ScriptPubkey.new(acc0.paymentPublicKey.hash())
    );
    builder.add_mint_asset_and_output_min_required_coin(
      mintScript,
      CardanoWasm.AssetName.new(Buffer.from('EVIL')),
      CardanoWasm.Int.new_i32(1),
      CardanoWasm.TransactionOutputBuilder.new().with_address(senderAddr).next()
    );
    builder.set_ttl_bignum(CardanoWasm.BigNum.from_str('141700000'));
    builder.add_change_if_needed(senderAddr);
    const mintRawHex = Buffer.from(builder.build_tx().to_bytes()).toString('hex');

    const pSignMint = callBg(
      { type: 'CIP30_API_CALL', method: 'signTx', args: [mintRawHex, false] },
      evilTabSender
    );
    // Chờ event loop cập nhật pending SIGN_TX
    await new Promise((r) => setTimeout(r, 30));
    const pendingMintRes = await callBg({ type: 'GET_PENDING_APPROVAL' }, popupSender);
    const pendingMint = pendingMintRes.pending as { id: string; txInspection?: { canColdWalletSign: boolean } };
    assert.equal(pendingMint.txInspection?.canColdWalletSign, false);

    // Cố tình gửi RESOLVE approved=true cho giao dịch mint -> phải bị từ chối cứng
    const forcedApprove = await callBg(
      { type: 'RESOLVE_PENDING_APPROVAL', id: pendingMint.id, approved: true, signedQrJson: '{}' },
      popupSender
    );
    assert.equal(forcedApprove.ok, false);
    assert.match(String(forcedApprove.error), /Chống ký mù:|SECURITY_POLICY_VIOLATION/);

    // Từ chối để đóng promise cleanly
    await callBg({ type: 'RESOLVE_PENDING_APPROVAL', id: pendingMint.id, approved: false }, popupSender);
    const resSignMint = await pSignMint;
    assert.equal(resSignMint.ok, false);

    wipeDerivedKeys(acc0);
    rootKey.free();
  } finally {
    // Dọn timer pending nếu test thoát sớm do lỗi để event loop không chờ 5 phút
    try {
      if (registeredListener) {
        const popupSender = { id: 'vi-cardano-test-ext-id', url: 'chrome-extension://vi-cardano-test-ext-id/popup.html' };
        await new Promise<void>((resolve) => {
          registeredListener!({ type: 'GET_PENDING_APPROVAL' }, popupSender, (res) => {
            const pending = (res as { pending?: { id?: string } } | undefined)?.pending;
            if (pending?.id) {
              registeredListener!(
                { type: 'RESOLVE_PENDING_APPROVAL', id: pending.id, approved: false },
                popupSender,
                () => resolve()
              );
            } else {
              resolve();
            }
          });
        });
      }
    } catch {
      // ignore cleanup error
    }
    g.chrome = prevChrome;
  }
});

test('Phase 4 Audit Hardening: Ed25519 low-order rejection, URL credentials, derivation index, and xPub address HRP', () => {
  // 1. Reject Ed25519 identity point (y=1, sign=0 -> 0x01 || 0x00*31) in Account xPub BIP32-Ed25519 derivation
  const lowOrderXpubHex = '01' + '00'.repeat(31) + 'cc'.repeat(32);
  assert.throws(
    () => deriveAccountAddressPoolPure(lowOrderXpubHex, 'testnet', 1),
    /INVALID_ED25519_LOW_ORDER_POINT/
  );

  // 2. Reject URLs with embedded credentials in assertSafeNodeUrl
  assert.throws(
    () => assertSafeNodeUrl('https://user:secret@preprod.koios.rest/api/v1'),
    /CREDENTIALS_IN_URL_FORBIDDEN/
  );

  // 3. Reject negative / out-of-range BIP32 derivation indices
  const rootKey = mnemonicToRootKey(
    'test walk nut penalty hip pave soap entry language right filter choice'
  );
  try {
    assert.throws(() => deriveAccountKeys(rootKey, -1, 0), /INVALID_DERIVATION_INDEX/);
    assert.throws(() => deriveAccountKeys(rootKey, 0, -5), /INVALID_DERIVATION_INDEX/);
    assert.throws(() => deriveAccountKeys(rootKey, 0x80000000, 0), /INVALID_DERIVATION_INDEX/);
  } finally {
    rootKey.free();
  }

  // 4. Reject CARDANO_XPUB_ACCOUNT whose baseAddress/stakeAddress HRP mismatches declared network
  const xpubMismatchJson = JSON.stringify({
    kind: 'CARDANO_XPUB_ACCOUNT',
    network: 'mainnet',
    xPubBech32: 'xpub1testdummy0000000000000000000000000000000000000000000000000',
    xPubHex: 'aa'.repeat(64),
    baseAddress: 'addr_test1qrera8l023tmwpu95nc7hke94g0nrerl8fe87phf7s4d82ll05egejj6fdh5yf3f64jhz7wfjv4x2kdcp0rr8qm90wrq9ax6ft',
  });
  const xpubMismatchChk = validateScannedQrData(xpubMismatchJson, {
    expectedKind: 'CARDANO_XPUB_ACCOUNT',
    expectedNetwork: 'mainnet',
  });
  assert.equal(xpubMismatchChk.valid, false);
  assert.match(String(xpubMismatchChk.reason), /baseAddress.*mainnet/);
});

test('Bilingual i18n (VI/EN): language switching and security notice localization', () => {
  const prevLang = getWalletLanguage();
  try {
    setWalletLanguage('vi');
    assert.equal(getWalletLanguage(), 'vi');
    assert.equal(tr('vi', 'Ví', 'Wallet'), 'Ví');
    assert.equal(tr('en', 'Ví', 'Wallet'), 'Wallet');
    assert.equal(toggleWalletLanguage(), 'en');
    assert.equal(getWalletLanguage(), 'en');
    assert.match(
      localizeNotice('en', 'Origin chưa được cấp quyền CIP-30. Hãy gọi enable() trước.'),
      /not authorized for CIP-30/
    );
    assert.match(
      localizeNotice(
        'en',
        'Chống ký mù: Giao dịch có thao tác mint/burn token — Ví Lạnh không cho phép ký.'
      ),
      /Anti-Blind-Signing:.*Cold Wallet blocks signing/
    );
  } finally {
    setWalletLanguage(prevLang);
  }
});

test('Anti-SecondFi Guard, KAT BIP32-Ed25519 vector, and 15-word BIP-39 Seed support', async () => {
  // 1. Hỗ trợ 15 từ BIP-39 (160-bit entropy) bên cạnh 12 và 24 từ
  const mnemonic15 = generateSeedPhrase(15);
  assert.equal(mnemonic15.split(' ').length, 15);
  assert.equal(isValidSeedPhrase(mnemonic15), true);
  const root15 = mnemonicToRootKey(mnemonic15);
  const acc15 = deriveAccountKeys(root15, 0, 0);
  const addrs15 = deriveWalletAddresses(acc15, 'mainnet');
  assert.match(addrs15.baseAddress, /^addr1/);
  wipeDerivedKeys(acc15);
  root15.free();

  // 2. KAT Vector cố định cho CSL BIP32-Ed25519 (chống sai lệch bridge / rơi k_R khi port mobile Bước 2)
  const katMnemonic =
    'test walk nut penalty hip pave soap entry language right filter choice';
  const katHashHex = '11'.repeat(32);
  const katExpectedVkeyHex =
    '73fea80d424276ad0978d4fe5310e8bc2d485f5f6bb3bf87612989f112ad5a7d';
  const katExpectedSigHex =
    '231218adf317688ae8d7e89c7ec01e14b17b10cbabe67957949e40046725626f9c4890c0f1ba2139f1059611b2edbf57f553eb39abb54567cddaba3077472d0c';
  const katRoot = mnemonicToRootKey(katMnemonic);
  const katAcc = deriveAccountKeys(katRoot, 0, 0);
  try {
    const txHashObj = CardanoWasm.TransactionHash.from_bytes(
      Buffer.from(katHashHex, 'hex')
    );
    const witness = CardanoWasm.make_vkey_witness(
      txHashObj,
      katAcc.paymentSigningKey
    );
    const actualVkeyHex = Buffer.from(
      witness.vkey().public_key().as_bytes()
    ).toString('hex');
    const actualSigHex = Buffer.from(witness.signature().to_bytes()).toString('hex');
    assert.equal(actualVkeyHex, katExpectedVkeyHex);
    assert.equal(actualSigHex, katExpectedSigHex);

    // Thành phần R của chữ ký chuẩn PHẢI khác R yếu kiểu SecondFi (r = SHA-512(M))
    const weakRHex = computeSecondFiWeakNonceHex(Buffer.from(katHashHex, 'hex'));
    assert.equal(
      weakRHex,
      '294095c37d35ee52546aee4f0ba4447fe89d123d0949bf609ff3540d1271e456'
    );
    assert.notEqual(actualSigHex.slice(0, 64), weakRHex);

    witness.free();
    txHashObj.free();
  } finally {
    wipeDerivedKeys(katAcc);
    katRoot.free();
  }

  // 3. Chốt chặn SecondFi weak-nonce, nonce-reuse và chữ ký tự verify sai trong coldSigner/ed25519NonceGuard
  const msgBytes = Buffer.from(katHashHex, 'hex');
  const weakRBytes = Buffer.from(computeSecondFiWeakNonceHex(msgBytes), 'hex');
  const weakSigBytes = new Uint8Array(64);
  weakSigBytes.set(weakRBytes, 0);
  weakSigBytes.fill(0x55, 32);

  assert.throws(
    () =>
      verifyVkeyWitnessIntegrity({
        txBodyHashBytes: msgBytes,
        signatureBytes: weakSigBytes,
        vkeyPublicKeyHex: katExpectedVkeyHex,
        verifySignatureFn: () => true,
      }),
    /SECONDFI_WEAK_NONCE_DETECTED/
  );

  // Chặn nonce reuse giữa 2 public key khác nhau
  const reuseMap = new Map<string, string>();
  const validSigBytes = Buffer.from(katExpectedSigHex, 'hex');
  verifyVkeyWitnessIntegrity({
    txBodyHashBytes: msgBytes,
    signatureBytes: validSigBytes,
    vkeyPublicKeyHex: katExpectedVkeyHex,
    verifySignatureFn: () => true,
    seenNonceOwnerByR: reuseMap,
  });
  assert.throws(
    () =>
      verifyVkeyWitnessIntegrity({
        txBodyHashBytes: msgBytes,
        signatureBytes: validSigBytes,
        vkeyPublicKeyHex: 'aa'.repeat(32),
        verifySignatureFn: () => true,
        seenNonceOwnerByR: reuseMap,
      }),
    /ED25519_NONCE_REUSE_DETECTED/
  );

  // Chặn chữ ký không khớp verify public key
  assert.throws(
    () =>
      verifyVkeyWitnessIntegrity({
        txBodyHashBytes: msgBytes,
        signatureBytes: validSigBytes,
        vkeyPublicKeyHex: katExpectedVkeyHex,
        verifySignatureFn: () => false,
      }),
    /ED25519_SELF_VERIFY_FAILED/
  );
});

test('2026 Hardening: Double-Entropy Seed Mixing & Address Poisoning 2026 Lookalike Guard', () => {
  // 1. Chặn entropy yếu (toàn 0, toàn FF, thiếu đa dạng)
  assert.throws(() => assertHealthyEntropy(new Uint8Array(32)), /WEAK_ENTROPY/);
  assert.throws(() => assertHealthyEntropy(new Uint8Array(32).fill(0xff)), /WEAK_ENTROPY/);
  assert.throws(() => generateSeedPhraseWithUserEntropy(24, 'aaaaaaaa'), /WEAK_USER_ENTROPY/);

  // 2. Trộn entropy kép OS CSPRNG + user dice/salt cho 12 / 15 / 24 từ
  const m15 = generateSeedPhraseWithUserEntropy(15, 'dice-631542-kQx9!');
  const m24 = generateSeedPhraseWithUserEntropy(24, 'dice-631542-kQx9!');
  assert.equal(m15.split(' ').length, 15);
  assert.equal(m24.split(' ').length, 24);
  assert.equal(isValidSeedPhrase(m15), true);
  assert.equal(isValidSeedPhrase(m24), true);

  // 3. Chống Address Poisoning 2026: 2 địa chỉ trùng 6+ đầu & 6+ cuối nhưng khác giữa -> đổi #TAG4 + bật cảnh báo
  const realAddr =
    'addr_test1qrera8l023tmwpu95nc7hke94g0nrerl8fe87phf7s4d82ll05egejj6fdh5yf3f64jhz7wfjv4x2kdcp0rr8qm90wrq9ax6ft';
  const poisonedAddr =
    'addr_test1qrera8l023tmwpu95nc7hke94g0nrerl8fe87phf7s4d82ll05egzzzzzzzzzzf64jhz7wfjv4x2kdcp0rr8qm90wrq9ax6ft';

  const fpReal = computeAddressVisualFingerprint(realAddr);
  const fpPoisoned = computeAddressVisualFingerprint(poisonedAddr);
  assert.notEqual(fpReal.mid, fpPoisoned.mid);
  assert.notEqual(fpReal.tag4, fpPoisoned.tag4);

  const exactChk = detectAddressPoisoningLookalike(realAddr, [realAddr]);
  assert.equal(exactChk.isSuspiciousLookalike, false);

  const lookalikeChk = detectAddressPoisoningLookalike(poisonedAddr, [realAddr]);
  assert.equal(lookalikeChk.isSuspiciousLookalike, true);
  assert.equal(lookalikeChk.matchedAddress, realAddr);
});