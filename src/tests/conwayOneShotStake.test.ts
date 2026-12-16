import assert from 'node:assert/strict';
import {
  deriveAccountKeys,
  isValidSeedPhrase,
  mnemonicToRootKey,
  wipeDerivedKeys,
} from '../core/crypto.ts';
import { deriveWalletAddresses, validateCardanoAddress } from '../core/address.ts';
import {
  buildStakeDelegationCert,
  buildStakeRegistrationCert,
  buildVoteDelegationCert,
  inspectStakingFromRawTxHex,
} from '../core/staking.ts';
import { buildRawTransaction } from '../core/transaction.ts';
import { signRawTransactionOffline } from '../core/coldSigner.ts';
import { validateScannedQrData } from '../security/qrValidator.ts';
import {
  fetchHotWalletSnapshot,
  submitSignedTransaction,
  type CardanoNodeConfig,
} from '../services/cardanoNode.ts';
import { verifySignedTxWitnessesWebCrypto } from '../../extension/src/cardanoTxCbor.ts';

const DEFAULT_POOL_ID = 'pool1rccstu3l9ty3k0a5cd06fl3szsss9r34dcg5j38fqgq9kvng0tg';

async function runConwayOneShotStake() {
  const mnemonic = process.env.TESTNET_MNEMONIC?.trim();
  assert.ok(
    mnemonic && isValidSeedPhrase(mnemonic),
    'Hãy đặt biến môi trường TESTNET_MNEMONIC (24 từ khóa test Preprod).'
  );

  const nodeConfig: CardanoNodeConfig = {
    network: 'testnet',
    baseUrl:
      process.env.KOIOS_TESTNET_URL?.trim() || 'https://preprod.koios.rest/api/v1',
  };

  const poolId = process.env.TARGET_POOL_ID?.trim() || DEFAULT_POOL_ID;
  const drepTarget = process.env.TARGET_DREP?.trim() || 'ABSTAIN';

  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);

  try {
    const addrs = deriveWalletAddresses(acc0, 'testnet');
    assert.equal(validateCardanoAddress(addrs.baseAddress, 'testnet').valid, true);

    console.log('Preprod Base Address:', addrs.baseAddress);
    console.log('Preprod Stake Address:', addrs.stakeAddress);

    const snapshot = await fetchHotWalletSnapshot(nodeConfig, addrs.baseAddress, {
      stakeAddress: addrs.stakeAddress,
      ttlOffsetSlots: 7200,
    });

    assert.ok(snapshot.utxos.length > 0, 'Ví Preprod chưa có UTXO khả dụng.');
    const isRegistered = Boolean(snapshot.stakingInfo?.isRegistered);
    console.log(
      `Trạng thái hiện tại: ${isRegistered ? 'REGISTERED' : 'NOT_REGISTERED'} | UTXOs: ${snapshot.utxos.length} | Slot: ${snapshot.currentSlot}`
    );

    const certificates = [];
    if (!isRegistered) {
      certificates.push(buildStakeRegistrationCert(addrs.stakeKeyHashHex));
    }
    certificates.push(buildStakeDelegationCert(addrs.stakeKeyHashHex, poolId));
    certificates.push(buildVoteDelegationCert(addrs.stakeKeyHashHex, drepTarget));

    const rawTx = buildRawTransaction({
      network: 'testnet',
      changeAddress: addrs.baseAddress,
      utxos: snapshot.utxos,
      outputs: [],
      protocolParams: snapshot.protocolParams,
      ttlSlot: snapshot.recommendedTtlSlot,
      certificates,
    });

    const stakingCheck = inspectStakingFromRawTxHex(rawTx.rawTxHex);
    assert.equal(stakingCheck.hasUnsupportedCertificates, false);
    assert.equal(stakingCheck.requiresStakingKeyWitness, true);

    console.log(
      'Certs sẽ gửi trong 1 giao dịch:',
      stakingCheck.certificates.map((c) => c.type).join(' + '),
      '| Pool:',
      poolId,
      '| DRep:',
      drepTarget,
      '| Phí (lovelace):',
      rawTx.feeLovelace
    );

    const qr1Check = validateScannedQrData(JSON.stringify(rawTx), {
      expectedKind: 'CARDANO_RAW_TX',
      expectedNetwork: 'testnet',
    });
    assert.equal(qr1Check.valid, true, qr1Check.reason);

    const signed = signRawTransactionOffline(rawTx.rawTxHex, acc0, {
      network: 'testnet',
      signWithStakingKey: true,
    });

    const qr2Check = validateScannedQrData(JSON.stringify(signed), {
      expectedKind: 'CARDANO_SIGNED_TX',
      expectedNetwork: 'testnet',
    });
    assert.equal(qr2Check.valid, true, qr2Check.reason);

    const webCryptoCheck = await verifySignedTxWitnessesWebCrypto(signed.signedTxHex);
    assert.equal(webCryptoCheck.valid, true, webCryptoCheck.reason);
    console.log('Signed OK | Witness:', signed.witnessCount, '| TxHash:', signed.txHashHex);

    if (process.env.SUBMIT_TESTNET === '1') {
      const submitted = await submitSignedTransaction(nodeConfig, signed.signedTxHex);
      console.log('Submitted Preprod Conway Stake Tx Hash:', submitted.txHash);
      console.log(
        `Cardanoscan: https://preprod.cardanoscan.io/transaction/${submitted.txHash}`
      );
    } else {
      console.log('Dry-run hoàn tất (chưa phát sóng). Đặt set SUBMIT_TESTNET=1 để gửi thật.');
    }
  } finally {
    wipeDerivedKeys(acc0);
    rootKey.free();
  }
}

runConwayOneShotStake().catch((err) => {
  console.error(err);
  process.exit(1);
});
