import assert from 'node:assert/strict';
import {
  isValidSeedPhrase,
  mnemonicToRootKey,
  deriveAccountKeys,
  wipeDerivedKeys,
} from '../core/crypto.ts';
import { deriveWalletAddresses, validateCardanoAddress } from '../core/address.ts';
import { buildRawTransaction } from '../core/transaction.ts';
import { signRawTransactionOffline } from '../core/coldSigner.ts';
import { validateScannedQrData } from '../security/qrValidator.ts';
import {
  fetchHotWalletSnapshot,
  submitSignedTransaction,
} from '../services/cardanoNode.ts';
import type { CardanoNodeConfig } from '../services/cardanoNode.ts';

async function runTestnetCheck() {
  const mnemonic = process.env.TESTNET_MNEMONIC?.trim();
  assert.ok(
    mnemonic && isValidSeedPhrase(mnemonic),
    'Hãy đặt biến môi trường TESTNET_MNEMONIC (seed phrase riêng cho mạng Testnet).'
  );

  const nodeConfig: CardanoNodeConfig = {
    network: 'testnet',
    baseUrl:
      process.env.KOIOS_TESTNET_URL?.trim() || 'https://preprod.koios.rest/api/v1',
  };

  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const addrsTest = deriveWalletAddresses(acc0, 'testnet');
  assert.equal(validateCardanoAddress(addrsTest.baseAddress, 'testnet').valid, true);

  console.log('Testnet Base Address:', addrsTest.baseAddress);
  console.log('Testnet Stake Address:', addrsTest.stakeAddress);

  const snapshot = await fetchHotWalletSnapshot(nodeConfig, addrsTest.baseAddress, {
    stakeAddress: addrsTest.stakeAddress,
    ttlOffsetSlots: 7200,
  });

  console.log('Testnet slot:', snapshot.currentSlot, '| TTL:', snapshot.recommendedTtlSlot);
  console.log('Testnet UTXO count:', snapshot.utxos.length);

  assert.ok(
    snapshot.utxos.length > 0,
    'Địa chỉ testnet chưa có UTXO (hãy nạp tADA từ faucet cho địa chỉ Testnet Base Address ở trên).'
  );

  const rawPayload = buildRawTransaction({
    network: 'testnet',
    changeAddress: addrsTest.baseAddress,
    utxos: snapshot.utxos,
    outputs: [
      {
        recipientAddress: addrsTest.baseAddress,
        amountLovelace: '2000000',
      },
    ],
    protocolParams: snapshot.protocolParams,
    ttlSlot: snapshot.recommendedTtlSlot,
  });

  const qr1Check = validateScannedQrData(JSON.stringify(rawPayload), {
    expectedKind: 'CARDANO_RAW_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(qr1Check.valid, true);

  const signedPayload = signRawTransactionOffline(rawPayload.rawTxHex, acc0, {
    signWithStakingKey: false,
    network: 'testnet',
  });

  const qr2Check = validateScannedQrData(JSON.stringify(signedPayload), {
    expectedKind: 'CARDANO_SIGNED_TX',
    expectedNetwork: 'testnet',
  });
  assert.equal(qr2Check.valid, true);

  if (process.env.SUBMIT_TESTNET === '1') {
    const submitted = await submitSignedTransaction(nodeConfig, signedPayload.signedTxHex);
    console.log('Submitted Testnet Tx Hash:', submitted.txHash);
  } else {
    console.log(
      'Dry-check hoàn tất (chưa gửi lên mạng). Đặt SUBMIT_TESTNET=1 để phát sóng thật trên Testnet.'
    );
  }

  wipeDerivedKeys(acc0);
  rootKey.free();
}

runTestnetCheck().catch((err) => {
  console.error(err);
  process.exit(1);
});