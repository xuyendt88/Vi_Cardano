import assert from 'node:assert/strict';
import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import { deriveAccountKeys, mnemonicToRootKey, wipeDerivedKeys } from '../core/crypto.ts';
import {
  buildStakeDeregistrationCert,
  buildStakeRegistrationCert,
  inspectStakingFromRawTxHex,
} from '../core/staking.ts';
import {
  buildRawTransaction,
  inspectRawTransactionHex,
} from '../core/transaction.ts';
import { signRawTransactionOffline } from '../core/coldSigner.ts';
import {
  fetchHotWalletSnapshot,
  fetchStakingAccountInfo,
  submitSignedTransaction,
} from '../services/cardanoNode.ts';
import type { CardanoNodeConfig } from '../services/cardanoNode.ts';
import { validateScannedQrData } from '../security/qrValidator.ts';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function deriveTestnetAddresses(
  paymentPublicKey: CardanoWasm.PublicKey,
  stakingPublicKey: CardanoWasm.PublicKey
): {
  baseAddress: string;
  stakeAddress: string;
  stakeKeyHashHex: string;
} {
  const paymentCred = CardanoWasm.Credential.from_keyhash(paymentPublicKey.hash());
  const stakeCred = CardanoWasm.Credential.from_keyhash(stakingPublicKey.hash());
  const stakeKeyHashHex = stakingPublicKey.hash().to_hex().trim().toLowerCase();

  const baseAddr = CardanoWasm.BaseAddress.new(0, paymentCred, stakeCred);
  const rewardAddr = CardanoWasm.RewardAddress.new(0, stakeCred);

  return {
    baseAddress: baseAddr.to_address().to_bech32(),
    stakeAddress: rewardAddr.to_address().to_bech32(),
    stakeKeyHashHex,
  };
}

async function waitForStakeRegistrationState(
  config: CardanoNodeConfig,
  stakeAddress: string,
  expectedRegistered: boolean,
  timeoutMs = 180_000,
  intervalMs = 15_000
): Promise<boolean> {
  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    const info = await fetchStakingAccountInfo(config, stakeAddress);
    console.log(
      `[Poll] Trạng thái stake hiện tại: isRegistered=${info.isRegistered} | pool=${info.delegatedPoolId ?? 'None'}`
    );
    if (info.isRegistered === expectedRegistered) {
      return true;
    }
    await sleep(intervalMs);
  }
  return false;
}

async function runFullRegisterDeregisterFlow(): Promise<void> {
  const mnemonic = process.env.TESTNET_MNEMONIC?.trim();
  assert.ok(
    mnemonic,
    'Hãy đặt biến môi trường TESTNET_MNEMONIC (seed phrase riêng cho mạng Testnet/Preprod).'
  );

  const shouldSubmit = process.env.SUBMIT_TESTNET === '1';
  const shouldRunRegister = process.env.RUN_REGISTER === '1';
  const shouldRunDeregister = process.env.RUN_DEREGISTER !== '0';

  const rootKey = mnemonicToRootKey(mnemonic);
  const acc0 = deriveAccountKeys(rootKey, 0, 0);
  const { baseAddress, stakeAddress, stakeKeyHashHex } = deriveTestnetAddresses(
    acc0.paymentPublicKey,
    acc0.stakingPublicKey
  );

  const nodeConfig: CardanoNodeConfig = {
    network: 'testnet',
    baseUrl: process.env.KOIOS_TESTNET_URL?.trim() || undefined,
    timeoutMs: 25000,
  };

  try {
    console.log('=== 0. Khởi tạo & truy vấn trạng thái ban đầu trên Preprod ===');
    console.log('Base Address:', baseAddress);
    console.log('Stake Address:', stakeAddress);
    console.log('Stake Key Hash:', stakeKeyHashHex);

    let snapshot = await fetchHotWalletSnapshot(nodeConfig, baseAddress, {
      stakeAddress,
    });

    console.log(
      `Initial Status: ${snapshot.stakingInfo?.isRegistered ? 'REGISTERED' : 'NOT_REGISTERED'} | UTXOs: ${snapshot.utxos.length} | Slot: ${snapshot.currentSlot}`
    );
    assert.ok(snapshot.utxos.length > 0, 'Ví Preprod cần ít nhất 1 UTXO để dựng giao dịch.');

    const keyDeposit = snapshot.protocolParams.keyDepositLovelace;
    const minFeeA = snapshot.protocolParams.minFeeA;
    const minFeeB = snapshot.protocolParams.minFeeB;

    // =========================================================================
    // VÒNG 1: ĐĂNG KÝ STAKE KEY (REGISTER)
    // =========================================================================
    if (shouldRunRegister) {
      console.log('\n=== VÒNG 1: REGISTER STAKE KEY ===');
      assert.equal(
        snapshot.stakingInfo?.isRegistered,
        false,
        'Stake key đã ở trạng thái REGISTERED; bỏ qua hoặc hủy đăng ký trước.'
      );

      const regCert = buildStakeRegistrationCert(stakeKeyHashHex);
      const regRaw = buildRawTransaction({
        network: 'testnet',
        changeAddress: baseAddress,
        utxos: snapshot.utxos,
        outputs: [],
        protocolParams: snapshot.protocolParams,
        ttlSlot: snapshot.recommendedTtlSlot,
        certificates: [regCert],
      });

      const regQr1Check = validateScannedQrData(JSON.stringify(regRaw), {
        expectedKind: 'CARDANO_RAW_TX',
        expectedNetwork: 'testnet',
      });
      assert.equal(regQr1Check.valid, true, `QR 1 REGISTER không hợp lệ: ${regQr1Check.reason}`);

      const regSigned = signRawTransactionOffline(regRaw.rawTxHex, acc0, {
        signWithStakingKey: false,
        network: 'testnet',
      });
      assert.equal(regSigned.txHashHex, regRaw.txBodyHashHex, 'Tx hash REGISTER không khớp QR 1');
      assert.equal(regSigned.witnessCount, 1, 'REGISTER chỉ cần 1 witness (payment key)');

      const regQr2Check = validateScannedQrData(JSON.stringify(regSigned), {
        expectedKind: 'CARDANO_SIGNED_TX',
        expectedNetwork: 'testnet',
      });
      assert.equal(regQr2Check.valid, true, `QR 2 REGISTER không hợp lệ: ${regQr2Check.reason}`);
      console.log('REGISTER Raw + Sign + QR1/QR2 pass. Fee (lovelace):', regRaw.feeLovelace);

      if (shouldSubmit) {
        const regSubmitted = await submitSignedTransaction(nodeConfig, regSigned.signedTxHex);
        console.log('Submitted REGISTER Tx Hash:', regSubmitted.txHash);
        console.log('Đang chờ Preprod xác nhận trạng thái REGISTERED...');
        const okReg = await waitForStakeRegistrationState(nodeConfig, stakeAddress, true);
        assert.equal(okReg, true, 'Hết thời gian chờ trạng thái REGISTERED trên Preprod.');

        snapshot = await fetchHotWalletSnapshot(nodeConfig, baseAddress, {
          stakeAddress,
        });
        console.log('Đã xác nhận on-chain: REGISTERED | UTXOs mới:', snapshot.utxos.length);
      }
    }

    // =========================================================================
    // VÒNG 2: DEREGISTER QUA ĐỦ CÁC BƯỚC A -> B -> C
    // =========================================================================
    if (shouldRunDeregister) {
      console.log('\n=== VÒNG 2: DEREGISTER STAKE KEY (BƯỚC A -> B -> C) ===');
      const isRegisteredNow = Boolean(snapshot.stakingInfo?.isRegistered);
      assert.equal(
        isRegisteredNow,
        true,
        'Stake key hiện là NOT_REGISTERED. Hãy chạy REGISTER trước (RUN_REGISTER=1 SUBMIT_TESTNET=1) rồi mới DEREGISTER.'
      );

      const availableRewards = BigInt(snapshot.stakingInfo?.availableRewardsLovelace ?? '0');
      assert.equal(
        availableRewards,
        0n,
        `Stake address còn ${availableRewards} lovelace reward chưa rút; hãy rút reward trước.`
      );

      // --- BƯỚC A: Tạo Raw Tx DEREGISTER & xuất/kiểm tra Mã QR 1 ---
      const deregCert = buildStakeDeregistrationCert(stakeKeyHashHex);
      const deregRaw = buildRawTransaction({
        network: 'testnet',
        changeAddress: baseAddress,
        utxos: snapshot.utxos,
        outputs: [],
        protocolParams: snapshot.protocolParams,
        ttlSlot: snapshot.recommendedTtlSlot,
        certificates: [deregCert],
      });

      const inspected = inspectStakingFromRawTxHex(deregRaw.rawTxHex);
      const rawSummary = inspectRawTransactionHex(deregRaw.rawTxHex, baseAddress);
      assert.equal(inspected.hasUnsupportedCertificates, false);
      assert.equal(rawSummary.inferredNetwork, 'testnet');
      console.log(
        '[Bước A] Certs:',
        inspected.certificates.map((c) => c.type).join(' + '),
        '| Requires Staking Witness:',
        inspected.requiresStakingKeyWitness,
        '| Fee (lovelace):',
        rawSummary.feeLovelace,
        '| TxBodyHash:',
        deregRaw.txBodyHashHex
      );
      assert.equal(inspected.requiresStakingKeyWitness, true);

      const qr1Text = JSON.stringify(deregRaw);
      const qr1Check = validateScannedQrData(qr1Text, {
        expectedKind: 'CARDANO_RAW_TX',
        expectedNetwork: 'testnet',
      });
      assert.equal(qr1Check.valid, true, `[Bước A] QR 1 lỗi: ${qr1Check.reason}`);
      assert.equal(qr1Check.txBodyHashHex, deregRaw.txBodyHashHex);

      // --- BƯỚC B: Ký ngoại tuyến trên Ví Lạnh & xuất/kiểm tra Mã QR 2 ---
      const parsedQr1 = JSON.parse(qr1Text) as { rawTxHex: string; txBodyHashHex: string };
      const signedPayload = signRawTransactionOffline(parsedQr1.rawTxHex, acc0, {
        signWithStakingKey: true,
        network: 'testnet',
      });
      console.log(
        '[Bước B] Signed offline | Witness count:',
        signedPayload.witnessCount,
        '| TxHash:',
        signedPayload.txHashHex
      );
      assert.equal(signedPayload.witnessCount, 2, '[Bước B] DEREGISTER phải có đủ 2 witness.');

      const qr2Text = JSON.stringify(signedPayload);
      const qr2Check = validateScannedQrData(qr2Text, {
        expectedKind: 'CARDANO_SIGNED_TX',
        expectedNetwork: 'testnet',
      });
      assert.equal(qr2Check.valid, true, `[Bước B] QR 2 lỗi: ${qr2Check.reason}`);

      // --- BƯỚC C: Đối chiếu hash, phát sóng & đồng bộ lại trạng thái ---
      assert.equal(
        qr2Check.txHashHex,
        parsedQr1.txBodyHashHex,
        '[Bước C] Signed Tx Hash không khớp Tx Body Hash từ QR 1.'
      );
      console.log('[Bước C] Hash khớp QR 1:', qr2Check.txHashHex);

      if (shouldSubmit) {
        const submitted = await submitSignedTransaction(nodeConfig, signedPayload.signedTxHex);
        console.log('[Bước C] Submitted DEREGISTER Tx Hash:', submitted.txHash);
        console.log('[Bước C] Đang chờ Preprod xác nhận trạng thái NOT_REGISTERED...');

        const okDereg = await waitForStakeRegistrationState(nodeConfig, stakeAddress, false);
        assert.equal(okDereg, true, '[Bước C] Hết thời gian chờ trạng thái NOT_REGISTERED.');

        const afterSnapshot = await fetchHotWalletSnapshot(nodeConfig, baseAddress, {
          stakeAddress,
        });
        console.log(
          '[Bước C] Hoàn tất đối chiếu on-chain: NOT_REGISTERED | UTXOs mới:',
          afterSnapshot.utxos.length
        );
        console.log('Tham số protocol đối chiếu:', { keyDeposit, minFeeA, minFeeB });
      } else {
        console.log(
          '[Bước C] Dry-run hoàn tất (chưa phát sóng). Đặt SUBMIT_TESTNET=1 để gửi thật lên Preprod.'
        );
      }
    }
  } finally {
    wipeDerivedKeys(acc0);
    rootKey.free();
  }
}

runFullRegisterDeregisterFlow().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});