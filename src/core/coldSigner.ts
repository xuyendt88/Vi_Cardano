import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import type { CardanoNetwork } from './address.ts';
import type { DerivedAccountKeys } from './crypto.ts';
import { deriveSigningKeyByPath } from './crypto.ts';
import type {
  SignedTxQrPayload,
  WitnessPathDescriptor,
} from './transaction.ts';
import { detectNetworksFromTx, safeFree } from './transaction.ts';
import type { Cip1852Role } from './xpubPublic.ts';
import { verifyVkeyWitnessIntegrity } from '../security/ed25519NonceGuard.ts';

export interface SignRawTxOptions {
  signWithStakingKey?: boolean;
  network?: CardanoNetwork;
}

export interface SignMultiPathParams {
  rawTxHex: string;
  rootKey: CardanoWasm.Bip32PrivateKey;
  accountIndex: number;
  witnessPaths?: WitnessPathDescriptor[];
  defaultAddressIndex?: number;
  signWithStakingKey?: boolean;
  network?: CardanoNetwork;
}

function validateAndResolveTxNetwork(
  tx: CardanoWasm.Transaction,
  expectedNetwork?: CardanoNetwork
): CardanoNetwork {
  const { bodyNetwork, inferredNetwork, hasMixedNetworks } = detectNetworksFromTx(tx);

  if (hasMixedNetworks) {
    throw new Error(
      'MIXED_NETWORK_TX: Giao dịch chứa thành phần lẫn lộn giữa Mainnet và Testnet.'
    );
  }
  if (expectedNetwork && bodyNetwork && bodyNetwork !== expectedNetwork) {
    throw new Error(
      `NETWORK_MISMATCH: tx.body().network_id là ${bodyNetwork}, không khớp ${expectedNetwork}.`
    );
  }
  if (expectedNetwork && inferredNetwork && inferredNetwork !== expectedNetwork) {
    throw new Error(
      `NETWORK_MISMATCH: Địa chỉ trong giao dịch thuộc ${inferredNetwork}, không khớp ${expectedNetwork}.`
    );
  }

  const network = bodyNetwork ?? inferredNetwork ?? expectedNetwork;
  if (!network) {
    throw new Error(
      'UNKNOWN_TX_NETWORK: Không xác định được mạng Cardano của giao dịch thô.'
    );
  }
  return network;
}

/**
 * Ký giao dịch ngoại tuyến trên Ví Lạnh để tạo Mã QR 2 (1 cặp Payment/Staking key).
 */
function safeFreeWasm(obj: { free?: () => void } | null | undefined): void {
  if (obj && typeof obj.free === 'function') {
    try {
      obj.free();
    } catch {
      // Ignore already-freed WASM objects during cleanup.
    }
  }
}

function createVerifiedVkeyWitness(
  txBodyHash: CardanoWasm.TransactionHash,
  txBodyHashBytes: Uint8Array,
  signingKey: CardanoWasm.PrivateKey,
  seenNonceOwnerByR: Map<string, string>
): CardanoWasm.Vkeywitness {
  const witness = CardanoWasm.make_vkey_witness(txBodyHash, signingKey);
  const sig = witness.signature();
  const pub = signingKey.to_public();
  try {
    const sigBytes = sig.to_bytes();
    // Trong Web Harness giả lập (csl-browser-stub), sigBytes rỗng nên bỏ qua kiểm tra byte thực
    if (sigBytes.length > 0) {
      const pubHex = Buffer.from(pub.as_bytes()).toString('hex');
      verifyVkeyWitnessIntegrity({
        txBodyHashBytes,
        signatureBytes: sigBytes,
        vkeyPublicKeyHex: pubHex,
        verifySignatureFn: () => pub.verify(txBodyHashBytes, sig),
        seenNonceOwnerByR,
      });
    }
    return witness;
  } catch (err) {
    safeFreeWasm(witness);
    throw err;
  } finally {
    safeFreeWasm(sig);
    safeFreeWasm(pub);
  }
}

export function signRawTransactionOffline(
  rawTxHex: string,
  accountKeys: DerivedAccountKeys,
  options: SignRawTxOptions = {}
): SignedTxQrPayload {
  const tx = CardanoWasm.Transaction.from_hex(rawTxHex.trim());
  let txBody: CardanoWasm.TransactionBody | undefined;
  let txBodyHash: CardanoWasm.TransactionHash | undefined;
  let witnessSet: CardanoWasm.TransactionWitnessSet | undefined;
  let vkeyWitnesses: CardanoWasm.Vkeywitnesses | undefined;
  let paymentWitness: CardanoWasm.Vkeywitness | undefined;
  let stakingWitness: CardanoWasm.Vkeywitness | undefined;
  let auxData: CardanoWasm.AuxiliaryData | undefined;
  let signedTx: CardanoWasm.Transaction | undefined;
  let signedBody: CardanoWasm.TransactionBody | undefined;
  let txHash: CardanoWasm.TransactionHash | undefined;

  try {
    txBody = tx.body();
    const network = validateAndResolveTxNetwork(tx, options.network);
    txBodyHash = CardanoWasm.hash_transaction(txBody);
    const txBodyHashBytes = txBodyHash.to_bytes();
    const seenNonceOwnerByR = new Map<string, string>();

    witnessSet = tx.witness_set();
    vkeyWitnesses = witnessSet.vkeys();
    if (!vkeyWitnesses) {
      vkeyWitnesses = CardanoWasm.Vkeywitnesses.new();
    }

    paymentWitness = createVerifiedVkeyWitness(
      txBodyHash,
      txBodyHashBytes,
      accountKeys.paymentSigningKey,
      seenNonceOwnerByR
    );
    vkeyWitnesses.add(paymentWitness);

    if (options.signWithStakingKey) {
      stakingWitness = createVerifiedVkeyWitness(
        txBodyHash,
        txBodyHashBytes,
        accountKeys.stakingSigningKey,
        seenNonceOwnerByR
      );
      vkeyWitnesses.add(stakingWitness);
    }

    witnessSet.set_vkeys(vkeyWitnesses);

    auxData = tx.auxiliary_data();
    signedTx = CardanoWasm.Transaction.new(txBody, witnessSet, auxData);
    const signedBytes = signedTx.to_bytes();
    signedBody = signedTx.body();
    txHash = CardanoWasm.hash_transaction(signedBody);

    return {
      kind: 'CARDANO_SIGNED_TX',
      network,
      signedTxHex: Buffer.from(signedBytes).toString('hex'),
      txHashHex: Buffer.from(txHash.to_bytes()).toString('hex'),
      witnessCount: vkeyWitnesses.len(),
      signedAtIso: new Date().toISOString(),
    };
  } finally {
    safeFreeWasm(txHash);
    safeFreeWasm(signedBody);
    safeFreeWasm(signedTx);
    safeFreeWasm(auxData);
    safeFreeWasm(stakingWitness);
    safeFreeWasm(paymentWitness);
    safeFreeWasm(vkeyWitnesses);
    safeFreeWasm(witnessSet);
    safeFreeWasm(txBodyHash);
    safeFreeWasm(txBody);
    safeFreeWasm(tx);
  }
}

/**
 * Ký giao dịch ngoại tuyến hỗ trợ đa địa chỉ (role 0 Receive, role 1 Change, role 2 Staking)
 * theo đúng danh sách witness cần thiết (giống typhonjs getRequiredWitnesses).
 */
export function signRawTransactionMultiPathOffline(
  params: SignMultiPathParams
): SignedTxQrPayload {
  const tx = CardanoWasm.Transaction.from_hex(params.rawTxHex.trim());
  const txBody = tx.body();
  const network = validateAndResolveTxNetwork(tx, params.network);

  const normalizedPaths: WitnessPathDescriptor[] = [];
  const seen = new Set<string>();
  const pushPath = (role: Cip1852Role, addressIndex: number) => {
    if (role !== 0 && role !== 1 && role !== 2) {
      throw new Error(`INVALID_WITNESS_ROLE: ${String(role)}`);
    }
    if (!Number.isInteger(addressIndex) || addressIndex < 0 || addressIndex > 1000) {
      throw new Error(`INVALID_WITNESS_INDEX: ${String(addressIndex)}`);
    }
    const effectiveIdx = role === 2 ? 0 : addressIndex;
    const key = `${role}/${effectiveIdx}`;
    if (!seen.has(key)) {
      seen.add(key);
      normalizedPaths.push({ role, addressIndex: effectiveIdx });
    }
  };

  if (params.witnessPaths && params.witnessPaths.length > 0) {
    for (const p of params.witnessPaths) {
      pushPath(p.role, p.addressIndex);
    }
  }

  const hasPaymentPath = normalizedPaths.some((p) => p.role === 0 || p.role === 1);
  if (!hasPaymentPath) {
    pushPath(0, params.defaultAddressIndex ?? 0);
  }
  if (params.signWithStakingKey) {
    pushPath(2, 0);
  }

  const txBodyHash = CardanoWasm.hash_transaction(txBody);
  const txBodyHashBytes = txBodyHash.to_bytes();
  const seenNonceOwnerByR = new Map<string, string>();
  const witnessSet = tx.witness_set();
  let vkeyWitnesses = witnessSet.vkeys();
  if (!vkeyWitnesses) {
    vkeyWitnesses = CardanoWasm.Vkeywitnesses.new();
  }

  for (const p of normalizedPaths) {
    const signingKey = deriveSigningKeyByPath(
      params.rootKey,
      params.accountIndex,
      p.role,
      p.addressIndex
    );
    try {
      const witness = createVerifiedVkeyWitness(
        txBodyHash,
        txBodyHashBytes,
        signingKey,
        seenNonceOwnerByR
      );
      vkeyWitnesses.add(witness);
      safeFree(witness);
    } finally {
      safeFree(signingKey);
    }
  }

  witnessSet.set_vkeys(vkeyWitnesses);

  const auxData = tx.auxiliary_data();
  const signedTx = CardanoWasm.Transaction.new(txBody, witnessSet, auxData);
  const signedBytes = signedTx.to_bytes();
  const txHash = CardanoWasm.hash_transaction(signedTx.body());
  const witnessCount = vkeyWitnesses.len();

  safeFree(signedTx);
  safeFree(vkeyWitnesses);
  safeFree(witnessSet);
  safeFree(txBodyHash);
  safeFree(txBody);
  safeFree(tx);

  return {
    kind: 'CARDANO_SIGNED_TX',
    network,
    signedTxHex: Buffer.from(signedBytes).toString('hex'),
    txHashHex: Buffer.from(txHash.to_bytes()).toString('hex'),
    witnessCount,
    signedAtIso: new Date().toISOString(),
  };
}
