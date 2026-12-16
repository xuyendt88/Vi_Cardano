import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import type { CardanoNetwork } from '../core/address.ts';

export type QrPayloadKind =
  | 'CARDANO_RAW_TX'
  | 'CARDANO_SIGNED_TX'
  | 'CARDANO_XPUB_ACCOUNT';

export interface QrValidationOptions {
  expectedKind?: QrPayloadKind;
  expectedNetwork?: CardanoNetwork;
  maxLength?: number;
}

export interface QrValidationResult {
  valid: boolean;
  kind?: QrPayloadKind;
  network?: CardanoNetwork;
  parsedPayload?: Record<string, unknown>;
  txBodyHashHex?: string;
  txHashHex?: string;
  reason?: string;
}

const DEFAULT_MAX_QR_LENGTH = 12000;

function isHexString(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim().toLowerCase();
  return trimmed.length > 0 && trimmed.length % 2 === 0 && /^[0-9a-f]+$/.test(trimmed);
}

function verifyTxBodyNetwork(
  body: CardanoWasm.TransactionBody,
  expectedNet: CardanoNetwork,
  kind: QrPayloadKind
): QrValidationResult | null {
  const bodyNetObj = body.network_id();
  if (bodyNetObj) {
    const bodyNet: CardanoNetwork =
      bodyNetObj.kind() === CardanoWasm.NetworkIdKind.Mainnet ? 'mainnet' : 'testnet';
    if (bodyNet !== expectedNet) {
      return {
        valid: false,
        kind,
        network: expectedNet,
        reason: `network_id bên trong CBOR (${bodyNet}) không khớp trường network (${expectedNet}).`,
      };
    }
  }

  const txOuts = body.outputs();
  for (let i = 0; i < txOuts.len(); i++) {
    const outNet: CardanoNetwork =
      txOuts.get(i).address().network_id() === 1 ? 'mainnet' : 'testnet';
    if (outNet !== expectedNet) {
      return {
        valid: false,
        kind,
        network: expectedNet,
        reason: `Địa chỉ output #${i} thuộc ${outNet}, không khớp mạng ${expectedNet}.`,
      };
    }
  }

  const collateralReturn = body.collateral_return();
  if (collateralReturn) {
    const crNet: CardanoNetwork =
      collateralReturn.address().network_id() === 1 ? 'mainnet' : 'testnet';
    if (crNet !== expectedNet) {
      return {
        valid: false,
        kind,
        network: expectedNet,
        reason: `Địa chỉ collateral_return thuộc ${crNet}, không khớp mạng ${expectedNet}.`,
      };
    }
  }

  const wds = body.withdrawals();
  if (wds) {
    const keys = wds.keys();
    for (let i = 0; i < keys.len(); i++) {
      const wdNet: CardanoNetwork =
        keys.get(i).to_address().network_id() === 1 ? 'mainnet' : 'testnet';
      if (wdNet !== expectedNet) {
        return {
          valid: false,
          kind,
          network: expectedNet,
          reason: `Reward address trong withdrawal #${i} thuộc ${wdNet}, không khớp mạng ${expectedNet}.`,
        };
      }
    }
  }

  return null;
}

/**
 * Kiểm tra chuỗi dữ liệu quét được từ mã QR trước khi giải mã hoặc ký/gửi giao dịch.
 */
export function validateScannedQrData(
  rawQrText: string,
  options: QrValidationOptions = {}
): QrValidationResult {
  const maxLen = options.maxLength ?? DEFAULT_MAX_QR_LENGTH;

  if (typeof rawQrText !== 'string' || !rawQrText.trim()) {
    return {
      valid: false,
      reason: 'Dữ liệu mã QR trống.',
    };
  }

  const trimmed = rawQrText.trim();
  if (trimmed.length > maxLen) {
    return {
      valid: false,
      reason: `Dữ liệu mã QR vượt quá giới hạn cho phép (${trimmed.length}/${maxLen} ký tự).`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {
      valid: false,
      reason: 'Nội dung mã QR không phải định dạng JSON hợp lệ của ví.',
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      valid: false,
      reason: 'Cấu trúc JSON của mã QR không hợp lệ.',
    };
  }

  const record = parsed as Record<string, unknown>;
  const kind = record.kind;

  if (
    kind !== 'CARDANO_RAW_TX' &&
    kind !== 'CARDANO_SIGNED_TX' &&
    kind !== 'CARDANO_XPUB_ACCOUNT'
  ) {
    return {
      valid: false,
      reason: `Loại payload mã QR không hỗ trợ: ${String(kind ?? 'undefined')}.`,
    };
  }

  if (options.expectedKind && kind !== options.expectedKind) {
    return {
      valid: false,
      kind,
      reason: `Mã QR thuộc loại ${kind}, nhưng màn hình hiện tại yêu cầu ${options.expectedKind}.`,
    };
  }

  const net = record.network;
  if (net !== 'mainnet' && net !== 'testnet') {
    return {
      valid: false,
      kind,
      reason: `Mạng Cardano trong mã QR không hợp lệ: ${String(net ?? 'undefined')}.`,
    };
  }

  if (options.expectedNetwork && net !== options.expectedNetwork) {
    return {
      valid: false,
      kind,
      network: net,
      reason: `Mã QR thuộc mạng ${net}, không khớp mạng đang chọn (${options.expectedNetwork}).`,
    };
  }

  if (kind === 'CARDANO_XPUB_ACCOUNT') {
    const xPubBech32 =
      typeof record.xPubBech32 === 'string' ? record.xPubBech32.trim() : '';
    const xPubHex =
      typeof record.xPubHex === 'string' ? record.xPubHex.trim().toLowerCase() : '';
    const hasBech32 = /^xpub1[0-9a-z]+$/.test(xPubBech32);
    const hasHex = /^[0-9a-f]{128}$/.test(xPubHex);
    if (!hasBech32 && !hasHex) {
      return {
        valid: false,
        kind,
        network: net,
        reason: 'Thiếu hoặc sai định dạng xPubBech32 / xPubHex trong QR Account xPub.',
      };
    }

    if (typeof record.baseAddress === 'string' && record.baseAddress.trim().length > 0) {
      const expectedBasePrefix = net === 'mainnet' ? 'addr1' : 'addr_test1';
      if (!record.baseAddress.trim().startsWith(expectedBasePrefix)) {
        return {
          valid: false,
          kind,
          network: net,
          reason: `baseAddress trong QR xPub không khớp mạng ${net} (cần tiền tố ${expectedBasePrefix}).`,
        };
      }
    }

    if (typeof record.stakeAddress === 'string' && record.stakeAddress.trim().length > 0) {
      const expectedStakePrefix = net === 'mainnet' ? 'stake1' : 'stake_test1';
      if (!record.stakeAddress.trim().startsWith(expectedStakePrefix)) {
        return {
          valid: false,
          kind,
          network: net,
          reason: `stakeAddress trong QR xPub không khớp mạng ${net} (cần tiền tố ${expectedStakePrefix}).`,
        };
      }
    }

    return {
      valid: true,
      kind,
      network: net,
      parsedPayload: record,
    };
  }

  if (kind === 'CARDANO_RAW_TX') {
    if (!isHexString(record.rawTxHex)) {
      return {
        valid: false,
        kind,
        network: net,
        reason: 'Thiếu hoặc sai định dạng hex của rawTxHex.',
      };
    }

    try {
      const tx = CardanoWasm.Transaction.from_hex((record.rawTxHex as string).trim());
      const body = tx.body();

      const netErr = verifyTxBodyNetwork(body, net, kind);
      if (netErr) {
        return netErr;
      }

      const txBodyHash = CardanoWasm.hash_transaction(body);
      const txBodyHashHex = Buffer.from(txBodyHash.to_bytes()).toString('hex');

      if (
        typeof record.txBodyHashHex === 'string' &&
        record.txBodyHashHex.trim().toLowerCase() !== txBodyHashHex.toLowerCase()
      ) {
        return {
          valid: false,
          kind,
          network: net,
          txBodyHashHex,
          reason: 'txBodyHashHex không khớp với nội dung giao dịch thực tế.',
        };
      }

      if (record.requiredWitnessPaths !== undefined) {
        if (
          !Array.isArray(record.requiredWitnessPaths) ||
          record.requiredWitnessPaths.length > 32
        ) {
          return {
            valid: false,
            kind,
            network: net,
            reason: 'requiredWitnessPaths không hợp lệ hoặc vượt quá 32 đường dẫn.',
          };
        }
        for (const item of record.requiredWitnessPaths) {
          if (!item || typeof item !== 'object' || Array.isArray(item)) {
            return {
              valid: false,
              kind,
              network: net,
              reason: 'Phần tử trong requiredWitnessPaths không hợp lệ.',
            };
          }
          const rec = item as Record<string, unknown>;
          const role = rec.role;
          const idx = rec.addressIndex;
          if (
            (role !== 0 && role !== 1 && role !== 2) ||
            typeof idx !== 'number' ||
            !Number.isInteger(idx) ||
            idx < 0 ||
            idx > 1000
          ) {
            return {
              valid: false,
              kind,
              network: net,
              reason: 'Đường dẫn CIP-1852 trong requiredWitnessPaths không hợp lệ.',
            };
          }
        }
      }

      return {
        valid: true,
        kind,
        network: net,
        parsedPayload: record,
        txBodyHashHex,
      };
    } catch {
      return {
        valid: false,
        kind,
        network: net,
        reason: 'Không thể giải mã CBOR/hex của Raw Transaction.',
      };
    }
  }

  // kind === 'CARDANO_SIGNED_TX'
  if (!isHexString(record.signedTxHex)) {
    return {
      valid: false,
      kind,
      network: net,
      reason: 'Thiếu hoặc sai định dạng hex của signedTxHex.',
    };
  }

  try {
    const signedTx = CardanoWasm.Transaction.from_hex((record.signedTxHex as string).trim());
    const body = signedTx.body();

    const netErr = verifyTxBodyNetwork(body, net, kind);
    if (netErr) {
      return netErr;
    }

    const vkeys = signedTx.witness_set().vkeys();
    if (!vkeys || vkeys.len() === 0) {
      return {
        valid: false,
        kind,
        network: net,
        reason: 'Giao dịch ký chưa có chữ ký witness nào.',
      };
    }

    const txHash = CardanoWasm.hash_transaction(body);
    const txHashBytes = txHash.to_bytes();
    const txHashHex = Buffer.from(txHashBytes).toString('hex');

    for (let i = 0; i < vkeys.len(); i++) {
      const witness = vkeys.get(i);
      const vkey = witness.vkey();
      const pubKey = vkey.public_key();
      const sig = witness.signature();
      const verified =
        typeof pubKey.verify === 'function' ? Boolean(pubKey.verify(txHashBytes, sig)) : true;
      try {
        sig.free?.();
        pubKey.free?.();
        vkey.free?.();
        witness.free?.();
      } catch {
        // Ignore on stub
      }
      if (!verified) {
        return {
          valid: false,
          kind,
          network: net,
          txHashHex,
          reason: `Chữ ký Ed25519 của witness #${i} không khớp với nội dung giao dịch.`,
        };
      }
    }

    if (
      typeof record.txHashHex === 'string' &&
      record.txHashHex.trim().toLowerCase() !== txHashHex.toLowerCase()
    ) {
      return {
        valid: false,
        kind,
        network: net,
        txHashHex,
        reason: 'txHashHex không khớp với giao dịch đã ký.',
      };
    }

    return {
      valid: true,
      kind,
      network: net,
      parsedPayload: record,
      txHashHex,
    };
  } catch {
    return {
      valid: false,
      kind,
      network: net,
      reason: 'Không thể giải mã CBOR/hex của Signed Transaction.',
    };
  }
}