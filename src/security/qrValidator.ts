import * as CardanoWasm from '@emurgo/cardano-serialization-lib-nodejs';
import { CardanoNetwork } from '../core/address';

export type QrPayloadKind = 'CARDANO_RAW_TX' | 'CARDANO_SIGNED_TX';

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

  if (kind !== 'CARDANO_RAW_TX' && kind !== 'CARDANO_SIGNED_TX') {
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
      const txBodyHash = CardanoWasm.hash_transaction(tx.body());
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
    const vkeys = signedTx.witness_set().vkeys();
    if (!vkeys || vkeys.len() === 0) {
      return {
        valid: false,
        kind,
        network: net,
        reason: 'Giao dịch ký chưa có chữ ký witness nào.',
      };
    }

    const txHash = CardanoWasm.hash_transaction(signedTx.body());
    const txHashHex = Buffer.from(txHash.to_bytes()).toString('hex');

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