import type { CardanoNetwork } from './address.ts';
import { deriveAddressFromXpub } from './address.ts';
import type { AccountPublicExport, KeyDerivationPath } from './crypto.ts';
import type { RawTxQrPayload, SignedTxQrPayload } from './transaction.ts';
import { validateScannedQrData } from '../security/qrValidator.ts';

export interface AccountAddressRecord {
  accountIndex: number;
  role: 0 | 1;
  addressIndex: number;
  baseAddress: string;
  stakeAddress: string;
  paymentKeyHashHex: string;
  stakeKeyHashHex: string;
}

export interface QrSignatureExchangeRequest {
  rawTxPayload: RawTxQrPayload;
  requiredWitnessPaths?: KeyDerivationPath[];
}

export type QrSigningTransport = (
  request: QrSignatureExchangeRequest
) => Promise<string | SignedTxQrPayload>;

/**
 * Contract AsyncKeyAgent (lấy cảm hứng từ Lace `@cardano-sdk/key-management`):
 * Tách biệt hoàn toàn lớp Watch-Only (chỉ nắm giữ Account xPub) khỏi lớp Ký ngoại tuyến.
 */
export interface AsyncKeyAgent {
  readonly chainDomain: 'CARDANO';
  readonly kind: 'QR_AIRGAPPED_AGENT';
  readonly canHoldPrivateKeys: false;
  getNetwork(): CardanoNetwork;
  getAccountIndex(): number;
  getExtendedAccountPublicKey(): AccountPublicExport;
  deriveAddress(role: 0 | 1, addressIndex: number): Promise<AccountAddressRecord>;
  getRewardAddress(): Promise<string>;
  requestTransactionSignature(
    rawTxPayload: RawTxQrPayload,
    requiredWitnessPaths?: KeyDerivationPath[]
  ): Promise<SignedTxQrPayload>;
}

/**
 * Signer Agent cho Ví Nóng / Web Extension:
 * Không chứa seed phrase hay private key; mọi yêu cầu ký đều đẩy qua QR1 -> QR2 tới Ví Lạnh.
 */
export class QrAirgappedKeyAgent implements AsyncKeyAgent {
  readonly chainDomain = 'CARDANO' as const;
  readonly kind = 'QR_AIRGAPPED_AGENT' as const;
  readonly canHoldPrivateKeys = false as const;

  private readonly network: CardanoNetwork;
  private readonly xPubAccount: AccountPublicExport;
  private readonly transport?: QrSigningTransport;

  constructor(options: {
    network: CardanoNetwork;
    xPubAccount: AccountPublicExport;
    transport?: QrSigningTransport;
  }) {
    if (options.xPubAccount.kind !== 'CARDANO_XPUB_ACCOUNT') {
      throw new Error('INVALID_XPUB_ACCOUNT: Thiếu dữ liệu CARDANO_XPUB_ACCOUNT.');
    }
    this.network = options.network;
    this.xPubAccount = options.xPubAccount;
    this.transport = options.transport;
  }

  getNetwork(): CardanoNetwork {
    return this.network;
  }

  getAccountIndex(): number {
    return this.xPubAccount.accountIndex;
  }

  getExtendedAccountPublicKey(): AccountPublicExport {
    return this.xPubAccount;
  }

  async deriveAddress(
    role: 0 | 1,
    addressIndex: number
  ): Promise<AccountAddressRecord> {
    if (!Number.isInteger(addressIndex) || addressIndex < 0) {
      throw new Error('INVALID_ADDRESS_INDEX: Address index phải là số nguyên không âm.');
    }
    const derived = deriveAddressFromXpub(this.xPubAccount.xPubHex, {
      network: this.network,
      role,
      addressIndex,
    });
    return {
      accountIndex: this.xPubAccount.accountIndex,
      role,
      addressIndex,
      baseAddress: derived.baseAddress,
      stakeAddress: derived.stakeAddress,
      paymentKeyHashHex: derived.paymentKeyHashHex,
      stakeKeyHashHex: derived.stakeKeyHashHex,
    };
  }

  async getRewardAddress(): Promise<string> {
    const first = await this.deriveAddress(0, 0);
    return first.stakeAddress;
  }

  async requestTransactionSignature(
    rawTxPayload: RawTxQrPayload,
    requiredWitnessPaths?: KeyDerivationPath[]
  ): Promise<SignedTxQrPayload> {
    if (!this.transport) {
      throw new Error(
        'QR_TRANSPORT_NOT_ATTACHED: Chưa gắn kênh trao đổi QR với Ví Lạnh.'
      );
    }
    if (rawTxPayload.network !== this.network) {
      throw new Error(
        `AGENT_NETWORK_MISMATCH: Raw Tx thuộc ${rawTxPayload.network}, agent cấu hình ${this.network}.`
      );
    }

    const response = await this.transport({
      rawTxPayload,
      requiredWitnessPaths,
    });

    const qr2Json =
      typeof response === 'string' ? response : JSON.stringify(response);

    const validated = validateScannedQrData(qr2Json, {
      expectedKind: 'CARDANO_SIGNED_TX',
      expectedNetwork: this.network,
    });

    if (!validated.valid || !validated.parsedPayload || !validated.txHashHex) {
      throw new Error(
        `INVALID_QR2_SIGNATURE: ${validated.reason ?? 'Chữ ký QR 2 không hợp lệ.'}`
      );
    }

    if (
      validated.txHashHex.trim().toLowerCase() !==
      rawTxPayload.txBodyHashHex.trim().toLowerCase()
    ) {
      throw new Error(
        'QR2_TX_HASH_MISMATCH: Chữ ký QR 2 không khớp với giao dịch QR 1 đã gửi đi.'
      );
    }

    return validated.parsedPayload as unknown as SignedTxQrPayload;
  }
}
