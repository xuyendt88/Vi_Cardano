import type { CardanoNetwork } from './address.ts';
import type { AsyncKeyAgent, AccountAddressRecord } from './keyAgent.ts';
import type { KeyDerivationPath } from './crypto.ts';
import type { RawTxQrPayload, SignedTxQrPayload } from './transaction.ts';

export type ChainDomainId = 'CARDANO' | 'MIDNIGHT';
export type MidnightNetwork = 'mainnet' | 'testnet' | 'devnet' | 'qanet';

const FORBIDDEN_WATCH_ONLY_SECRET_KEYS = new Set([
  'mnemonic',
  'seed',
  'seedphrase',
  'privatekey',
  'rootkey',
  'signingkey',
  'passphrase',
  'spendsecretkey',
  'shieldedspendkey',
  'zsk',
  'secretkey',
  'entropyhex',
]);

function findForbiddenSecretKey(value: unknown, path = ''): string | null {
  if (!value || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = findForbiddenSecretKey(value[i], `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const normalized = k.trim().toLowerCase();
    if (FORBIDDEN_WATCH_ONLY_SECRET_KEYS.has(normalized)) {
      return path ? `${path}.${k}` : k;
    }
    if (v && typeof v === 'object') {
      const hit = findForbiddenSecretKey(v, path ? `${path}.${k}` : k);
      if (hit) return hit;
    }
  }
  return null;
}

/**
 * Đảm bảo đối tượng Watch-Only ở cả CardanoLayer và MidnightLayer không bao giờ chứa private/spending key.
 */
export function assertWatchOnlyPayloadHasNoSecrets(
  payload: unknown,
  domainLabel: ChainDomainId
): void {
  const forbiddenField = findForbiddenSecretKey(payload);
  if (forbiddenField) {
    throw new Error(
      `DOMAIN_SECRET_LEAK_${domainLabel}: Watch-Only không được phép chứa khóa bí mật tại trường "${forbiddenField}".`
    );
  }
}

function isHexWithLength(value: unknown, byteLen?: number): boolean {
  if (typeof value !== 'string') return false;
  const clean = value.trim().toLowerCase();
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    return false;
  }
  if (byteLen !== undefined && clean.length !== byteLen * 2) {
    return false;
  }
  return true;
}

// ============================================================================
// 1. CARDANO DOMAIN LAYER (CIP-1852, Watch-Only xPub, Air-gapped QR Signing)
// ============================================================================

export interface CardanoLayerCapabilities {
  readonly domain: 'CARDANO';
  readonly derivationStandard: 'CIP-1852';
  readonly supportsUtxoStaking: true;
  readonly supportsZkShielded: false;
  readonly canHoldSpendingKeys: false;
}

export interface CardanoLayerAdapter {
  readonly capabilities: CardanoLayerCapabilities;
  readonly keyAgent: AsyncKeyAgent;
  getNetwork(): CardanoNetwork;
  deriveAccountAddress(role: 0 | 1, addressIndex: number): Promise<AccountAddressRecord>;
  authorizeAirgappedTx(
    rawTxPayload: RawTxQrPayload,
    requiredWitnessPaths?: KeyDerivationPath[]
  ): Promise<SignedTxQrPayload>;
}

/**
 * Lớp nghiệp vụ Cardano tách biệt hoàn toàn với Midnight.
 * Ủy quyền toàn bộ địa chỉ công khai và ký QR cho `AsyncKeyAgent` (0% Private Key).
 */
export class CardanoWatchOnlyLayer implements CardanoLayerAdapter {
  readonly capabilities: CardanoLayerCapabilities = {
    domain: 'CARDANO',
    derivationStandard: 'CIP-1852',
    supportsUtxoStaking: true,
    supportsZkShielded: false,
    canHoldSpendingKeys: false,
  };

  readonly keyAgent: AsyncKeyAgent;

  constructor(keyAgent: AsyncKeyAgent) {
    if (keyAgent.canHoldPrivateKeys !== false) {
      throw new Error(
        'CARDANO_LAYER_POLICY_VIOLATION: KeyAgent của lớp Watch-Only không được phép giữ Private Key.'
      );
    }
    assertWatchOnlyPayloadHasNoSecrets(keyAgent.getExtendedAccountPublicKey(), 'CARDANO');
    this.keyAgent = keyAgent;
  }

  getNetwork(): CardanoNetwork {
    return this.keyAgent.getNetwork();
  }

  async deriveAccountAddress(
    role: 0 | 1,
    addressIndex: number
  ): Promise<AccountAddressRecord> {
    return this.keyAgent.deriveAddress(role, addressIndex);
  }

  async authorizeAirgappedTx(
    rawTxPayload: RawTxQrPayload,
    requiredWitnessPaths?: KeyDerivationPath[]
  ): Promise<SignedTxQrPayload> {
    if (rawTxPayload.kind !== 'CARDANO_RAW_TX') {
      throw new Error(
        `CROSS_DOMAIN_REJECTED: CardanoLayer chỉ nhận CARDANO_RAW_TX (nhận được ${String(
          (rawTxPayload as unknown as Record<string, unknown>).kind
        )}).`
      );
    }
    if ('midnightIntent' in (rawTxPayload as unknown as Record<string, unknown>)) {
      throw new Error('CROSS_DOMAIN_REJECTED: Không được nhúng payload Midnight vào Cardano QR.');
    }
    return this.keyAgent.requestTransactionSignature(rawTxPayload, requiredWitnessPaths);
  }
}

// ============================================================================
// 2. MIDNIGHT DOMAIN LAYER (Viewing Keys, Shielded/Unshielded/DUST, ZK Prover)
// ============================================================================

export type MidnightKeyRole =
  | 'SHIELDED_SPEND'
  | 'SHIELDED_VIEWING'
  | 'ENCRYPTION_PUBLIC'
  | 'UNSHIELDED'
  | 'DUST';

export interface MidnightViewingBundle {
  kind: 'MIDNIGHT_VIEWING_BUNDLE';
  domain: 'MIDNIGHT';
  network: MidnightNetwork;
  accountIndex: number;
  /** Public key để giải mã/nhận Shielded Coin Notes mà KHÔNG tiêu được */
  coinPublicKeyHex: string;
  /** Public key mã hóa End-to-End cho giao dịch shielded */
  encryptionPublicKeyHex: string;
  /** Incoming Viewing Key (chỉ đọc lịch sử & số dư shielded cục bộ) */
  incomingViewingKeyHex: string;
  /** Địa chỉ công khai Unshielded (tài sản NIGHT công khai) */
  unshieldedAddress: string;
  /** Địa chỉ theo dõi tài nguyên DUST trả phí giao dịch */
  dustAddress: string;
  canHoldPrivateKeys: false;
  createdAtIso: string;
}

export interface MidnightShieldedBalance {
  tokenTypeHex: string;
  symbol: string;
  amount: string;
  decryptedNotesCount: number;
}

export interface MidnightUnshieldedBalance {
  tokenTypeHex: string;
  symbol: string;
  amount: string;
}

export interface MidnightDustStatus {
  availableDust: string;
  capacityDust: string;
  generationRatePerSec: string;
  updatedAtIso: string;
}

export interface MidnightAccountBalances {
  network: MidnightNetwork;
  shielded: MidnightShieldedBalance[];
  unshielded: MidnightUnshieldedBalance[];
  dust: MidnightDustStatus;
}

export interface MidnightUnshieldedOutput {
  recipientAddress: string;
  tokenTypeHex: string;
  amount: string;
}

export interface MidnightShieldedTransferSummary {
  /** Số lượng notes ẩn gửi đi (hiển thị kiểm soát trên Ví Lạnh, không lộ địa chỉ trên chuỗi) */
  outputNotesCount: number;
  tokenTypeHex: string;
  /** Tổng giá trị người dùng ủy quyền tiêu từ note đã giải mã cục bộ */
  authorizedTotalAmount: string;
}

export interface MidnightUnsignedTxInput {
  network: MidnightNetwork;
  unshieldedOutputs: MidnightUnshieldedOutput[];
  shieldedTransfers: MidnightShieldedTransferSummary[];
  estimatedDustFee: string;
  opaqueWitnessPreimageHex?: string;
}

export interface MidnightProofResult {
  verified: boolean;
  proverMode: 'LOCAL_PROOF_SERVER' | 'IN_APP_WASM';
  endpointUrl: string;
  proofHashHex: string;
  provenPayloadHex: string;
  reason?: string;
}

export interface MidnightTxIntentPayload {
  kind: 'MIDNIGHT_TX_INTENT';
  domain: 'MIDNIGHT';
  network: MidnightNetwork;
  txIntentHashHex: string;
  unshieldedOutputs: MidnightUnshieldedOutput[];
  shieldedTransfers: MidnightShieldedTransferSummary[];
  dustFee: string;
  zkProofVerified: boolean;
  proofHashHex: string;
  proverMode: 'LOCAL_PROOF_SERVER' | 'IN_APP_WASM';
  requiredRoles: Exclude<MidnightKeyRole, 'SHIELDED_VIEWING' | 'ENCRYPTION_PUBLIC'>[];
  createdAtIso: string;
}

export interface LocalZkProverAdapter {
  readonly mode: 'LOCAL_PROOF_SERVER' | 'IN_APP_WASM';
  readonly endpointUrl: string;
  healthCheck(): Promise<{ ok: boolean; version?: string; reason?: string }>;
  proveTransaction(input: MidnightUnsignedTxInput): Promise<MidnightProofResult>;
}

/**
 * Chốt chặn URL Proof Server của Midnight:
 * - Bắt buộc HTTPS khi dùng server ngoài để tránh lộ dữ liệu chứng minh ZK (witness/notes).
 * - Chỉ cho phép HTTP thuần với Local Proof Server trên chính thiết bị (localhost / 127.0.0.1).
 */
export function assertSafeProverEndpointUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`INVALID_PROVER_URL: URL Proof Server không hợp lệ (${rawUrl}).`);
  }

  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';

  if (parsed.protocol === 'https:') {
    return parsed.toString().replace(/\/+$/, '');
  }
  if (parsed.protocol === 'http:' && isLoopback) {
    return parsed.toString().replace(/\/+$/, '');
  }

  throw new Error(
    `INSECURE_PROVER_URL: Proof Server ngoài localhost bắt buộc dùng HTTPS (${parsed.origin}).`
  );
}

/**
 * Kiểm tra cấu trúc gói Viewing Key Watch-Only của Midnight (không bao giờ chấp nhận Spend Key).
 */
export function validateMidnightViewingBundle(bundle: MidnightViewingBundle): void {
  assertWatchOnlyPayloadHasNoSecrets(bundle, 'MIDNIGHT');

  if (bundle.kind !== 'MIDNIGHT_VIEWING_BUNDLE' || bundle.domain !== 'MIDNIGHT') {
    throw new Error('INVALID_MIDNIGHT_BUNDLE: Sai loại hoặc domain của Viewing Bundle.');
  }
  if (bundle.canHoldPrivateKeys !== false) {
    throw new Error('MIDNIGHT_POLICY_VIOLATION: Watch-Only Viewing Bundle phải có canHoldPrivateKeys=false.');
  }
  if (!Number.isInteger(bundle.accountIndex) || bundle.accountIndex < 0) {
    throw new Error('INVALID_MIDNIGHT_ACCOUNT_INDEX: Account index phải là số nguyên không âm.');
  }
  if (!isHexWithLength(bundle.coinPublicKeyHex, 32)) {
    throw new Error('INVALID_COIN_PUBLIC_KEY: coinPublicKeyHex phải dài đúng 32 bytes (64 hex).');
  }
  if (!isHexWithLength(bundle.encryptionPublicKeyHex, 32)) {
    throw new Error(
      'INVALID_ENCRYPTION_PUBLIC_KEY: encryptionPublicKeyHex phải dài đúng 32 bytes (64 hex).'
    );
  }
  if (!isHexWithLength(bundle.incomingViewingKeyHex)) {
    throw new Error('INVALID_INCOMING_VIEWING_KEY: incomingViewingKeyHex phải là chuỗi hex hợp lệ.');
  }
  if (!bundle.unshieldedAddress?.trim() || !bundle.dustAddress?.trim()) {
    throw new Error('INVALID_MIDNIGHT_ADDRESSES: Thiếu unshieldedAddress hoặc dustAddress.');
  }
}

export class HttpLocalMidnightProverAdapter implements LocalZkProverAdapter {
  readonly mode = 'LOCAL_PROOF_SERVER' as const;
  readonly endpointUrl: string;
  private readonly proveRunner?: (
    input: MidnightUnsignedTxInput,
    endpointUrl: string
  ) => Promise<MidnightProofResult>;

  constructor(options?: {
    endpointUrl?: string;
    proveRunner?: (
      input: MidnightUnsignedTxInput,
      endpointUrl: string
    ) => Promise<MidnightProofResult>;
  }) {
    this.endpointUrl = assertSafeProverEndpointUrl(
      options?.endpointUrl ?? 'http://127.0.0.1:6300'
    );
    this.proveRunner = options?.proveRunner;
  }

  async healthCheck(): Promise<{ ok: boolean; version?: string; reason?: string }> {
    try {
      const res = await fetch(`${this.endpointUrl}/health`, { method: 'GET' });
      if (!res.ok) {
        return { ok: false, reason: `HTTP ${res.status}` };
      }
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        reason: err instanceof Error ? err.message : 'PROOF_SERVER_UNREACHABLE',
      };
    }
  }

  async proveTransaction(input: MidnightUnsignedTxInput): Promise<MidnightProofResult> {
    if (this.proveRunner) {
      return this.proveRunner(input, this.endpointUrl);
    }
    throw new Error(
      'MIDNIGHT_ZK_PROVER_NOT_ATTACHED: Cần gắn Midnight Local Proof Server / Halo2 Prover thực tế trước khi chứng minh ZK.'
    );
  }
}

export interface MidnightLayerCapabilities {
  readonly domain: 'MIDNIGHT';
  readonly supportsZkShielded: true;
  readonly supportsDustFeeModel: true;
  readonly supportsCardanoStaking: false;
  readonly canHoldSpendingKeys: false;
}

/**
 * Lớp nghiệp vụ Midnight (Watch-Only Viewing Keys + Shielded/Unshielded/DUST + Local ZK Prover).
 * Tuyệt đối không dùng chung khóa hay dữ liệu giao dịch với CardanoLayer.
 */
export class MidnightWatchOnlyLayer {
  readonly capabilities: MidnightLayerCapabilities = {
    domain: 'MIDNIGHT',
    supportsZkShielded: true,
    supportsDustFeeModel: true,
    supportsCardanoStaking: false,
    canHoldSpendingKeys: false,
  };

  private readonly viewingBundle: MidnightViewingBundle;
  private readonly prover: LocalZkProverAdapter;

  constructor(options: {
    viewingBundle: MidnightViewingBundle;
    prover?: LocalZkProverAdapter;
  }) {
    validateMidnightViewingBundle(options.viewingBundle);
    this.viewingBundle = options.viewingBundle;
    this.prover = options.prover ?? new HttpLocalMidnightProverAdapter();
    assertSafeProverEndpointUrl(this.prover.endpointUrl);
  }

  getViewingBundle(): MidnightViewingBundle {
    return this.viewingBundle;
  }

  getNetwork(): MidnightNetwork {
    return this.viewingBundle.network;
  }

  getProverInfo(): {
    mode: 'LOCAL_PROOF_SERVER' | 'IN_APP_WASM';
    endpointUrl: string;
  } {
    return {
      mode: this.prover.mode,
      endpointUrl: this.prover.endpointUrl,
    };
  }

  /**
   * Chuẩn bị Midnight Tx Intent minh bạch sau khi chạy Local ZK Prover và kiểm tra đủ DUST.
   * Chặn ký mù: từ chối nếu có shielded transfer mà ZK proof chưa được xác thực.
   */
  async prepareTxForColdVerification(
    input: MidnightUnsignedTxInput,
    dustStatus: MidnightDustStatus
  ): Promise<MidnightTxIntentPayload> {
    assertWatchOnlyPayloadHasNoSecrets(input, 'MIDNIGHT');

    if (input.network !== this.viewingBundle.network) {
      throw new Error(
        `MIDNIGHT_NETWORK_MISMATCH: Giao dịch thuộc ${input.network}, ví đang cấu hình ${this.viewingBundle.network}.`
      );
    }

    if (!/^\d+$/.test(input.estimatedDustFee.trim())) {
      throw new Error('INVALID_DUST_FEE: Phí DUST phải là số nguyên không âm.');
    }
    if (!/^\d+$/.test(dustStatus.availableDust.trim())) {
      throw new Error('INVALID_DUST_BALANCE: Số dư DUST không hợp lệ.');
    }
    if (BigInt(dustStatus.availableDust) < BigInt(input.estimatedDustFee)) {
      throw new Error(
        `INSUFFICIENT_DUST: Thiếu DUST trả phí (${dustStatus.availableDust} < ${input.estimatedDustFee}).`
      );
    }

    for (const out of input.unshieldedOutputs) {
      if (!out.recipientAddress.trim()) {
        throw new Error('INVALID_MIDNIGHT_RECIPIENT: Thiếu địa chỉ nhận Unshielded.');
      }
      if (!/^\d+$/.test(out.amount.trim()) || BigInt(out.amount.trim()) <= 0n) {
        throw new Error(`INVALID_UNSHIELDED_AMOUNT: ${out.amount}`);
      }
    }

    for (const sh of input.shieldedTransfers) {
      if (!Number.isInteger(sh.outputNotesCount) || sh.outputNotesCount <= 0) {
        throw new Error('INVALID_SHIELDED_NOTES_COUNT');
      }
      if (
        !/^\d+$/.test(sh.authorizedTotalAmount.trim()) ||
        BigInt(sh.authorizedTotalAmount.trim()) <= 0n
      ) {
        throw new Error(`INVALID_SHIELDED_AMOUNT: ${sh.authorizedTotalAmount}`);
      }
    }

    const proof = await this.prover.proveTransaction(input);
    if (!proof.verified) {
      throw new Error(
        `MIDNIGHT_UNVERIFIED_ZK_PROOF: ${proof.reason ?? 'ZK Proof chưa hợp lệ — chặn ký mù.'}`
      );
    }
    if (!isHexWithLength(proof.proofHashHex, 32)) {
      throw new Error('INVALID_PROOF_HASH_HEX: proofHashHex phải là 32 bytes (64 hex).');
    }

    const requiredRoles: Exclude<
      MidnightKeyRole,
      'SHIELDED_VIEWING' | 'ENCRYPTION_PUBLIC'
    >[] = ['DUST'];
    if (input.shieldedTransfers.length > 0) {
      requiredRoles.push('SHIELDED_SPEND');
    }
    if (input.unshieldedOutputs.length > 0) {
      requiredRoles.push('UNSHIELDED');
    }

    return {
      kind: 'MIDNIGHT_TX_INTENT',
      domain: 'MIDNIGHT',
      network: input.network,
      txIntentHashHex: proof.proofHashHex.toLowerCase(),
      unshieldedOutputs: input.unshieldedOutputs,
      shieldedTransfers: input.shieldedTransfers,
      dustFee: input.estimatedDustFee.trim(),
      zkProofVerified: true,
      proofHashHex: proof.proofHashHex.toLowerCase(),
      proverMode: proof.proverMode,
      requiredRoles,
      createdAtIso: new Date().toISOString(),
    };
  }
}

// ============================================================================
// 3. MULTI-CHAIN DOMAIN COORDINATOR (Tách biệt cứng Cardano vs Midnight)
// ============================================================================

export class MultiChainLayerCoordinator {
  private readonly cardano: CardanoWatchOnlyLayer;
  private readonly midnight?: MidnightWatchOnlyLayer;

  constructor(options: {
    cardano: CardanoWatchOnlyLayer;
    midnight?: MidnightWatchOnlyLayer;
  }) {
    this.cardano = options.cardano;
    this.midnight = options.midnight;
  }

  getCardanoLayer(): CardanoWatchOnlyLayer {
    return this.cardano;
  }

  getMidnightLayer(): MidnightWatchOnlyLayer {
    if (!this.midnight) {
      throw new Error('MIDNIGHT_LAYER_NOT_CONFIGURED: Chưa gắn MidnightWatchOnlyLayer.');
    }
    return this.midnight;
  }

  assertWatchOnlyIntegrity(): {
    cardanoWatchOnly: true;
    midnightWatchOnly: boolean;
    isolatedDomains: true;
  } {
    assertWatchOnlyPayloadHasNoSecrets(
      this.cardano.keyAgent.getExtendedAccountPublicKey(),
      'CARDANO'
    );
    if (this.midnight) {
      validateMidnightViewingBundle(this.midnight.getViewingBundle());
    }
    return {
      cardanoWatchOnly: true,
      midnightWatchOnly: Boolean(this.midnight),
      isolatedDomains: true,
    };
  }

  async dispatchCardanoSign(
    rawTxPayload: RawTxQrPayload,
    requiredWitnessPaths?: KeyDerivationPath[]
  ): Promise<SignedTxQrPayload> {
    return this.cardano.authorizeAirgappedTx(rawTxPayload, requiredWitnessPaths);
  }

  async dispatchMidnightPrepare(
    input: MidnightUnsignedTxInput,
    dustStatus: MidnightDustStatus
  ): Promise<MidnightTxIntentPayload> {
    if ('rawTxHex' in (input as unknown as Record<string, unknown>)) {
      throw new Error(
        'CROSS_DOMAIN_REJECTED: Không được đẩy Cardano Raw Tx vào MidnightLayer.'
      );
    }
    return this.getMidnightLayer().prepareTxForColdVerification(input, dustStatus);
  }
}
