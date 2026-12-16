export const MULTIPART_QR_PREFIX = 'VICARDANO_QR_V1';
export const DEFAULT_SINGLE_QR_THRESHOLD = 1400;
export const DEFAULT_MULTIPART_CHUNK_SIZE = 900;
export const MAX_MULTIPART_FRAMES = 64;

export interface ParsedMultiPartFrame {
  msgId: string;
  partNumber: number;
  totalParts: number;
  checksumHex: string;
  chunk: string;
}

export interface MultiPartAssembleResult {
  status: 'INCOMPLETE' | 'COMPLETE' | 'ERROR';
  msgId?: string;
  receivedCount?: number;
  totalParts?: number;
  completePayload?: string;
  error?: string;
}

function computeCrc32Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i];
    for (let bit = 0; bit < 8; bit++) {
      const mask = -(crc & 1);
      crc = (crc >>> 1) ^ (0xedb88320 & mask);
    }
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0');
}

function computeMsgIdHex(input: string): string {
  let hash = 0x811c9dc5;
  const bytes = new TextEncoder().encode(input);
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i];
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

export function isMultiPartQrFrame(rawText: string): boolean {
  return rawText.trim().startsWith(`${MULTIPART_QR_PREFIX}|`);
}

export function parseMultiPartQrFrame(rawText: string): ParsedMultiPartFrame | null {
  const trimmed = rawText.trim();
  if (!isMultiPartQrFrame(trimmed)) return null;

  const parts = trimmed.split('|');
  if (parts.length < 5) return null;

  const [prefix, msgId, indexTotal, checksumHex, ...chunkParts] = parts;
  if (prefix !== MULTIPART_QR_PREFIX) return null;
  if (!/^[0-9a-f]{8}$/i.test(msgId)) return null;
  if (!/^[0-9a-f]{8}$/i.test(checksumHex)) return null;

  const slashIdx = indexTotal.indexOf('/');
  if (slashIdx <= 0) return null;

  const partNumber = Number(indexTotal.slice(0, slashIdx));
  const totalParts = Number(indexTotal.slice(slashIdx + 1));

  if (
    !Number.isInteger(partNumber) ||
    !Number.isInteger(totalParts) ||
    totalParts < 2 ||
    totalParts > MAX_MULTIPART_FRAMES ||
    partNumber < 1 ||
    partNumber > totalParts
  ) {
    return null;
  }

  const chunk = chunkParts.join('|');
  if (!chunk) return null;

  return {
    msgId: msgId.toLowerCase(),
    partNumber,
    totalParts,
    checksumHex: checksumHex.toLowerCase(),
    chunk,
  };
}

/**
 * Chia payload lớn thành các khung Animated QR; giữ nguyên JSON đơn nếu <= threshold.
 */
export function splitQrPayloadIntoFrames(
  payload: string,
  options?: {
    singleQrThreshold?: number;
    chunkSize?: number;
  }
): string[] {
  const trimmed = payload.trim();
  if (!trimmed) return [];

  const threshold = options?.singleQrThreshold ?? DEFAULT_SINGLE_QR_THRESHOLD;
  const chunkSize = options?.chunkSize ?? DEFAULT_MULTIPART_CHUNK_SIZE;

  if (trimmed.length <= threshold) {
    return [trimmed];
  }

  const totalParts = Math.ceil(trimmed.length / chunkSize);
  if (totalParts <= 1) {
    return [trimmed];
  }
  if (totalParts > MAX_MULTIPART_FRAMES) {
    throw new Error(
      `QR_TOO_LARGE: Payload cần ${totalParts} khung (tối đa ${MAX_MULTIPART_FRAMES}).`
    );
  }

  const msgId = computeMsgIdHex(trimmed);
  const checksumHex = computeCrc32Hex(trimmed);
  const frames: string[] = [];

  for (let i = 0; i < totalParts; i++) {
    const chunk = trimmed.slice(i * chunkSize, (i + 1) * chunkSize);
    frames.push(
      `${MULTIPART_QR_PREFIX}|${msgId}|${i + 1}/${totalParts}|${checksumHex}|${chunk}`
    );
  }

  return frames;
}

/**
 * Bộ ghép khung Animated QR (hỗ trợ quét không theo thứ tự và kiểm tra CRC32 toàn vẹn).
 */
export class MultiPartQrAssembler {
  private currentMsgId: string | null = null;
  private totalParts = 0;
  private checksumHex = '';
  private chunks = new Map<number, string>();

  reset(): void {
    this.currentMsgId = null;
    this.totalParts = 0;
    this.checksumHex = '';
    this.chunks.clear();
  }

  addFrame(rawText: string): MultiPartAssembleResult {
    const parsed = parseMultiPartQrFrame(rawText);
    if (!parsed) {
      return {
        status: 'ERROR',
        error: 'Khung Animated QR không đúng định dạng hợp lệ.',
      };
    }

    if (
      this.currentMsgId !== null &&
      (this.currentMsgId !== parsed.msgId ||
        this.totalParts !== parsed.totalParts ||
        this.checksumHex !== parsed.checksumHex)
    ) {
      // Khung thuộc mã QR mới khác hẳn -> reset phiên cũ và bắt đầu phiên mới
      this.reset();
    }

    if (this.currentMsgId === null) {
      this.currentMsgId = parsed.msgId;
      this.totalParts = parsed.totalParts;
      this.checksumHex = parsed.checksumHex;
    }

    this.chunks.set(parsed.partNumber, parsed.chunk);

    if (this.chunks.size < this.totalParts) {
      return {
        status: 'INCOMPLETE',
        msgId: this.currentMsgId,
        receivedCount: this.chunks.size,
        totalParts: this.totalParts,
      };
    }

    const assembledParts: string[] = [];
    for (let i = 1; i <= this.totalParts; i++) {
      const part = this.chunks.get(i);
      if (part === undefined) {
        return {
          status: 'INCOMPLETE',
          msgId: this.currentMsgId,
          receivedCount: this.chunks.size,
          totalParts: this.totalParts,
        };
      }
      assembledParts.push(part);
    }

    const completePayload = assembledParts.join('');
    const actualCrc = computeCrc32Hex(completePayload);
    if (actualCrc !== this.checksumHex) {
      this.reset();
      return {
        status: 'ERROR',
        error: 'Checksum toàn vẹn của Animated QR không khớp — hãy quét lại từ đầu.',
      };
    }

    const msgId = this.currentMsgId;
    const totalParts = this.totalParts;
    this.reset();

    return {
      status: 'COMPLETE',
      msgId,
      receivedCount: totalParts,
      totalParts,
      completePayload,
    };
  }
}
