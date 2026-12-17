import { sha256 } from '@noble/hashes/sha2.js';

export interface AddressVisualFingerprint {
  cleanAddress: string;
  tag4: string;
  badgeBg: string;
  badgeBorder: string;
  badgeText: string;
  isLong: boolean;
  head: string;
  beforeMid: string;
  mid: string;
  afterMid: string;
  tail: string;
}

export interface AddressPoisoningCheckResult {
  isSuspiciousLookalike: boolean;
  matchedAddress?: string;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Tạo dấu vân tay trực quan (3 cụm đầu/giữa/cuối + mã checksum 4 ký tự #TAG4 + màu duy nhất)
 * nhằm chặn tấn công Address Poisoning 2026 giả mạo trùng cả 6-8 ký tự đầu & cuối.
 */
export function computeAddressVisualFingerprint(address: string): AddressVisualFingerprint {
  const clean = address.trim();
  const digest = sha256(new TextEncoder().encode(clean));
  const hex = bytesToHex(digest);
  const tag4 = hex.slice(0, 4).toUpperCase();
  const hue = ((digest[2] << 8) | digest[3]) % 360;

  const badgeBg = `hsl(${hue}, 45%, 20%)`;
  const badgeBorder = `hsl(${hue}, 70%, 55%)`;
  const badgeText = `hsl(${hue}, 90%, 84%)`;

  if (clean.length <= 24) {
    return {
      cleanAddress: clean,
      tag4,
      badgeBg,
      badgeBorder,
      badgeText,
      isLong: false,
      head: clean,
      beforeMid: '',
      mid: '',
      afterMid: '',
      tail: '',
    };
  }

  const head = clean.slice(0, 6);
  const tail = clean.slice(-6);
  const body = clean.slice(6, -6);
  const midLen = Math.min(6, Math.max(0, body.length));
  const midStart = Math.max(0, Math.floor((body.length - midLen) / 2));

  return {
    cleanAddress: clean,
    tag4,
    badgeBg,
    badgeBorder,
    badgeText,
    isLong: true,
    head,
    beforeMid: body.slice(0, midStart),
    mid: body.slice(midStart, midStart + midLen),
    afterMid: body.slice(midStart + midLen),
    tail,
  };
}

function extractBech32PrefixAndPayload(addr: string): { prefix: string; payload: string } {
  const clean = addr.trim().toLowerCase();
  const idx = clean.indexOf('1');
  if (idx <= 0) {
    return { prefix: '', payload: clean };
  }
  return {
    prefix: clean.slice(0, idx + 1),
    payload: clean.slice(idx + 1),
  };
}

/**
 * Phát hiện địa chỉ giả mạo (Address Poisoning / Lookalike):
 * Địa chỉ khác hoàn toàn địa chỉ quen thuộc nhưng trùng >= 5 ký tự đầu payload VÀ >= 5 ký tự cuối.
 */
export function detectAddressPoisoningLookalike(
  candidateAddress: string,
  knownAddresses: string[]
): AddressPoisoningCheckResult {
  const cleanCandidate = candidateAddress.trim();
  if (cleanCandidate.length < 24) {
    return { isSuspiciousLookalike: false };
  }

  const candLower = cleanCandidate.toLowerCase();
  const candParts = extractBech32PrefixAndPayload(candLower);
  if (candParts.payload.length < 16) {
    return { isSuspiciousLookalike: false };
  }

  for (const known of knownAddresses) {
    const cleanKnown = known.trim();
    if (!cleanKnown) continue;
    const knownLower = cleanKnown.toLowerCase();
    if (knownLower === candLower) {
      return { isSuspiciousLookalike: false };
    }

    const knownParts = extractBech32PrefixAndPayload(knownLower);
    if (candParts.prefix !== knownParts.prefix || knownParts.payload.length < 16) {
      continue;
    }

    const sameHead = candParts.payload.slice(0, 5) === knownParts.payload.slice(0, 5);
    const sameTail = candParts.payload.slice(-5) === knownParts.payload.slice(-5);
    if (sameHead && sameTail) {
      return {
        isSuspiciousLookalike: true,
        matchedAddress: cleanKnown,
      };
    }
  }

  return { isSuspiciousLookalike: false };
}
