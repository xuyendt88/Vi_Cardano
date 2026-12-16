export type CardanoNetwork = 'mainnet' | 'testnet';

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) {
        chk ^= GENERATOR[i];
      }
    }
  }
  return chk;
}

function hrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) >>> 5);
  }
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) & 31);
  }
  return ret;
}

function convertBits(
  data: number[],
  fromBits: number,
  toBits: number,
  pad: boolean
): number[] | null {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) {
      ret.push((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    return null;
  }
  return ret;
}

export function decodeBech32(
  input: string
): { hrp: string; bytes: Uint8Array } | null {
  const trimmed = input.trim();
  if (!trimmed || trimmed.length < 8 || trimmed.length > 256) return null;

  const hasLower = /[a-z]/.test(trimmed);
  const hasUpper = /[A-Z]/.test(trimmed);
  if (hasLower && hasUpper) return null;

  const lower = trimmed.toLowerCase();
  const sep = lower.lastIndexOf('1');
  if (sep < 1 || sep + 7 > lower.length) return null;

  const hrp = lower.slice(0, sep);
  const dataPart = lower.slice(sep + 1);
  const words: number[] = [];

  for (let i = 0; i < dataPart.length; i++) {
    const idx = CHARSET.indexOf(dataPart[i]);
    if (idx === -1) return null;
    words.push(idx);
  }

  if (polymod([...hrpExpand(hrp), ...words]) !== 1) {
    return null;
  }

  const payloadWords = words.slice(0, -6);
  const decoded = convertBits(payloadWords, 5, 8, false);
  if (!decoded) return null;

  return { hrp, bytes: new Uint8Array(decoded) };
}

export function encodeBech32(hrp: string, bytes: Uint8Array): string {
  const words = convertBits(Array.from(bytes), 8, 5, true);
  if (!words) {
    throw new Error('BECH32_ENCODE_FAILED');
  }
  const combined = [...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const mod = polymod(combined) ^ 1;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) {
    checksum.push((mod >>> (5 * (5 - i))) & 31);
  }
  return `${hrp}1${[...words, ...checksum].map((w) => CHARSET[w]).join('')}`;
}

export interface WatchAddressInspection {
  valid: boolean;
  network?: CardanoNetwork;
  kind?: 'BASE' | 'ENTERPRISE' | 'REWARD' | 'OTHER';
  derivedStakeAddress?: string;
  stakeKeyHashHex?: string;
  reason?: string;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Kiểm tra địa chỉ Cardano Bech32 thuần JS (phù hợp MV3 không WASM) và tự trích xuất Stake Address nếu là BaseAddress.
 */
export function inspectCardanoAddressBech32(
  address: string,
  expectedNetwork?: CardanoNetwork
): WatchAddressInspection {
  const trimmed = address.trim();
  if (!trimmed) {
    return { valid: false, reason: 'Địa chỉ đang trống.' };
  }

  const decoded = decodeBech32(trimmed);
  if (!decoded || decoded.bytes.length < 2) {
    return { valid: false, reason: 'Sai định dạng hoặc checksum Bech32 của Cardano.' };
  }

  const { hrp, bytes } = decoded;
  const header = bytes[0];
  const addrType = (header >>> 4) & 0x0f;
  const netTag = header & 0x0f;

  if (netTag !== 0 && netTag !== 1) {
    return { valid: false, reason: 'Network tag trong địa chỉ không hợp lệ.' };
  }

  const network: CardanoNetwork = netTag === 1 ? 'mainnet' : 'testnet';
  if (expectedNetwork && network !== expectedNetwork) {
    return {
      valid: false,
      network,
      reason: `Địa chỉ thuộc ${network}, không khớp mạng đang chọn (${expectedNetwork}).`,
    };
  }

  // Reward / Stake address (type 14 = keyhash, type 15 = scripthash), 29 bytes
  if ((addrType === 14 || addrType === 15) && bytes.length === 29) {
    const expectedHrp = network === 'mainnet' ? 'stake' : 'stake_test';
    if (hrp !== expectedHrp) {
      return { valid: false, reason: `Stake address phải bắt đầu bằng ${expectedHrp}1...` };
    }
    return {
      valid: true,
      network,
      kind: 'REWARD',
      derivedStakeAddress: trimmed.toLowerCase(),
      stakeKeyHashHex: addrType === 14 ? bytesToHex(bytes.slice(1, 29)) : undefined,
    };
  }

  // Base address (type 0..3), 57 bytes: 1 byte header + 28 bytes payment + 28 bytes stake
  if (addrType <= 3 && bytes.length === 57) {
    const expectedHrp = network === 'mainnet' ? 'addr' : 'addr_test';
    if (hrp !== expectedHrp) {
      return { valid: false, reason: `Base address phải bắt đầu bằng ${expectedHrp}1...` };
    }
    const stakeIsScript = (addrType & 0x02) !== 0;
    const rewardHeader = ((stakeIsScript ? 15 : 14) << 4) | netTag;
    const rewardBytes = new Uint8Array(29);
    rewardBytes[0] = rewardHeader;
    rewardBytes.set(bytes.slice(29, 57), 1);

    const stakeHrp = network === 'mainnet' ? 'stake' : 'stake_test';
    return {
      valid: true,
      network,
      kind: 'BASE',
      derivedStakeAddress: encodeBech32(stakeHrp, rewardBytes),
      stakeKeyHashHex: stakeIsScript ? undefined : bytesToHex(bytes.slice(29, 57)),
    };
  }

  // Enterprise address (type 6..7), 29 bytes
  if ((addrType === 6 || addrType === 7) && bytes.length === 29) {
    const expectedHrp = network === 'mainnet' ? 'addr' : 'addr_test';
    if (hrp !== expectedHrp) {
      return { valid: false, reason: `Enterprise address phải bắt đầu bằng ${expectedHrp}1...` };
    }
    return { valid: true, network, kind: 'ENTERPRISE' };
  }

  return { valid: true, network, kind: 'OTHER' };
}
