// ISO/IEC 18004 Error Correction Level L (Versions 1..28):
// [totalDataCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, remainderBits]
const LEVEL_L_SPECS: Array<
  [number, number, number, number, number, number, number]
> = [
  [19, 7, 1, 19, 0, 0, 0], // v1
  [34, 10, 1, 34, 0, 0, 7], // v2
  [55, 15, 1, 55, 0, 0, 7], // v3
  [80, 20, 1, 80, 0, 0, 7], // v4
  [108, 26, 1, 108, 0, 0, 7], // v5
  [136, 18, 2, 68, 0, 0, 7], // v6
  [156, 20, 2, 78, 0, 0, 0], // v7
  [194, 24, 2, 97, 0, 0, 0], // v8
  [232, 30, 2, 116, 0, 0, 0], // v9
  [274, 18, 2, 68, 2, 69, 0], // v10
  [324, 20, 4, 81, 0, 0, 0], // v11
  [370, 24, 2, 92, 2, 93, 0], // v12
  [428, 26, 4, 107, 0, 0, 0], // v13
  [461, 30, 3, 115, 1, 116, 3], // v14
  [523, 22, 5, 87, 1, 88, 3], // v15
  [589, 24, 5, 98, 1, 99, 3], // v16
  [647, 28, 1, 107, 5, 108, 3], // v17
  [721, 30, 5, 120, 1, 121, 3], // v18
  [795, 28, 3, 113, 4, 114, 3], // v19
  [861, 28, 3, 107, 5, 108, 3], // v20
  [932, 28, 4, 116, 4, 117, 4], // v21
  [1006, 28, 2, 111, 7, 112, 4], // v22
  [1094, 30, 4, 121, 5, 122, 4], // v23
  [1174, 30, 6, 117, 4, 118, 4], // v24
  [1276, 26, 8, 106, 4, 107, 4], // v25
  [1370, 28, 10, 114, 2, 115, 4], // v26
  [1468, 30, 8, 122, 4, 123, 4], // v27
  [1531, 30, 3, 117, 10, 118, 3], // v28
];

const ALIGNMENT_COORDS: number[][] = [
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
  [6, 28, 50, 72, 94],
  [6, 26, 50, 74, 98],
  [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106],
  [6, 32, 58, 84, 110],
  [6, 30, 58, 86, 114],
  [6, 34, 62, 90, 118],
  [6, 26, 50, 74, 98, 122],
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Uint8Array(data.length + ecLen);
  res.set(data);
  for (let i = 0; i < data.length; i++) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j++) {
        res[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return res.slice(data.length);
}

function pickVersionForBytes(byteLen: number): number {
  for (let v = 1; v <= LEVEL_L_SPECS.length; v++) {
    const [totalData] = LEVEL_L_SPECS[v - 1];
    const headerBits = 4 + (v <= 9 ? 8 : 16);
    const neededBits = headerBits + byteLen * 8;
    if (neededBits <= totalData * 8) {
      return v;
    }
  }
  throw new Error(`QR_PAYLOAD_TOO_LARGE: ${byteLen} bytes vượt quá Version 28-L.`);
}

function buildCodewords(bytes: Uint8Array, version: number): Uint8Array {
  const [totalData, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] =
    LEVEL_L_SPECS[version - 1];
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) {
    pushBits(b, 8);
  }

  const maxBits = totalData * 8;
  const terminatorLen = Math.min(4, maxBits - bits.length);
  for (let i = 0; i < terminatorLen; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataWords = new Uint8Array(totalData);
  for (let i = 0; i < bits.length / 8; i++) {
    let byteVal = 0;
    for (let b = 0; b < 8; b++) {
      byteVal = (byteVal << 1) | bits[i * 8 + b];
    }
    dataWords[i] = byteVal;
  }
  let padToggle = 0;
  for (let i = bits.length / 8; i < totalData; i++) {
    dataWords[i] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }

  const blocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < g1Blocks; i++) {
    const blk = dataWords.slice(offset, offset + g1Data);
    offset += g1Data;
    blocks.push(blk);
    ecBlocks.push(rsRemainder(blk, ecPerBlock));
  }
  for (let i = 0; i < g2Blocks; i++) {
    const blk = dataWords.slice(offset, offset + g2Data);
    offset += g2Data;
    blocks.push(blk);
    ecBlocks.push(rsRemainder(blk, ecPerBlock));
  }

  const out: number[] = [];
  const maxDataLen = Math.max(g1Data, g2Data);
  for (let col = 0; col < maxDataLen; col++) {
    for (const blk of blocks) {
      if (col < blk.length) out.push(blk[col]);
    }
  }
  for (let col = 0; col < ecPerBlock; col++) {
    for (const ec of ecBlocks) {
      out.push(ec[col]);
    }
  }
  return new Uint8Array(out);
}

function getBchFormatInfo(mask: number): number {
  const data = (0b01 << 3) | mask;
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if (rem & (1 << (i + 10))) {
      rem ^= 0x537 << i;
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function getBchVersionInfo(version: number): number {
  let rem = version << 12;
  for (let i = 5; i >= 0; i--) {
    if (rem & (1 << (i + 12))) {
      rem ^= 0x1f25 << i;
    }
  }
  return (version << 12) | rem;
}

function placeFinder(
  modules: Int8Array[],
  isFunc: boolean[][],
  topR: number,
  leftC: number
) {
  const size = modules.length;
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      const r = topR + dr;
      const c = leftC + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const isDark =
        dr >= 0 &&
        dr <= 6 &&
        dc >= 0 &&
        dc <= 6 &&
        (dr === 0 ||
          dr === 6 ||
          dc === 0 ||
          dc === 6 ||
          (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      modules[r][c] = isDark ? 1 : 0;
      isFunc[r][c] = true;
    }
  }
}

function placeAlignment(
  modules: Int8Array[],
  isFunc: boolean[][],
  centerR: number,
  centerC: number
) {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const r = centerR + dr;
      const c = centerC + dc;
      const isDark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
      modules[r][c] = isDark ? 1 : 0;
      isFunc[r][c] = true;
    }
  }
}

function penaltyScore(mat: Int8Array[]): number {
  const n = mat.length;
  let score = 0;

  for (let r = 0; r < n; r++) {
    let runColor = mat[r][0];
    let runLen = 1;
    for (let c = 1; c < n; c++) {
      if (mat[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = mat[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < n; c++) {
    let runColor = mat[0][c];
    let runLen = 1;
    for (let r = 1; r < n; r++) {
      if (mat[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = mat[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }

  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = mat[r][c];
      if (mat[r][c + 1] === v && mat[r + 1][c] === v && mat[r + 1][c + 1] === v) {
        score += 3;
      }
    }
  }

  let darkCount = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (mat[r][c] === 1) darkCount++;
    }
  }
  const pct = (darkCount * 100) / (n * n);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

export function encodeQrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  const version = pickVersionForBytes(bytes.length);
  const size = version * 4 + 17;
  const codewords = buildCodewords(bytes, version);

  const modules = Array.from({ length: size }, () => new Int8Array(size));
  const isFunc = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));

  placeFinder(modules, isFunc, 0, 0);
  placeFinder(modules, isFunc, 0, size - 7);
  placeFinder(modules, isFunc, size - 7, 0);

  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0 ? 1 : 0;
    modules[6][i] = dark;
    isFunc[6][i] = true;
    modules[i][6] = dark;
    isFunc[i][6] = true;
  }

  const coords = ALIGNMENT_COORDS[version - 1];
  for (const r of coords) {
    for (const c of coords) {
      if (
        (r <= 8 && c <= 8) ||
        (r <= 8 && c >= size - 9) ||
        (r >= size - 9 && c <= 8)
      ) {
        continue;
      }
      placeAlignment(modules, isFunc, r, c);
    }
  }

  modules[size - 8][8] = 1;
  isFunc[size - 8][8] = true;

  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      isFunc[8][i] = true;
      isFunc[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i++) {
    isFunc[8][size - 1 - i] = true;
    if (i < 7) isFunc[size - 1 - i][8] = true;
  }

  if (version >= 7) {
    const vBits = getBchVersionInfo(version);
    for (let i = 0; i < 18; i++) {
      const bit = (vBits >>> i) & 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      modules[r][c] = bit;
      isFunc[r][c] = true;
      modules[c][r] = bit;
      isFunc[c][r] = true;
    }
  }

  const totalDataBits = codewords.length * 8;
  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = right - dc;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalDataBits) {
          const byteVal = codewords[bitIdx >>> 3];
          bit = (byteVal >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        modules[r][c] = bit;
      }
    }
    upward = !upward;
  }

  let bestScore = Infinity;
  let bestMat: Int8Array[] = modules;

  const maskFn = (mask: number, r: number, c: number): boolean => {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    }
  };

  for (let mask = 0; mask < 8; mask++) {
    const cand = modules.map((row) => new Int8Array(row));
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r][c] && maskFn(mask, r, c)) {
          cand[r][c] ^= 1;
        }
      }
    }

    const fmt = getBchFormatInfo(mask);
    for (let i = 0; i < 15; i++) {
      const bit = (fmt >>> i) & 1;

      // Bản sao 1 (quanh góc trên-trái): bit 0 ở (0, 8) -> bit 14 ở (8, 0)
      if (i < 6) cand[i][8] = bit;
      else if (i === 6) cand[7][8] = bit;
      else if (i === 7) cand[8][8] = bit;
      else if (i === 8) cand[8][7] = bit;
      else cand[8][14 - i] = bit;

      // Bản sao 2 (góc trên-phải & góc dưới-trái): bit 0 ở (8, size-1) -> bit 14 ở (size-1, 8)
      if (i < 8) cand[8][size - 1 - i] = bit;
      else cand[size - 15 + i][8] = bit;
    }

    const sc = penaltyScore(cand);
    if (sc < bestScore) {
      bestScore = sc;
      bestMat = cand;
    }
  }

  return bestMat.map((row) => Array.from(row, (v) => v === 1));
}
