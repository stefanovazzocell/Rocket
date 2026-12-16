/**
 * Pure-TypeScript RFC 9106 Argon2id fallback (zero dependencies).
 * Uses 32-bit (lo, hi) pairs for 64-bit Blake2b and Argon2 G-function arithmetic.
 */

export interface Argon2idParams {
  password: Uint8Array;
  salt: Uint8Array;
  /** Memory size in KiB (e.g. 65536 for 64 MiB). */
  m: number;
  /** Iterations / passes (e.g. 3). */
  t: number;
  /** Parallelism / lanes (e.g. 1). */
  p: number;
  /** Output key length in bytes (e.g. 32). */
  keyLen: number;
}

const ARGON2_VERSION = 0x13;
const ARGON2_TYPE_ID = 2;
const BLOCK_UINT32 = 256; // 1024 bytes = 256 uint32s

// Blake2b IV (32-bit lo, hi pairs)
const B2B_IV = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85,
  0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
  0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c,
  0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);

const B2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function b2bG(v: Uint32Array, a: number, b: number, c: number, d: number, xLo: number, xHi: number, yLo: number, yHi: number): void {
  const ai = a * 2, bi = b * 2, ci = c * 2, di = d * 2;

  // a = a + b + x
  let lo = (v[ai]! + v[bi]!) >>> 0;
  let hi = (v[ai + 1]! + v[bi + 1]! + (lo < v[ai]! ? 1 : 0)) >>> 0;
  lo = (lo + xLo) >>> 0;
  hi = (hi + xHi + (lo < xLo ? 1 : 0)) >>> 0;
  v[ai] = lo;
  v[ai + 1] = hi;

  // d = rotr64(d ^ a, 32) -> swap lo/hi
  let tLo = (v[di]! ^ lo) >>> 0;
  let tHi = (v[di + 1]! ^ hi) >>> 0;
  v[di] = tHi;
  v[di + 1] = tLo;

  // c = c + d
  lo = (v[ci]! + v[di]!) >>> 0;
  hi = (v[ci + 1]! + v[di + 1]! + (lo < v[ci]! ? 1 : 0)) >>> 0;
  v[ci] = lo;
  v[ci + 1] = hi;

  // b = rotr64(b ^ c, 24)
  tLo = (v[bi]! ^ lo) >>> 0;
  tHi = (v[bi + 1]! ^ hi) >>> 0;
  v[bi] = ((tLo >>> 24) | (tHi << 8)) >>> 0;
  v[bi + 1] = ((tHi >>> 24) | (tLo << 8)) >>> 0;

  // a = a + b + y
  lo = (v[ai]! + v[bi]!) >>> 0;
  hi = (v[ai + 1]! + v[bi + 1]! + (lo < v[ai]! ? 1 : 0)) >>> 0;
  lo = (lo + yLo) >>> 0;
  hi = (hi + yHi + (lo < yLo ? 1 : 0)) >>> 0;
  v[ai] = lo;
  v[ai + 1] = hi;

  // d = rotr64(d ^ a, 16)
  tLo = (v[di]! ^ lo) >>> 0;
  tHi = (v[di + 1]! ^ hi) >>> 0;
  v[di] = ((tLo >>> 16) | (tHi << 16)) >>> 0;
  v[di + 1] = ((tHi >>> 16) | (tLo << 16)) >>> 0;

  // c = c + d
  lo = (v[ci]! + v[di]!) >>> 0;
  hi = (v[ci + 1]! + v[di + 1]! + (lo < v[ci]! ? 1 : 0)) >>> 0;
  v[ci] = lo;
  v[ci + 1] = hi;

  // b = rotr64(b ^ c, 63) == rotl64(..., 1)
  tLo = (v[bi]! ^ lo) >>> 0;
  tHi = (v[bi + 1]! ^ hi) >>> 0;
  v[bi] = ((tLo << 1) | (tHi >>> 31)) >>> 0;
  v[bi + 1] = ((tHi << 1) | (tLo >>> 31)) >>> 0;
}

function blake2b(input: Uint8Array, outLen: number): Uint8Array<ArrayBuffer> {
  const h = new Uint32Array(B2B_IV);
  h[0] = (h[0]! ^ (0x01010000 | outLen)) >>> 0;

  const blockCount = Math.max(1, Math.ceil(input.byteLength / 128));
  const v = new Uint32Array(32);
  const m = new Uint32Array(32);
  const blockBytes = new Uint8Array(128);

  for (let b = 0; b < blockCount; b++) {
    const start = b * 128;
    const end = Math.min(start + 128, input.byteLength);
    const isLast = b === blockCount - 1;
    const tLo = end >>> 0;
    const tHi = Math.floor(end / 0x100000000) >>> 0;

    blockBytes.fill(0);
    blockBytes.set(input.subarray(start, end), 0);
    const view = new DataView(blockBytes.buffer);
    for (let i = 0; i < 32; i++) {
      m[i] = view.getUint32(i * 4, true);
    }

    v.set(h, 0);
    v.set(B2B_IV, 16);
    v[24] = (v[24]! ^ tLo) >>> 0;
    v[25] = (v[25]! ^ tHi) >>> 0;
    if (isLast) {
      v[28] = (~v[28]!) >>> 0;
      v[29] = (~v[29]!) >>> 0;
    }

    for (let r = 0; r < 12; r++) {
      const s = B2B_SIGMA[r]!;
      b2bG(v, 0, 4, 8, 12, m[s[0]! * 2]!, m[s[0]! * 2 + 1]!, m[s[1]! * 2]!, m[s[1]! * 2 + 1]!);
      b2bG(v, 1, 5, 9, 13, m[s[2]! * 2]!, m[s[2]! * 2 + 1]!, m[s[3]! * 2]!, m[s[3]! * 2 + 1]!);
      b2bG(v, 2, 6, 10, 14, m[s[4]! * 2]!, m[s[4]! * 2 + 1]!, m[s[5]! * 2]!, m[s[5]! * 2 + 1]!);
      b2bG(v, 3, 7, 11, 15, m[s[6]! * 2]!, m[s[6]! * 2 + 1]!, m[s[7]! * 2]!, m[s[7]! * 2 + 1]!);
      b2bG(v, 0, 5, 10, 15, m[s[8]! * 2]!, m[s[8]! * 2 + 1]!, m[s[9]! * 2]!, m[s[9]! * 2 + 1]!);
      b2bG(v, 1, 6, 11, 12, m[s[10]! * 2]!, m[s[10]! * 2 + 1]!, m[s[11]! * 2]!, m[s[11]! * 2 + 1]!);
      b2bG(v, 2, 7, 8, 13, m[s[12]! * 2]!, m[s[12]! * 2 + 1]!, m[s[13]! * 2]!, m[s[13]! * 2 + 1]!);
      b2bG(v, 3, 4, 9, 14, m[s[14]! * 2]!, m[s[14]! * 2 + 1]!, m[s[15]! * 2]!, m[s[15]! * 2 + 1]!);
    }

    for (let i = 0; i < 16; i++) {
      h[i] = (h[i]! ^ v[i]! ^ v[i + 16]!) >>> 0;
    }
  }

  const out = new Uint8Array(outLen);
  const hBytes = new Uint8Array(h.buffer);
  out.set(hBytes.subarray(0, outLen));
  return out;
}

/** RFC 9106 variable-length Blake2b hash H'(X, tau). */
function blake2bLong(input: Uint8Array, outLen: number): Uint8Array<ArrayBuffer> {
  const prefixed = new Uint8Array(4 + input.byteLength);
  new DataView(prefixed.buffer).setUint32(0, outLen, true);
  prefixed.set(input, 4);

  if (outLen <= 64) {
    return blake2b(prefixed, outLen);
  }

  const out = new Uint8Array(outLen);
  let v = blake2b(prefixed, 64);
  out.set(v.subarray(0, 32), 0);
  let offset = 32;

  while (outLen - offset > 64) {
    v = blake2b(v, 64);
    out.set(v.subarray(0, 32), offset);
    offset += 32;
  }

  const tail = blake2b(v, outLen - offset);
  out.set(tail, offset);
  return out;
}

/** Argon2 fBlaMka + rotation step on 64-bit elements stored as (lo, hi) uint32 pairs. */
function fBlaMka(buf: Uint32Array, a: number, b: number): void {
  const ai = a * 2;
  const bi = b * 2;
  const xLo = buf[ai]!;
  const xHi = buf[ai + 1]!;
  const yLo = buf[bi]!;
  const yHi = buf[bi + 1]!;

  // 2 * uint32(x) * uint32(y) using 16-bit split for exact 64-bit result
  const x0 = xLo & 0xffff;
  const x1 = xLo >>> 16;
  const y0 = yLo & 0xffff;
  const y1 = yLo >>> 16;

  const p00 = x0 * y0;
  const p01 = x0 * y1;
  const p10 = x1 * y0;
  const p11 = x1 * y1;

  const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  const mulLo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
  const mulHi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;

  // 2 * mul
  const m2Hi = ((mulHi << 1) | (mulLo >>> 31)) >>> 0;
  const m2Lo = (mulLo << 1) >>> 0;

  // x + y + 2*mul
  let lo = (xLo + yLo) >>> 0;
  let hi = (xHi + yHi + (lo < xLo ? 1 : 0)) >>> 0;
  lo = (lo + m2Lo) >>> 0;
  hi = (hi + m2Hi + (lo < m2Lo ? 1 : 0)) >>> 0;

  buf[ai] = lo;
  buf[ai + 1] = hi;
}

function gb(buf: Uint32Array, a: number, b: number, c: number, d: number): void {
  fBlaMka(buf, a, b);
  xorRotr(buf, d, a, 32);
  fBlaMka(buf, c, d);
  xorRotr(buf, b, c, 24);
  fBlaMka(buf, a, b);
  xorRotr(buf, d, a, 16);
  fBlaMka(buf, c, d);
  xorRotr(buf, b, c, 63);
}

function xorRotr(buf: Uint32Array, dst: number, src: number, shift: number): void {
  const di = dst * 2;
  const si = src * 2;
  const lo = (buf[di]! ^ buf[si]!) >>> 0;
  const hi = (buf[di + 1]! ^ buf[si + 1]!) >>> 0;
  if (shift === 32) {
    buf[di] = hi;
    buf[di + 1] = lo;
  } else if (shift === 63) {
    buf[di] = ((lo << 1) | (hi >>> 31)) >>> 0;
    buf[di + 1] = ((hi << 1) | (lo >>> 31)) >>> 0;
  } else {
    buf[di] = ((lo >>> shift) | (hi << (32 - shift))) >>> 0;
    buf[di + 1] = ((hi >>> shift) | (lo << (32 - shift))) >>> 0;
  }
}

function permuteP(
  buf: Uint32Array,
  v0: number, v1: number, v2: number, v3: number,
  v4: number, v5: number, v6: number, v7: number,
  v8: number, v9: number, v10: number, v11: number,
  v12: number, v13: number, v14: number, v15: number,
): void {
  gb(buf, v0, v4, v8, v12);
  gb(buf, v1, v5, v9, v13);
  gb(buf, v2, v6, v10, v14);
  gb(buf, v3, v7, v11, v15);
  gb(buf, v0, v5, v10, v15);
  gb(buf, v1, v6, v11, v12);
  gb(buf, v2, v7, v8, v13);
  gb(buf, v3, v4, v9, v14);
}

function compressBlock(
  rBuf: Uint32Array,
  zBuf: Uint32Array,
  x: Uint32Array,
  xOff: number,
  y: Uint32Array,
  yOff: number,
  out: Uint32Array,
  outOff: number,
  xorWithOut: boolean,
): void {
  for (let i = 0; i < BLOCK_UINT32; i++) {
    rBuf[i] = (x[xOff + i]! ^ y[yOff + i]!) >>> 0;
  }
  zBuf.set(rBuf);

  for (let row = 0; row < 8; row++) {
    const b = row * 16;
    permuteP(zBuf, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
  }
  for (let col = 0; col < 8; col++) {
    const c = col * 2;
    permuteP(zBuf, c, c + 1, c + 16, c + 17, c + 32, c + 33, c + 48, c + 49, c + 64, c + 65, c + 80, c + 81, c + 96, c + 97, c + 112, c + 113);
  }

  if (xorWithOut) {
    for (let i = 0; i < BLOCK_UINT32; i++) {
      out[outOff + i] = (out[outOff + i]! ^ rBuf[i]! ^ zBuf[i]!) >>> 0;
    }
  } else {
    for (let i = 0; i < BLOCK_UINT32; i++) {
      out[outOff + i] = (rBuf[i]! ^ zBuf[i]!) >>> 0;
    }
  }
}

function indexAlpha(
  pass: number,
  slice: number,
  index: number,
  segmentLen: number,
  laneLen: number,
  j1: number,
  sameLane: boolean,
): number {
  let refAreaSize: number;
  if (pass === 0) {
    if (slice === 0) {
      refAreaSize = index - 1;
    } else if (sameLane) {
      refAreaSize = slice * segmentLen + index - 1;
    } else {
      refAreaSize = slice * segmentLen + (index === 0 ? -1 : 0);
    }
  } else if (sameLane) {
    refAreaSize = laneLen - segmentLen + index - 1;
  } else {
    refAreaSize = laneLen - segmentLen + (index === 0 ? -1 : 0);
  }

  const j1Big = BigInt(j1 >>> 0);
  const x = (j1Big * j1Big) >> 32n;
  const y = (BigInt(refAreaSize) * x) >> 32n;
  const relPos = refAreaSize - 1 - Number(y);
  const startPos = pass !== 0 && slice !== 3 ? (slice + 1) * segmentLen : 0;
  return (startPos + relPos) % laneLen;
}

/**
 * Pure-TypeScript RFC 9106 Argon2id implementation.
 */
export function argon2idFallback(params: Argon2idParams): Uint8Array<ArrayBuffer> {
  const { password, salt, m, t, p, keyLen } = params;
  if (
    !Number.isInteger(p) || p < 1 || p > 0x00ffffff ||
    !Number.isInteger(t) || t < 1 || t > 0xffffffff ||
    !Number.isInteger(m) || m < 8 * p || m > 0xffffffff ||
    !Number.isInteger(keyLen) || keyLen < 4 || keyLen > 0xffffffff
  ) {
    throw new Error('Invalid Argon2id parameters');
  }

  const segmentLen = Math.floor(m / (4 * p));
  const laneLen = segmentLen * 4;
  const totalBlocks = laneLen * p;

  // Build H0
  const h0Input = new Uint8Array(40 + password.byteLength + salt.byteLength);
  const h0View = new DataView(h0Input.buffer);
  let pos = 0;
  h0View.setUint32(pos, p, true); pos += 4;
  h0View.setUint32(pos, keyLen, true); pos += 4;
  h0View.setUint32(pos, m, true); pos += 4;
  h0View.setUint32(pos, t, true); pos += 4;
  h0View.setUint32(pos, ARGON2_VERSION, true); pos += 4;
  h0View.setUint32(pos, ARGON2_TYPE_ID, true); pos += 4;
  h0View.setUint32(pos, password.byteLength, true); pos += 4;
  h0Input.set(password, pos); pos += password.byteLength;
  h0View.setUint32(pos, salt.byteLength, true); pos += 4;
  h0Input.set(salt, pos); pos += salt.byteLength;
  h0View.setUint32(pos, 0, true); pos += 4; // secret len
  h0View.setUint32(pos, 0, true); // associated data len

  const h0 = blake2b(h0Input, 64);

  const memory = new Uint32Array(totalBlocks * BLOCK_UINT32);
  const seed = new Uint8Array(72);
  seed.set(h0, 0);
  const seedView = new DataView(seed.buffer);

  for (let lane = 0; lane < p; lane++) {
    seedView.setUint32(68, lane, true);
    seedView.setUint32(64, 0, true);
    const b0 = blake2bLong(seed, 1024);
    memory.set(new Uint32Array(b0.buffer), lane * laneLen * BLOCK_UINT32);

    seedView.setUint32(64, 1, true);
    const b1 = blake2bLong(seed, 1024);
    memory.set(new Uint32Array(b1.buffer), (lane * laneLen + 1) * BLOCK_UINT32);
  }

  const rBuf = new Uint32Array(BLOCK_UINT32);
  const zBuf = new Uint32Array(BLOCK_UINT32);
  const zeroBlock = new Uint32Array(BLOCK_UINT32);
  const addrInput = new Uint32Array(BLOCK_UINT32);
  const addrTmp = new Uint32Array(BLOCK_UINT32);
  const addrBlock = new Uint32Array(BLOCK_UINT32);

  for (let pass = 0; pass < t; pass++) {
    for (let slice = 0; slice < 4; slice++) {
      const dataIndependent = pass === 0 && slice < 2;
      for (let lane = 0; lane < p; lane++) {
        let addrCounter = 0;
        const startIdx = pass === 0 && slice === 0 ? 2 : 0;

        if (dataIndependent) {
          addrInput.fill(0);
          addrInput[0] = pass;
          addrInput[2] = lane;
          addrInput[4] = slice;
          addrInput[6] = totalBlocks;
          addrInput[8] = t;
          addrInput[10] = ARGON2_TYPE_ID;
        }

        for (let idx = startIdx; idx < segmentLen; idx++) {
          const curOffset = slice * segmentLen + idx;
          const prevOffset = curOffset === 0 ? laneLen - 1 : curOffset - 1;
          const curBase = (lane * laneLen + curOffset) * BLOCK_UINT32;
          const prevBase = (lane * laneLen + prevOffset) * BLOCK_UINT32;

          let j1: number;
          let j2: number;
          if (dataIndependent) {
            const addrIdx = idx % 128;
            if (idx === startIdx || addrIdx === 0) {
              addrCounter++;
              addrInput[12] = addrCounter;
              compressBlock(rBuf, zBuf, zeroBlock, 0, addrInput, 0, addrTmp, 0, false);
              compressBlock(rBuf, zBuf, zeroBlock, 0, addrTmp, 0, addrBlock, 0, false);
            }
            j1 = addrBlock[addrIdx * 2]!;
            j2 = addrBlock[addrIdx * 2 + 1]!;
          } else {
            j1 = memory[prevBase]!;
            j2 = memory[prevBase + 1]!;
          }

          const refLane = pass === 0 && slice === 0 ? lane : (j2 >>> 0) % p;
          const refIdx = indexAlpha(pass, slice, idx, segmentLen, laneLen, j1, refLane === lane);
          const refBase = (refLane * laneLen + refIdx) * BLOCK_UINT32;

          compressBlock(rBuf, zBuf, memory, prevBase, memory, refBase, memory, curBase, pass !== 0);
        }
      }
    }
  }

  const finalBlock = new Uint32Array(BLOCK_UINT32);
  for (let lane = 0; lane < p; lane++) {
    const lastBase = (lane * laneLen + laneLen - 1) * BLOCK_UINT32;
    for (let i = 0; i < BLOCK_UINT32; i++) {
      finalBlock[i] = (finalBlock[i]! ^ memory[lastBase + i]!) >>> 0;
    }
  }

  return blake2bLong(new Uint8Array(finalBlock.buffer), keyLen);
}
