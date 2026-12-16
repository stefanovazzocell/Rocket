import { base64UrlDecodeStrict, hkdfSha256, sha256, utf8Encode } from './encoding.ts';

export const OPRF_MODULUS_BYTES = 384;
export const OPRF_EXPONENT = 65537n;
const FDH_LEN = 400;
const MIN_MODULUS = 1n << 3071n;
const MAX_MODULUS = (1n << 3072n) - 1n;
const COPRIME_SALT = utf8Encode('rocket-v6-coprime');

export interface OprfParamsInput {
  alg: string;
  key_id: string;
  n_b64: string;
  e: number;
  coprime_proof: string[];
  pow_bits: number;
}

export interface VerifiedOprfKey {
  keyId: string;
  nBytes: Uint8Array<ArrayBuffer>;
  n: bigint;
  e: bigint;
  powBits: number;
}

export interface BlindedRequest {
  b: bigint;
  bBytes: Uint8Array<ArrayBuffer>;
  r: bigint;
}

/** Converts a big-endian byte array to a non-negative BigInt (RFC 8017 OS2IP). */
export function os2ip(bytes: Uint8Array): bigint {
  let hex = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex.length === 0 ? 0n : BigInt('0x' + hex);
}

/** Converts a non-negative BigInt to a fixed-length big-endian byte array (RFC 8017 I2OSP). */
export function i2osp(x: bigint, length: number): Uint8Array<ArrayBuffer> {
  if (x < 0n) {
    throw new Error('i2osp requires a non-negative integer');
  }
  const hex = x.toString(16).padStart(length * 2, '0');
  if (hex.length > length * 2) {
    throw new Error(`Integer exceeds ${length} bytes`);
  }
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Computes `(base ** exp) % mod` via binary square-and-multiply. */
export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod <= 0n) throw new Error('Modulus must be positive');
  if (exp < 0n) throw new Error('Exponent must be non-negative');
  if (mod === 1n) return 0n;
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

/** Computes greatest common divisor of two non-negative BigInts. */
export function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

/** Computes the modular multiplicative inverse `a^-1 mod m` via extended Euclidean algorithm. */
export function modInverse(a: bigint, m: bigint): bigint {
  let oldR = ((a % m) + m) % m;
  let r = m;
  let oldS = 1n;
  let s = 0n;

  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }

  if (oldR !== 1n) {
    throw new Error('Modular inverse does not exist');
  }
  return oldS < 0n ? oldS + m : oldS;
}

let cachedSmallOddPrimorial: bigint | undefined;

function getSmallOddPrimorial4096(): bigint {
  if (cachedSmallOddPrimorial !== undefined) {
    return cachedSmallOddPrimorial;
  }
  const limit = 4096;
  const isComposite = new Uint8Array(limit + 1);
  let prod = 1n;
  for (let i = 3; i <= limit; i += 2) {
    if (!isComposite[i]) {
      prod *= BigInt(i);
      for (let j = i * i; j <= limit; j += i * 2) {
        isComposite[j] = 1;
      }
    }
  }
  cachedSmallOddPrimorial = prod;
  return prod;
}

/**
 * Verifies the server's RSA-3072 OPRF public key and 9-challenge Fiat-Shamir coprimality proof.
 */
export async function verifyOprfParams(params: OprfParamsInput): Promise<VerifiedOprfKey> {
  if (params.alg !== 'rsa-3072-fdh-hkdf-sha256') {
    throw new Error(`Unsupported OPRF algorithm: ${params.alg}`);
  }
  if (params.e !== 65537) {
    throw new Error(`Invalid OPRF public exponent: ${params.e}`);
  }
  if (!Array.isArray(params.coprime_proof) || params.coprime_proof.length !== 9) {
    throw new Error('coprime_proof must contain exactly 9 challenges');
  }

  const nBytes = base64UrlDecodeStrict(params.n_b64, OPRF_MODULUS_BYTES);
  const n = os2ip(nBytes);
  if (n < MIN_MODULUS || n > MAX_MODULUS) {
    throw new Error('OPRF modulus N out of 3072-bit range');
  }
  if ((n & 1n) === 0n) {
    throw new Error('OPRF modulus N must be odd');
  }
  if (gcd(n, getSmallOddPrimorial4096()) !== 1n) {
    throw new Error('OPRF modulus N has a small prime factor');
  }

  if (typeof params.key_id !== 'string' || !/^[0-9a-f]{16}$/.test(params.key_id)) {
    throw new Error('Invalid or missing OPRF key_id');
  }
  const nHash = await sha256(nBytes);
  let expectedKeyId = '';
  for (let i = 0; i < 8; i++) {
    expectedKeyId += nHash[i]!.toString(16).padStart(2, '0');
  }
  if (params.key_id !== expectedKeyId) {
    throw new Error(`OPRF key_id mismatch: expected ${expectedKeyId}, got ${params.key_id}`);
  }

  for (let j = 0; j < 9; j++) {
    const yBytes = base64UrlDecodeStrict(params.coprime_proof[j]!, OPRF_MODULUS_BYTES);
    const y = os2ip(yBytes);
    if (y >= n) {
      throw new Error(`OPRF coprimality proof element out of range at challenge ${j}`);
    }
    const xBytes = await hkdfSha256(nBytes, COPRIME_SALT, new Uint8Array([j]), FDH_LEN);
    const x = os2ip(xBytes) % n;
    if (modPow(y, OPRF_EXPONENT, n) !== x) {
      throw new Error(`OPRF coprimality proof failed at challenge ${j}`);
    }
  }

  return {
    keyId: params.key_id,
    nBytes,
    n,
    e: OPRF_EXPONENT,
    powBits: params.pow_bits,
  };
}

const FDH_MAX_TRIES = 16;

/**
 * Computes the Full-Domain Hash `h = OS2IP(HKDF-SHA256(...)) mod N`
 * with deterministic hash-and-retry (`ctr = 0` uses exact `I2OSP(N, 384)`,
 * `ctr >= 1` appends `uint32be(ctr)` up to 16 tries) and verifies
 * `1 < h < N - 1` and `gcd(h, N) == 1`.
 */
export async function hashToOprfGroup(
  pre: Uint8Array,
  instanceId: string,
  key: VerifiedOprfKey,
): Promise<bigint> {
  const salt = utf8Encode(`rocket-v6-oprf-fdh:${instanceId}`);
  for (let ctr = 0; ctr < FDH_MAX_TRIES; ctr++) {
    let info: Uint8Array;
    if (ctr === 0) {
      info = key.nBytes;
    } else {
      const buf = new Uint8Array(key.nBytes.byteLength + 4);
      buf.set(key.nBytes, 0);
      new DataView(buf.buffer).setUint32(key.nBytes.byteLength, ctr, false);
      info = buf;
    }
    const fdhBytes = await hkdfSha256(pre, salt, info, FDH_LEN);
    const h = os2ip(fdhBytes) % key.n;
    if (h > 1n && h < key.n - 1n && gcd(h, key.n) === 1n) {
      return h;
    }
  }
  throw new Error('Invalid OPRF full-domain hash element');
}

/**
 * Samples uniform random `r` in `[2, N - 2]` with `gcd(r, N) == 1`
 * and computes `b = (h * r^e) mod N`.
 */
export function blindOprfInput(h: bigint, key: VerifiedOprfKey): BlindedRequest {
  const buf = new Uint8Array(OPRF_MODULUS_BYTES);
  let r: bigint;
  for (;;) {
    crypto.getRandomValues(buf);
    r = os2ip(buf);
    if (r >= 2n && r <= key.n - 2n && gcd(r, key.n) === 1n) {
      break;
    }
  }

  const rPowE = modPow(r, key.e, key.n);
  const b = (h * rPowE) % key.n;
  const bBytes = i2osp(b, OPRF_MODULUS_BYTES);
  return { b, bBytes, r };
}

/**
 * Unblinds the server response `s_blind` and verifies `s^e == h mod N`.
 * Returns the 384-byte `I2OSP(s, 384)`.
 */
export function unblindOprfOutput(
  sBlindBytes: Uint8Array,
  r: bigint,
  h: bigint,
  key: VerifiedOprfKey,
): Uint8Array<ArrayBuffer> {
  if (sBlindBytes.byteLength !== OPRF_MODULUS_BYTES) {
    throw new Error(`Expected ${OPRF_MODULUS_BYTES}-byte OPRF response, got ${sBlindBytes.byteLength}`);
  }
  const sBlind = os2ip(sBlindBytes);
  if (sBlind <= 1n || sBlind >= key.n - 1n) {
    throw new Error('Server OPRF response out of range');
  }

  const rInv = modInverse(r, key.n);
  const s = (sBlind * rInv) % key.n;
  if (modPow(s, key.e, key.n) !== h) {
    throw new Error('Server OPRF signature verification failed');
  }
  return i2osp(s, OPRF_MODULUS_BYTES);
}
