import { utf8Encode } from './encoding.ts';
import type { PowWorkerRequest, PowWorkerResponse } from './pow-worker.ts';

/** SHA-256 initial hash values (FIPS 180-4). */
const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

/** SHA-256 round constants (FIPS 180-4). */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * Synchronous pure-TypeScript SHA-256 implementation.
 * Safe for tight Proof-of-Work loops without WebCrypto microtask overhead.
 */
export function sha256Sync(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const bitLen = data.byteLength * 8;
  const paddedLen = Math.ceil((data.byteLength + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.byteLength] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const state = new Uint32Array(SHA256_IV);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    sha256CompressBlock(state, view, offset, w);
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, state[i]!, false);
  }
  return out;
}

function sha256CompressBlock(
  state: Uint32Array,
  view: DataView,
  offset: number,
  w: Uint32Array,
): void {
  for (let i = 0; i < 16; i++) {
    w[i] = view.getUint32(offset + i * 4, false);
  }
  for (let i = 16; i < 64; i++) {
    const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
    const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
    w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) | 0;
  }

  let a = state[0]!;
  let b = state[1]!;
  let c = state[2]!;
  let d = state[3]!;
  let e = state[4]!;
  let f = state[5]!;
  let g = state[6]!;
  let h = state[7]!;

  for (let i = 0; i < 64; i++) {
    const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const ch = (e & f) ^ (~e & g);
    const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) | 0;
    const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const temp2 = (S0 + maj) | 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) | 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) | 0;
  }

  state[0] = (state[0]! + a) | 0;
  state[1] = (state[1]! + b) | 0;
  state[2] = (state[2]! + c) | 0;
  state[3] = (state[3]! + d) | 0;
  state[4] = (state[4]! + e) | 0;
  state[5] = (state[5]! + f) | 0;
  state[6] = (state[6]! + g) | 0;
  state[7] = (state[7]! + h) | 0;
}

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export type PowOperation = 'G' | 'P' | 'U' | 'D' | 'O';

export interface PowPolicy {
  get_bits: number;
  post_base_bits: number;
  post_size_step_bits: number;
  delete_bits: number;
}

export interface PowProgress {
  hashes: number;
  expected: number;
}

export interface SolvePowOptions {
  namespace: string;
  op: PowOperation;
  /** 32-byte lookup_key for object ops, or SHA-256(b) for OPRF. */
  keySlot: Uint8Array;
  bits: number;
  /** Server `instance_id` from `/params` (hashed into `pow_input[63:71]`). */
  instanceId: string;
  /** 16-byte stateless HMAC `pow_epoch` token from `/params` (`pow_input[71:87]`). */
  powEpoch: Uint8Array;
  /** Integer in [10..27]; must be 10 for GET, DELETE, OPRF. */
  sizeBucket?: number;
  /** `server_time - Math.floor(Date.now() / 1000)` from `/params`. */
  clockOffsetSec?: number;
  /** Optional abort signal to cancel a long solve. */
  signal?: AbortSignal;
  /** Optional hash-count progress callback. */
  onProgress?: (progress: PowProgress) => void;
}

export interface PowSolution {
  header: string;
  timestampSec: number;
  sizeBucket: number;
  nonce: bigint;
}

export interface SolvePowAsyncOptions extends SolvePowOptions {
  /** Set false to run synchronously in-process instead of a dedicated Worker. */
  useWorker?: boolean;
  /** Override Worker creation (e.g. custom bundled worker URL or test mock). */
  workerFactory?: () => Worker;
}

const POW_PREFIX = utf8Encode('rocket-v6-pow'); // 13 bytes
export const POW_INPUT_LEN = 95;
export const POW_EPOCH_LEN = 16;
const REFRESH_INTERVAL_SEC = 30;

/**
 * Computes the size_bucket in [10..27] for a POST/PUT body length.
 */
export function sizeBucketForLength(bodyBytes: number): number {
  if (!Number.isInteger(bodyBytes) || bodyBytes < 0) {
    throw new Error(`Invalid bodyBytes: ${bodyBytes}`);
  }
  const maxAllowed = 1 << 27;
  if (bodyBytes > maxAllowed) {
    throw new Error(`Body length ${bodyBytes} exceeds maximum size bucket 27 (${maxAllowed} bytes)`);
  }
  let bucket = 10;
  while (bucket < 27 && (1 << bucket) < bodyBytes) {
    bucket++;
  }
  return bucket;
}

/**
 * Computes the exact required PoW difficulty in bits for an operation.
 */
export function calculatePowBits(
  op: PowOperation,
  policy: PowPolicy,
  sizeBucket = 10,
  oprfPowBits = 0,
): number {
  if (!Number.isInteger(sizeBucket) || sizeBucket < 10 || sizeBucket > 27) {
    throw new Error(`size_bucket must be an integer in [10..27], got ${sizeBucket}`);
  }
  switch (op) {
    case 'G':
      return policy.get_bits;
    case 'P':
      return policy.post_base_bits + Math.floor(Math.max(0, sizeBucket - 18) / 2) * policy.post_size_step_bits;
    case 'D':
      return policy.delete_bits;
    case 'U': {
      const postBits =
        policy.post_base_bits + Math.floor(Math.max(0, sizeBucket - 18) / 2) * policy.post_size_step_bits;
      return Math.max(postBits, policy.delete_bits);
    }
    case 'O':
      return oprfPowBits;
  }
}

/**
 * Builds the 95-byte Hashcash PoW input buffer:
 * `[0:13]` "rocket-v6-pow" | `[13:21]` nsHash | `[21]` op | `[22:54]` keySlot |
 * `[54:62]` timestampSec | `[62]` sizeBucket | `[63:71]` instanceHash |
 * `[71:87]` powEpoch | `[87:95]` nonce.
 */
export function buildPowInput(
  namespace: string,
  op: PowOperation,
  keySlot: Uint8Array,
  timestampSec: number,
  sizeBucket: number,
  instanceId: string,
  powEpoch: Uint8Array,
  nonce: bigint,
): Uint8Array<ArrayBuffer> {
  if (keySlot.byteLength !== 32) {
    throw new Error(`keySlot must be 32 bytes, got ${keySlot.byteLength}`);
  }
  if (!Number.isInteger(sizeBucket) || sizeBucket < 10 || sizeBucket > 27) {
    throw new Error(`sizeBucket must be an integer in [10..27], got ${sizeBucket}`);
  }
  if (typeof instanceId !== 'string' || instanceId.trim().length === 0) {
    throw new Error('instanceId must be a non-empty string');
  }
  if (powEpoch.byteLength !== POW_EPOCH_LEN) {
    throw new Error(`powEpoch must be ${POW_EPOCH_LEN} bytes, got ${powEpoch.byteLength}`);
  }

  const nsTag = op === 'O' ? '_oprf' : namespace;
  const nsHash = sha256Sync(utf8Encode(nsTag)).subarray(0, 8);
  const instanceHash = sha256Sync(utf8Encode(instanceId)).subarray(0, 8);

  const buf = new Uint8Array(POW_INPUT_LEN);
  buf.set(POW_PREFIX, 0);
  buf.set(nsHash, 13);
  buf[21] = op.charCodeAt(0);
  buf.set(keySlot, 22);

  const view = new DataView(buf.buffer);
  view.setBigUint64(54, BigInt(timestampSec), false);
  buf[62] = sizeBucket;
  buf.set(instanceHash, 63);
  buf.set(powEpoch, 71);
  view.setBigUint64(87, nonce, false);
  return buf;
}

/**
 * Checks whether a 32-byte SHA-256 digest has at least `bits` leading zero bits.
 */
export function hasLeadingZeroBits(digest: Uint8Array, bits: number): boolean {
  if (!Number.isInteger(bits) || bits < 0 || bits > digest.byteLength * 8) {
    return false;
  }
  const fullBytes = bits >>> 3;
  for (let i = 0; i < fullBytes; i++) {
    if (digest[i] !== 0) return false;
  }
  const rem = bits & 7;
  if (rem > 0) {
    const mask = (0xff << (8 - rem)) & 0xff;
    if ((digest[fullBytes]! & mask) !== 0) return false;
  }
  return true;
}

/**
 * Solves a Rocket 6.0.0 stateless Hashcash Proof-of-Work synchronously.
 * Refreshes `timestamp_sec` every 30 seconds while solving heavy proofs.
 */
export function solvePow(options: SolvePowOptions): PowSolution {
  const sizeBucket = options.op === 'P' || options.op === 'U' ? (options.sizeBucket ?? 10) : 10;
  const clockOffsetSec = options.clockOffsetSec ?? 0;
  const bits = options.bits;

  if (options.keySlot.byteLength !== 32) {
    throw new Error(`keySlot must be 32 bytes, got ${options.keySlot.byteLength}`);
  }
  if (!Number.isInteger(sizeBucket) || sizeBucket < 10 || sizeBucket > 27) {
    throw new Error(`sizeBucket must be an integer in [10..27], got ${sizeBucket}`);
  }
  if (typeof options.instanceId !== 'string' || options.instanceId.trim().length === 0) {
    throw new Error('instanceId must be a non-empty string');
  }
  if (options.powEpoch.byteLength !== POW_EPOCH_LEN) {
    throw new Error(`powEpoch must be ${POW_EPOCH_LEN} bytes, got ${options.powEpoch.byteLength}`);
  }
  if (!Number.isInteger(bits) || bits < 0 || bits > 256) {
    throw new Error(`Invalid PoW bits: ${bits}`);
  }

  let timestampSec = Math.floor(Date.now() / 1000) + clockOffsetSec;
  if (bits === 0) {
    const randBuf = new Uint32Array(2);
    crypto.getRandomValues(randBuf);
    const nonce = (BigInt(randBuf[0]!) << 32n) | BigInt(randBuf[1]!);
    return {
      header: `${timestampSec}.${sizeBucket}.${nonce.toString(16)}`,
      timestampSec,
      sizeBucket,
      nonce,
    };
  }

  const input = buildPowInput(
    options.namespace,
    options.op,
    options.keySlot,
    timestampSec,
    sizeBucket,
    options.instanceId,
    options.powEpoch,
    0n,
  );

  // Pre-allocate 128-byte padded SHA-256 buffer for the fixed 95-byte input (2 blocks).
  const padded = new Uint8Array(128);
  padded.set(input, 0);
  padded[POW_INPUT_LEN] = 0x80;
  const paddedView = new DataView(padded.buffer);
  paddedView.setUint32(124, POW_INPUT_LEN * 8, false);

  const w = new Uint32Array(64);
  const state = new Uint32Array(8);
  const fullWords = bits >>> 5;
  const remBits = bits & 31;
  const remMask = remBits === 0 ? 0 : (0xffffffff << (32 - remBits)) >>> 0;

  const randBuf = new Uint32Array(2);
  crypto.getRandomValues(randBuf);
  let nonce = (BigInt(randBuf[0]! & 0xffff) << 32n) | BigInt(randBuf[1]!);
  let checked = 0;
  const onProgress = options.onProgress;
  const expectedHashes = 2 ** bits;
  let nextProgress = 100_000;
  for (;;) {
    if ((checked & 0xfff) === 0) {
      if (options.signal?.aborted) {
        throw new Error('PoW solving aborted');
      }
      const nowSec = Math.floor(Date.now() / 1000) + clockOffsetSec;
      if (nowSec - timestampSec >= REFRESH_INTERVAL_SEC) {
        timestampSec = nowSec;
        paddedView.setBigUint64(54, BigInt(timestampSec), false);
      }
    }
    if (onProgress && checked === nextProgress) {
      nextProgress += 100_000;
      onProgress({ hashes: checked, expected: expectedHashes });
    }
    checked++;

    paddedView.setBigUint64(87, nonce, false);

    state.set(SHA256_IV);
    sha256CompressBlock(state, paddedView, 0, w);
    sha256CompressBlock(state, paddedView, 64, w);

    let matched = true;
    for (let i = 0; i < fullWords; i++) {
      if (state[i] !== 0) {
        matched = false;
        break;
      }
    }
    if (matched && remBits > 0) {
      if (((state[fullWords]! >>> 0) & remMask) !== 0) {
        matched = false;
      }
    }

    if (matched) {
      return {
        header: `${timestampSec}.${sizeBucket}.${nonce.toString(16)}`,
        timestampSec,
        sizeBucket,
        nonce,
      };
    }

    nonce++;
  }
}

/**
 * Solves a Rocket 6.0.0 Hashcash Proof-of-Work off the main thread in a dedicated
 * Web Worker when available, falling back to synchronous `solvePow` otherwise.
 * Terminates the Worker immediately on completion, error, or `AbortSignal`.
 */
export async function solvePowAsync(options: SolvePowAsyncOptions): Promise<PowSolution> {
  if (options.signal?.aborted) {
    throw new Error('PoW solving aborted');
  }

  const shouldUseWorker =
    options.useWorker ?? (typeof Worker !== 'undefined' || options.workerFactory !== undefined);

  if (!shouldUseWorker) {
    return solvePow(options);
  }

  const workerFile = import.meta.url.endsWith('.ts') ? './pow-worker.ts' : './pow-worker.js';
  const worker = options.workerFactory
    ? options.workerFactory()
    : new Worker(new URL(workerFile, import.meta.url), { type: 'module' });

  const req: PowWorkerRequest = {
    namespace: options.namespace,
    op: options.op,
    keySlot: options.keySlot,
    bits: options.bits,
    instanceId: options.instanceId,
    powEpoch: options.powEpoch,
    ...(options.sizeBucket !== undefined ? { sizeBucket: options.sizeBucket } : {}),
    ...(options.clockOffsetSec !== undefined ? { clockOffsetSec: options.clockOffsetSec } : {}),
    ...(options.onProgress ? { reportProgress: true } : {}),
  };

  return new Promise<PowSolution>((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      options.signal?.removeEventListener('abort', onAbort);
      worker.terminate();
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error('PoW solving aborted'));
    };

    options.signal?.addEventListener('abort', onAbort, { once: true });

    worker.onmessage = (event: MessageEvent<PowWorkerResponse>) => {
      if (settled) return;
      if ('progress' in event.data) {
        options.onProgress?.(event.data.progress);
        return;
      }
      settled = true;
      cleanup();
      if (event.data.ok) {
        resolve(event.data.result);
      } else {
        reject(new Error(event.data.error));
      }
    };

    worker.onerror = (event: ErrorEvent) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error(event.message || 'PoW worker failed'));
    };

    worker.postMessage(req);
  });
}
