import {
  base64UrlDecodeStrict,
  base64UrlEncode,
  concatByteArrays,
  sha256,
  toBufferSource,
  utf8Decode,
} from './encoding.ts';
import {
  deriveMasterAndSubkeys,
  encryptChunks,
  finalizeEncryptedBlob,
  type DerivedKeys,
} from './crypto.ts';
import { packEnvelope, type RocketPayload } from './envelope.ts';
import { derivePreKey, type DerivePreKeyOptions } from './kdf.ts';
import {
  blindOprfInput,
  hashToOprfGroup,
  unblindOprfOutput,
  verifyOprfParams,
  type OprfParamsInput,
  type VerifiedOprfKey,
} from './oprf.ts';
import {
  calculatePowBits,
  sizeBucketForLength,
  solvePowAsync,
  type PowPolicy,
  type PowProgress,
} from './pow.ts';
import { generateShareId, normalizeShareId } from './share-id.ts';

export interface NamespacePolicy {
  name: string;
  max_object_bytes: number;
  min_ttl_sec: number;
  max_ttl_sec: number;
  allow_put: boolean;
  delete_tombstone: boolean;
  max_tombstone_ttl_sec: number;
  require_delete_hash: boolean;
  pow: PowPolicy;
}

export interface ParamsResponse {
  version: number;
  instance_id: string;
  server_time: number;
  pow_epoch: string;
  oprf: OprfParamsInput;
  namespace: NamespacePolicy;
}

export interface VerifiedParams {
  version: number;
  instanceId: string;
  serverTime: number;
  clockOffsetSec: number;
  powEpoch: Uint8Array<ArrayBuffer>;
  oprfKey: VerifiedOprfKey;
  namespace: NamespacePolicy;
}

export class RocketApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'RocketApiError';
    this.status = status;
  }
}

export class OprfKeyStaleError extends RocketApiError {
  constructor(message = 'OPRF key ID is stale (409 Conflict)') {
    super(409, message);
    this.name = 'OprfKeyStaleError';
  }
}

export const MAX_CLIENT_POW_BITS = 30;
const MAX_ERROR_DETAIL_BYTES = 4 * 1024;
const MAX_PARAMS_BYTES = 64 * 1024;
const ERROR_DETAIL_TIMEOUT_MS = 5_000;

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new DOMException('Aborted', 'AbortError');
  }
}

async function readBoundedResponseBytes(
  res: Response,
  maxBytes: number,
  truncate: boolean,
  timeoutMs?: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const body = res.body;
  if (!body) {
    if (typeof res.arrayBuffer === 'function') {
      const buf = new Uint8Array(await res.arrayBuffer());
      if (buf.byteLength > maxBytes) {
        if (truncate) return buf.slice(0, maxBytes);
        throw new Error(`Response body exceeds ${maxBytes} byte limit`);
      }
      return buf;
    }
    return new Uint8Array(0);
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let doneReading = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    const deadline = timeoutMs ? Date.now() + timeoutMs : undefined;
    for (;;) {
      let readPromise = reader.read();
      let resChunk: ReadableStreamReadResult<Uint8Array>;
      if (deadline !== undefined) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          readPromise.catch(() => {});
          await reader.cancel('Response read timed out').catch(() => {});
          doneReading = true;
          break;
        }
        readPromise.catch(() => {});
        const timeoutPromise = new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error('Response read timed out')), remaining);
        });
        timeoutPromise.catch(() => {});
        try {
          resChunk = await Promise.race([readPromise, timeoutPromise]);
        } catch {
          await reader.cancel('Response read timed out').catch(() => {});
          doneReading = true;
          break;
        } finally {
          if (timer !== undefined) {
            clearTimeout(timer);
            timer = undefined;
          }
        }
      } else {
        resChunk = await readPromise;
      }

      if (resChunk.done) {
        doneReading = true;
        break;
      }
      const value = resChunk.value;
      if (!value || value.byteLength === 0) continue;

      if (total + value.byteLength > maxBytes) {
        if (truncate) {
          const take = maxBytes - total;
          if (take > 0) {
            chunks.push(value.subarray(0, take));
            total += take;
          }
          await reader.cancel('Error detail truncated').catch(() => {});
          doneReading = true;
          break;
        }
        await reader.cancel('Response body exceeds size limit').catch(() => {});
        doneReading = true;
        throw new Error(`Response body exceeds ${maxBytes} byte limit`);
      }

      chunks.push(value);
      total += value.byteLength;
    }
    return concatByteArrays(chunks);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (!doneReading) {
      await reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {
      // Ignore release errors on cancelled readers.
    }
  }
}

async function readApiErrorDetail(res: Response): Promise<string> {
  try {
    const ct = (res.headers?.get?.('content-type') ?? '').toLowerCase();
    if (ct.includes('text/html')) {
      await res.body?.cancel().catch(() => {});
      return ' (HTML response - likely CDN/WAF or reverse proxy)';
    }
    if (ct.startsWith('text/plain') || ct === '') {
      let rawText = '';
      if (res.body) {
        const bytes = await readBoundedResponseBytes(
          res,
          MAX_ERROR_DETAIL_BYTES,
          true,
          ERROR_DETAIL_TIMEOUT_MS,
        );
        rawText = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      } else if (typeof res.text === 'function') {
        rawText = (await res.text()).slice(0, MAX_ERROR_DETAIL_BYTES);
      }
      const txt = rawText.replace(/\s+/g, ' ').trim();
      if (txt.startsWith('<')) {
        return ' (HTML response - likely CDN/WAF or reverse proxy)';
      }
      if (txt.length > 0) {
        return `: ${txt.slice(0, 200)}`;
      }
      return '';
    }
    await res.body?.cancel().catch(() => {});
  } catch {
    await res.body?.cancel().catch(() => {});
  }
  return '';
}

function validatePowBits(label: string, bits: unknown, maxBits: number): void {
  if (typeof bits !== 'number' || !Number.isInteger(bits) || bits < 0 || bits > maxBits) {
    throw new Error(`Invalid or excessive PoW difficulty for ${label}: ${String(bits)} (max ${maxBits})`);
  }
}

export interface RocketClientOptions {
  /** Base URL (e.g. '' for same-origin or 'https://api.example.com'). */
  baseUrl?: string;
  /** Custom fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof globalThis.fetch;
}

export class RocketClient {
  private readonly baseUrl: string;
  private readonly fetchFn: typeof globalThis.fetch;

  constructor(options: RocketClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
    this.fetchFn = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /**
   * Fetches and verifies `/v1/ns/{ns}/params`, including the 9-challenge
   * Fiat-Shamir coprimality proof and `clockOffsetSec`.
   */
  async fetchParams(
    namespace = 'rocket',
    expectedInstanceId?: string,
    signal?: AbortSignal,
  ): Promise<VerifiedParams> {
    throwIfAborted(signal);
    const res = await this.fetchFn(
      `${this.baseUrl}/v1/ns/${encodeURIComponent(namespace)}/params`,
      signal ? { signal } : undefined,
    );
    if (!res.ok) {
      throw new RocketApiError(res.status, `GET params failed with ${res.status}${await readApiErrorDetail(res)}`);
    }
    const rawLen = res.headers?.get?.('content-length') ?? null;
    if (rawLen !== null && rawLen.trim() !== '') {
      const parsedLen = Number(rawLen);
      if (Number.isSafeInteger(parsedLen) && parsedLen > MAX_PARAMS_BYTES) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`Params response exceeds ${MAX_PARAMS_BYTES} byte limit`);
      }
    }
    let data: ParamsResponse;
    if (res.body) {
      const bytes = await readBoundedResponseBytes(res, MAX_PARAMS_BYTES, false);
      data = JSON.parse(utf8Decode(bytes)) as ParamsResponse;
    } else if (typeof res.text === 'function') {
      const text = await res.text();
      if (new TextEncoder().encode(text).byteLength > MAX_PARAMS_BYTES) {
        throw new Error(`Params response exceeds ${MAX_PARAMS_BYTES} byte limit`);
      }
      data = JSON.parse(text) as ParamsResponse;
    } else {
      data = (await res.json()) as ParamsResponse;
    }
    if (data.version !== 6) {
      throw new Error(`Unsupported protocol version: ${data.version}`);
    }
    if (typeof data.instance_id !== 'string' || data.instance_id.trim().length === 0) {
      throw new Error('Invalid or missing instance_id in params response');
    }
    if (expectedInstanceId && data.instance_id !== expectedInstanceId) {
      throw new Error(
        `Server instance_id mismatch: expected ${expectedInstanceId}, got ${data.instance_id}`,
      );
    }
    if (typeof data.server_time !== 'number' || !Number.isSafeInteger(data.server_time)) {
      throw new Error('Invalid or missing server_time in params response');
    }
    if (typeof data.pow_epoch !== 'string' || data.pow_epoch.length !== 22) {
      throw new Error('Invalid or missing pow_epoch in params response');
    }
    const powEpoch = base64UrlDecodeStrict(data.pow_epoch, 16);
    const oprfKey = await verifyOprfParams(data.oprf);
    validatePowBits('oprf.pow_bits', oprfKey.powBits, MAX_CLIENT_POW_BITS);
    const pow = data.namespace?.pow;
    if (!pow || typeof pow !== 'object') {
      throw new Error('Missing namespace PoW policy in params response');
    }
    validatePowBits('namespace.pow.get_bits', pow.get_bits, MAX_CLIENT_POW_BITS);
    validatePowBits('namespace.pow.post_base_bits', pow.post_base_bits, MAX_CLIENT_POW_BITS);
    validatePowBits('namespace.pow.post_size_step_bits', pow.post_size_step_bits, MAX_CLIENT_POW_BITS);
    validatePowBits('namespace.pow.delete_bits', pow.delete_bits, MAX_CLIENT_POW_BITS);
    const maxPostBits = calculatePowBits('P', pow, 27);
    if (maxPostBits > MAX_CLIENT_POW_BITS) {
      throw new Error(
        `Excessive maximum POST PoW difficulty: ${maxPostBits} bits (max ${MAX_CLIENT_POW_BITS})`,
      );
    }
    const clockOffsetSec = data.server_time - Math.floor(Date.now() / 1000);
    return {
      version: data.version,
      instanceId: data.instance_id,
      serverTime: data.server_time,
      clockOffsetSec,
      powEpoch,
      oprfKey,
      namespace: data.namespace,
    };
  }

  /**
   * Evaluates the Blind RSA-3072 OPRF at `POST /v1/oprf`.
   */
  async evaluateOprf(
    bBytes: Uint8Array,
    keyId: string,
    powHeader?: string,
    signal?: AbortSignal,
  ): Promise<Uint8Array<ArrayBuffer>> {
    if (bBytes.byteLength !== 384) {
      throw new Error(`OPRF request must be 384 bytes, got ${bBytes.byteLength}`);
    }
    throwIfAborted(signal);
    const headers: Record<string, string> = {
      'Content-Type': 'application/octet-stream',
      'X-KV-OPRF-Key-ID': keyId,
    };
    if (powHeader) {
      headers['X-KV-PoW'] = powHeader;
    }

    const res = await this.fetchFn(`${this.baseUrl}/v1/oprf`, {
      method: 'POST',
      headers,
      body: toBufferSource(bBytes),
      ...(signal ? { signal } : {}),
    });

    if (res.status === 409) {
      await res.body?.cancel().catch(() => {});
      throw new OprfKeyStaleError();
    }
    if (!res.ok) {
      throw new RocketApiError(res.status, `POST /v1/oprf failed with ${res.status}${await readApiErrorDetail(res)}`);
    }

    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength !== 384) {
      throw new Error(`Expected 384-byte OPRF response, got ${buf.byteLength}`);
    }
    return buf;
  }

  /**
   * Downloads an encrypted object as a stream via `GET /v1/ns/{ns}/object`,
   * falling back to wrapping `arrayBuffer()` in a 1-chunk stream if `res.body` is unavailable.
   */
  async getObjectStream(
    namespace: string,
    lookupKey: Uint8Array,
    powHeader: string,
    signal?: AbortSignal,
  ): Promise<{ stream: ReadableStream<Uint8Array>; contentLength: number | null }> {
    throwIfAborted(signal);
    const res = await this.fetchFn(`${this.baseUrl}/v1/ns/${encodeURIComponent(namespace)}/object`, {
      method: 'GET',
      headers: {
        'X-KV-Key': encodeKey32(lookupKey),
        'X-KV-PoW': powHeader,
      },
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) {
      throw new RocketApiError(res.status, `GET object failed with ${res.status}${await readApiErrorDetail(res)}`);
    }
    const rawLen = res.headers.get('Content-Length');
    const parsedLen = rawLen !== null && rawLen.trim() !== '' ? Number(rawLen) : NaN;
    const contentLength = Number.isSafeInteger(parsedLen) && parsedLen >= 0 ? parsedLen : null;

    if (res.body) {
      return { stream: res.body, contentLength };
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        if (buf.byteLength > 0) controller.enqueue(buf);
        controller.close();
      },
    });
    return { stream, contentLength: contentLength ?? buf.byteLength };
  }

  /**
   * Downloads an encrypted object via `GET /v1/ns/{ns}/object`.
   */
  async getObject(
    namespace: string,
    lookupKey: Uint8Array,
    powHeader: string,
    signal?: AbortSignal,
  ): Promise<Uint8Array<ArrayBuffer>> {
    throwIfAborted(signal);
    const res = await this.fetchFn(`${this.baseUrl}/v1/ns/${encodeURIComponent(namespace)}/object`, {
      method: 'GET',
      headers: {
        'X-KV-Key': encodeKey32(lookupKey),
        'X-KV-PoW': powHeader,
      },
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) {
      throw new RocketApiError(res.status, `GET object failed with ${res.status}${await readApiErrorDetail(res)}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  }

  /**
   * Creates a new immutable object via `POST /v1/ns/{ns}/object`.
   */
  async postObject(
    namespace: string,
    lookupKey: Uint8Array,
    powHeader: string | undefined,
    body: Uint8Array,
    options: ObjectWriteOptions = {},
  ): Promise<WriteResult> {
    throwIfAborted(options.signal);
    const headers: Record<string, string> = {
      'Content-Type': 'application/octet-stream',
      'X-KV-Key': encodeKey32(lookupKey),
    };
    applyAuthHeaders(headers, powHeader, options.bypassToken);
    if (options.deleteHash) {
      headers['X-KV-Delete-Hash'] = encodeKey32(options.deleteHash);
    }
    if (options.ttlSec !== undefined) {
      headers['X-KV-TTL'] = String(options.ttlSec);
    }

    const res = await this.fetchFn(`${this.baseUrl}/v1/ns/${encodeURIComponent(namespace)}/object`, {
      method: 'POST',
      headers,
      body: toBufferSource(body),
      ...(options.signal ? { signal: options.signal } : {}),
    });
    if (!res.ok) {
      throw new RocketApiError(res.status, `POST object failed with ${res.status}${await readApiErrorDetail(res)}`);
    }
    const bypassRemaining = parseBypassRemaining(res.headers.get('X-KV-Bypass-Remaining'));
    return {
      expiresAt: parseExpiresAt(res.headers.get('X-KV-Expires-At')),
      ...(bypassRemaining !== undefined ? { bypassRemaining } : {}),
    };
  }

  /**
   * Creates or overwrites an object via `PUT /v1/ns/{ns}/object`.
   */
  async putObject(
    namespace: string,
    lookupKey: Uint8Array,
    powHeader: string | undefined,
    body: Uint8Array,
    options: ObjectWriteOptions = {},
  ): Promise<WriteResult & { created: boolean }> {
    throwIfAborted(options.signal);
    const headers: Record<string, string> = {
      'Content-Type': 'application/octet-stream',
      'X-KV-Key': encodeKey32(lookupKey),
    };
    applyAuthHeaders(headers, powHeader, options.bypassToken);
    if (options.deleteHash) {
      headers['X-KV-Delete-Hash'] = encodeKey32(options.deleteHash);
    }
    if (options.deleteToken) {
      headers['X-KV-Delete-Token'] = encodeKey32(options.deleteToken);
    }
    if (options.ttlSec !== undefined) {
      headers['X-KV-TTL'] = String(options.ttlSec);
    }

    const res = await this.fetchFn(`${this.baseUrl}/v1/ns/${encodeURIComponent(namespace)}/object`, {
      method: 'PUT',
      headers,
      body: toBufferSource(body),
      ...(options.signal ? { signal: options.signal } : {}),
    });
    if (!res.ok) {
      throw new RocketApiError(res.status, `PUT object failed with ${res.status}${await readApiErrorDetail(res)}`);
    }
    const bypassRemaining = parseBypassRemaining(res.headers.get('X-KV-Bypass-Remaining'));
    return {
      created: res.status === 201,
      expiresAt: parseExpiresAt(res.headers.get('X-KV-Expires-At')),
      ...(bypassRemaining !== undefined ? { bypassRemaining } : {}),
    };
  }

  /**
   * Deletes an object via `DELETE /v1/ns/{ns}/object`.
   */
  async deleteObject(
    namespace: string,
    lookupKey: Uint8Array,
    powHeader: string | undefined,
    deleteTokenOrOptions?: Uint8Array | { deleteToken?: Uint8Array; bypassToken?: string; signal?: AbortSignal },
    signal?: AbortSignal,
  ): Promise<void> {
    const opts =
      deleteTokenOrOptions instanceof Uint8Array
        ? { deleteToken: deleteTokenOrOptions }
        : (deleteTokenOrOptions ?? {});
    const effectiveSignal = signal ?? opts.signal;
    throwIfAborted(effectiveSignal);
    const headers: Record<string, string> = {
      'X-KV-Key': encodeKey32(lookupKey),
    };
    applyAuthHeaders(headers, powHeader, opts.bypassToken);
    if (opts.deleteToken) {
      headers['X-KV-Delete-Token'] = encodeKey32(opts.deleteToken);
    }

    const res = await this.fetchFn(`${this.baseUrl}/v1/ns/${encodeURIComponent(namespace)}/object`, {
      method: 'DELETE',
      headers,
      ...(effectiveSignal ? { signal: effectiveSignal } : {}),
    });
    if (!res.ok) {
      throw new RocketApiError(res.status, `DELETE object failed with ${res.status}${await readApiErrorDetail(res)}`);
    }
  }
}

function encodeKey32(bytes: Uint8Array): string {
  if (bytes.byteLength !== 32) {
    throw new Error(`Expected 32-byte key, got ${bytes.byteLength}`);
  }
  return base64UrlEncode(bytes);
}

export interface ObjectWriteOptions {
  deleteHash?: Uint8Array;
  deleteToken?: Uint8Array;
  ttlSec?: number;
  bypassToken?: string;
  signal?: AbortSignal;
}

export interface WriteResult {
  expiresAt: number;
  bypassRemaining?: number;
}

function applyAuthHeaders(
  headers: Record<string, string>,
  powHeader: string | undefined,
  bypassToken: string | undefined,
): void {
  if (bypassToken) {
    headers['X-KV-Bypass'] = bypassToken;
  } else if (powHeader) {
    headers['X-KV-PoW'] = powHeader;
  } else {
    throw new Error('Either powHeader or bypassToken must be provided');
  }
}

function parseBypassRemaining(header: string | null): number | undefined {
  if (!header) return undefined;
  const parsed = Number(header);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

function parseExpiresAt(header: string | null): number {
  if (!header) return 0;
  const parsed = Number(header);
  return Number.isFinite(parsed) ? parsed : 0;
}

const LOW_MEMORY_THRESHOLD_BYTES = 32 * 1024 * 1024;

export type CreateProgressStage = 'kdf' | 'oprf' | 'encrypt' | 'pow' | 'upload';

export interface CreateRocketShareOptions {
  client: RocketClient;
  payload: RocketPayload;
  /** Optional custom or pre-generated share ID; defaults to a fresh 80-bit Crockford ID. */
  shareId?: string;
  namespace?: string;
  ttlSec?: number;
  compress?: boolean;
  /** Pin `instance_id` in static builds to prevent server-side salt partitioning. */
  expectedInstanceId?: string;
  /** Force sequential KDF-then-encrypt to minimize peak RAM on mobile/iOS Safari. */
  lowMemory?: boolean;
  /** Optional PoW bypass token (`X-KV-Bypass`) to skip solving POST PoW. */
  bypassToken?: string;
  kdfOptions?: DerivePreKeyOptions;
  onProgress?: (stage: CreateProgressStage) => void;
  onPowProgress?: (progress: PowProgress) => void;
  signal?: AbortSignal;
}

export interface CreateRocketShareResult {
  shareId: string;
  expiresAt: number;
  bypassRemaining?: number;
  keys: DerivedKeys;
}

function estimatePayloadBytes(payload: RocketPayload): number {
  if (payload.type === 1) return payload.url.length * 3;
  let total = payload.message.length * 3;
  for (const att of payload.attachments) {
    total += att.name.length * 3 + att.data.byteLength;
  }
  return total;
}

/**
 * High-level share creation helper.
 * Runs Lane A (envelope pack + deflate-raw + Padmé + 16 MiB chunked AES-256-GCM)
 * concurrently with Lane B (GET /params + Argon2id + Blind RSA-3072 OPRF),
 * unless `lowMemory` is true or payload exceeds 32 MiB (in which case Argon2id
 * runs and terminates its Worker before encrypting to prevent mobile OOM).
 */
export async function createRocketShare(
  options: CreateRocketShareOptions,
): Promise<CreateRocketShareResult> {
  const namespace = options.namespace ?? 'rocket';
  const rawShareId = options.shareId ?? generateShareId(80);
  const normalizedShareId = normalizeShareId(rawShareId);
  const sequential =
    options.lowMemory === true ||
    (options.lowMemory !== false && estimatePayloadBytes(options.payload) > LOW_MEMORY_THRESHOLD_BYTES);

  const runLaneA = async () => {
    options.onProgress?.('encrypt');
    const packed = await packEnvelope(options.payload, options.compress ?? true);
    return encryptChunks(packed.padded, packed.flags);
  };

  const runLaneB = async () => {
    throwIfAborted(options.signal);
    const params = await options.client.fetchParams(namespace, options.expectedInstanceId, options.signal);
    throwIfAborted(options.signal);
    options.onProgress?.('kdf');
    const pre = await derivePreKey(normalizedShareId, params.instanceId, options.kdfOptions);
    throwIfAborted(options.signal);
    const h = await hashToOprfGroup(pre, params.instanceId, params.oprfKey);
    const { bBytes, r } = blindOprfInput(h, params.oprfKey);

    let oprfPowHeader: string | undefined;
    if (params.oprfKey.powBits > 0) {
      const keySlot = await sha256(bBytes);
      oprfPowHeader = (
        await solvePowAsync({
          namespace,
          op: 'O',
          keySlot,
          bits: params.oprfKey.powBits,
          instanceId: params.instanceId,
          powEpoch: params.powEpoch,
          sizeBucket: 10,
          clockOffsetSec: params.clockOffsetSec,
          ...(options.onPowProgress ? { onProgress: options.onPowProgress } : {}),
          ...(options.signal ? { signal: options.signal } : {}),
        })
      ).header;
    }

    throwIfAborted(options.signal);
    options.onProgress?.('oprf');
    const sBlindBytes = await options.client.evaluateOprf(
      bBytes,
      params.oprfKey.keyId,
      oprfPowHeader,
      options.signal,
    );
    const oprfOutput = unblindOprfOutput(sBlindBytes, r, h, params.oprfKey);
    const keys = await deriveMasterAndSubkeys(pre, oprfOutput, params.instanceId, namespace);
    return { params, keys };
  };

  let prepared;
  let laneB;
  if (sequential) {
    laneB = await runLaneB();
    throwIfAborted(options.signal);
    prepared = await runLaneA();
  } else {
    [prepared, laneB] = await Promise.all([runLaneA(), runLaneB()]);
  }

  throwIfAborted(options.signal);
  const wire = await finalizeEncryptedBlob(prepared, namespace, laneB.keys);
  let powHeader: string | undefined;
  if (!options.bypassToken) {
    options.onProgress?.('pow');
    const sizeBucket = sizeBucketForLength(wire.byteLength);
    const powBits = calculatePowBits('P', laneB.params.namespace.pow, sizeBucket);
    powHeader = (
      await solvePowAsync({
        namespace,
        op: 'P',
        keySlot: laneB.keys.lookupKey,
        bits: powBits,
        instanceId: laneB.params.instanceId,
        powEpoch: laneB.params.powEpoch,
        sizeBucket,
        clockOffsetSec: laneB.params.clockOffsetSec,
        ...(options.onPowProgress ? { onProgress: options.onPowProgress } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
      })
    ).header;
  }

  throwIfAborted(options.signal);
  const postOpts: ObjectWriteOptions = {};
  if (laneB.params.namespace.require_delete_hash) {
    postOpts.deleteHash = laneB.keys.deleteHash;
  }
  if (options.ttlSec !== undefined) {
    postOpts.ttlSec = options.ttlSec;
  }
  if (options.bypassToken) {
    postOpts.bypassToken = options.bypassToken;
  }
  if (options.signal) {
    postOpts.signal = options.signal;
  }

  options.onProgress?.('upload');
  const { expiresAt, bypassRemaining } = await options.client.postObject(
    namespace,
    laneB.keys.lookupKey,
    powHeader,
    wire,
    postOpts,
  );

  return {
    shareId: normalizedShareId,
    expiresAt,
    ...(bypassRemaining !== undefined ? { bypassRemaining } : {}),
    keys: laneB.keys,
  };
}
