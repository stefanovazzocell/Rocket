import { argon2idFallback } from './argon2-fallback.ts';
import { sha256, utf8Encode } from './encoding.ts';
import type { KdfEngineStatus, KdfWorkerRequest, KdfWorkerResponse } from './kdf-worker.ts';

export type { KdfEngineStatus };

export const ARGON2_MEMORY_KIB = 65536; // 64 MiB
export const ARGON2_TIME_COST = 3;
export const ARGON2_PARALLELISM = 1;
export const ARGON2_KEY_LEN = 32;

export type Argon2Engine = (req: KdfWorkerRequest) => Promise<Uint8Array<ArrayBuffer>> | Uint8Array<ArrayBuffer>;

let activeKdfEngine: KdfEngineStatus = typeof WebAssembly === 'object' ? 'wasm' : 'js-fallback';

/**
 * Returns the active/last-used Argon2id KDF engine (`'wasm'` or `'js-fallback'`).
 */
export function getKdfEngineStatus(): KdfEngineStatus {
  return activeKdfEngine;
}

export interface DerivePreKeyOptions {
  /** Override Worker creation (e.g. custom bundled worker URL). */
  workerFactory?: () => Worker;
  /** Set false to run in-process instead of a dedicated Worker. */
  useWorker?: boolean;
  /** Primary WASM Argon2id engine; falls back to pure-TS RFC 9106 if unavailable or throwing. */
  wasmEngine?: Argon2Engine;
}

/**
 * Derives the 16-byte Argon2id salt: `SHA-256("rocket-v6-kdf:" || instance_id)[0:16]`.
 */
export async function deriveKdfSalt(instanceId: string): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await sha256(utf8Encode(`rocket-v6-kdf:${instanceId}`));
  return digest.slice(0, 16);
}

/**
 * Derives the 32-byte `pre` key via Argon2id(m=65536 KiB, t=3, p=1, keyLen=32).
 *
 * When running in a browser with Workers enabled, runs inside a dedicated short-lived
 * Worker and calls `worker.terminate()` immediately after receiving `pre` so iOS Safari
 * reclaims the 64 MiB linear memory heap before file encryption or download.
 */
export async function derivePreKey(
  normalizedShareId: string,
  instanceId: string,
  options: DerivePreKeyOptions = {},
): Promise<Uint8Array<ArrayBuffer>> {
  const password = utf8Encode(normalizedShareId);
  const salt = await deriveKdfSalt(instanceId);
  const req: KdfWorkerRequest = {
    password,
    salt,
    m: ARGON2_MEMORY_KIB,
    t: ARGON2_TIME_COST,
    p: ARGON2_PARALLELISM,
    keyLen: ARGON2_KEY_LEN,
  };

  const shouldUseWorker =
    options.useWorker ?? (typeof Worker !== 'undefined' || options.workerFactory !== undefined);

  if (shouldUseWorker) {
    let worker: Worker | undefined;
    try {
      const workerFile = import.meta.url.endsWith('.ts') ? './kdf-worker.ts' : './kdf-worker.js';
      worker = options.workerFactory
        ? options.workerFactory()
        : new Worker(new URL(workerFile, import.meta.url), { type: 'module' });
      return await runInWorker(worker, req);
    } catch (err) {
      if (err instanceof KdfWorkerOutputError) {
        throw err;
      }
      // Fall back to in-process Argon2id if Worker creation or loading fails.
    } finally {
      // Immediately terminate so mobile browsers reclaim the 64 MiB heap.
      worker?.terminate();
    }
  }

  if (options.wasmEngine) {
    try {
      const pre = await options.wasmEngine(req);
      activeKdfEngine = 'wasm';
      return pre;
    } catch {
      // Fall back to pure-TS Argon2id when WASM is blocked.
    }
  }

  activeKdfEngine = 'js-fallback';
  return argon2idFallback(req);
}

class KdfWorkerOutputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KdfWorkerOutputError';
  }
}

function runInWorker(worker: Worker, req: KdfWorkerRequest): Promise<Uint8Array<ArrayBuffer>> {
  return new Promise((resolve, reject) => {
    worker.onmessage = (event: MessageEvent<KdfWorkerResponse>) => {
      const msg = event.data;
      if (msg.ok) {
        if (!(msg.pre instanceof Uint8Array) || msg.pre.byteLength !== ARGON2_KEY_LEN) {
          reject(
            new KdfWorkerOutputError(
              `Invalid KDF worker output length: expected ${ARGON2_KEY_LEN} bytes`,
            ),
          );
          return;
        }
        if (msg.engine) {
          activeKdfEngine = msg.engine;
        }
        resolve(msg.pre);
      } else {
        reject(new Error(msg.error));
      }
    };
    worker.onerror = (event: ErrorEvent) => {
      reject(new Error(event.message || 'KDF worker failed'));
    };
    worker.postMessage(req);
  });
}
