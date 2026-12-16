import { argon2idFallback } from './argon2-fallback.ts';

export interface KdfWorkerRequest {
  password: Uint8Array;
  salt: Uint8Array;
  m: number;
  t: number;
  p: number;
  keyLen: number;
}

export type KdfEngineStatus = 'wasm' | 'js-fallback';

export type KdfWorkerResponse =
  | { ok: true; pre: Uint8Array<ArrayBuffer>; engine?: KdfEngineStatus }
  | { ok: false; error: string };

interface Argon2idWasmExports {
  memory: WebAssembly.Memory;
  argon2id_version: () => number;
  alloc: (len: number) => number;
  dealloc: (ptr: number, len: number) => void;
  zeroize: (ptr: number, len: number) => void;
  argon2id_hash: (
    pwdPtr: number,
    pwdLen: number,
    saltPtr: number,
    saltLen: number,
    tCost: number,
    mCost: number,
    parallelism: number,
    outPtr: number,
    outLen: number,
  ) => number;
}

type WasmRunner = (req: KdfWorkerRequest) => Promise<Uint8Array<ArrayBuffer>>;

let cachedWasmModule: Promise<WebAssembly.Instance> | undefined;

async function loadArgon2idWasm(): Promise<WebAssembly.Instance> {
  if (!cachedWasmModule) {
    cachedWasmModule = (async () => {
      const wasmUrl = new URL('./argon2id.wasm', import.meta.url);
      if (typeof WebAssembly.instantiateStreaming === 'function') {
        try {
          const res = await fetch(wasmUrl);
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const { instance } = await WebAssembly.instantiateStreaming(res, {});
          return instance;
        } catch (err) {
          console.warn('[rocket/kdf-worker] instantiateStreaming failed, retrying ArrayBuffer:', err);
        }
      }
      const res = await fetch(wasmUrl);
      if (!res.ok) throw new Error(`Failed to fetch argon2id.wasm: HTTP ${res.status}`);
      const buf = await res.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(buf, {});
      return instance;
    })().catch((err) => {
      cachedWasmModule = undefined;
      throw err;
    });
  }
  return cachedWasmModule;
}

/**
 * Executes `argon2id_hash` inside a compiled `rocket_argon2id_wasm.wasm` instance.
 * Re-reads `memory.buffer` after every `alloc` and `argon2id_hash` call in case
 * `memory.grow` detaches the previous `ArrayBuffer`, and always zeroizes + deallocs.
 */
export function runArgon2idWasmInstance(
  instance: WebAssembly.Instance,
  req: KdfWorkerRequest,
): Uint8Array<ArrayBuffer> {
  const exports = instance.exports as unknown as Argon2idWasmExports;
  if (exports.argon2id_version() !== 6) {
    throw new Error(`Unexpected Argon2id WASM ABI version: ${exports.argon2id_version()}`);
  }

  const pwdAllocLen = Math.max(1, req.password.byteLength);
  const saltAllocLen = Math.max(1, req.salt.byteLength);
  const outAllocLen = Math.max(1, req.keyLen);

  let pwdPtr = 0;
  let saltPtr = 0;
  let outPtr = 0;

  try {
    pwdPtr = exports.alloc(pwdAllocLen);
    if (pwdPtr === 0) throw new Error('WASM alloc failed for password');
    new Uint8Array(exports.memory.buffer).set(req.password, pwdPtr);

    saltPtr = exports.alloc(saltAllocLen);
    if (saltPtr === 0) throw new Error('WASM alloc failed for salt');
    new Uint8Array(exports.memory.buffer).set(req.salt, saltPtr);

    outPtr = exports.alloc(outAllocLen);
    if (outPtr === 0) throw new Error('WASM alloc failed for output');

    const rc = exports.argon2id_hash(
      pwdPtr,
      req.password.byteLength,
      saltPtr,
      req.salt.byteLength,
      req.t,
      req.m,
      req.p,
      outPtr,
      req.keyLen,
    );
    if (rc !== 0) {
      throw new Error(`argon2id_hash failed with code ${rc}`);
    }

    // Re-read memory.buffer after argon2id_hash in case memory.grow detached the previous buffer.
    return new Uint8Array(exports.memory.buffer).slice(outPtr, outPtr + req.keyLen);
  } finally {
    if (outPtr !== 0) {
      exports.zeroize(outPtr, outAllocLen);
      exports.dealloc(outPtr, outAllocLen);
    }
    if (saltPtr !== 0) {
      exports.zeroize(saltPtr, saltAllocLen);
      exports.dealloc(saltPtr, saltAllocLen);
    }
    if (pwdPtr !== 0) {
      exports.zeroize(pwdPtr, pwdAllocLen);
      exports.dealloc(pwdPtr, pwdAllocLen);
    }
  }
}

async function runArgon2id(
  req: KdfWorkerRequest,
): Promise<{ pre: Uint8Array<ArrayBuffer>; engine: KdfEngineStatus }> {
  const globalHook = (globalThis as { __rocketArgon2Wasm?: WasmRunner }).__rocketArgon2Wasm;
  if (typeof globalHook === 'function') {
    try {
      return { pre: await globalHook(req), engine: 'wasm' };
    } catch (err) {
      console.warn('[rocket/kdf-worker] global __rocketArgon2Wasm failed, falling back:', err);
    }
  }

  if (typeof WebAssembly === 'object' && typeof fetch === 'function') {
    try {
      const instance = await loadArgon2idWasm();
      return { pre: runArgon2idWasmInstance(instance, req), engine: 'wasm' };
    } catch (err) {
      console.warn('[rocket/kdf-worker] Argon2id WASM failed, falling back to JS:', err);
    }
  }

  return { pre: argon2idFallback(req), engine: 'js-fallback' };
}

// Dedicated Web Worker message loop.
if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
  self.onmessage = async (event: MessageEvent<KdfWorkerRequest>) => {
    try {
      const { pre, engine } = await runArgon2id(event.data);
      const response: KdfWorkerResponse = { ok: true, pre, engine };
      self.postMessage(response, { transfer: [pre.buffer] });
    } catch (err) {
      const response: KdfWorkerResponse = {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
      self.postMessage(response);
    }
  };
}
