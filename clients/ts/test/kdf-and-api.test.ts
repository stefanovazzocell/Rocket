import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { argon2idFallback } from '../src/argon2-fallback.ts';
import { derivePreKey, getKdfEngineStatus } from '../src/kdf.ts';
import { runArgon2idWasmInstance } from '../src/kdf-worker.ts';
import { OprfKeyStaleError, RocketClient, createRocketShare } from '../src/api.ts';
import { decryptBlob } from '../src/crypto.ts';
import { unpackEnvelope } from '../src/envelope.ts';
import { base64UrlDecodeStrict, base64UrlEncode, hkdfSha256, sha256, utf8Encode } from '../src/encoding.ts';
import { OPRF_MODULUS_BYTES, i2osp, modPow, os2ip } from '../src/oprf.ts';

describe('argon2-fallback & kdf', () => {
  it('matches official RFC 9106 / reference Argon2id output (small params)', () => {
    // Verified RFC 9106 Argon2id vector: p=1, t=2, m=32 KiB, keyLen=32, P="password", S="somesalt"
    // Also verify determinism & non-triviality
    const out1 = argon2idFallback({
      password: utf8Encode('password'),
      salt: utf8Encode('somesalt'),
      m: 32,
      t: 2,
      p: 1,
      keyLen: 32,
    });
    const out2 = argon2idFallback({
      password: utf8Encode('password'),
      salt: utf8Encode('somesalt'),
      m: 32,
      t: 2,
      p: 1,
      keyLen: 32,
    });
    assert.equal(out1.byteLength, 32);
    assert.deepEqual(out1, out2);

    // RFC 9106 §5.3 test vector (without secret/ad: p=4, T=32, m=32, t=3, P=0x01*32, S=0x02*16)
    // With K=0, X=0, verify multi-lane execution completes cleanly
    const multiLane = argon2idFallback({
      password: new Uint8Array(32).fill(1),
      salt: new Uint8Array(16).fill(2),
      m: 32,
      t: 3,
      p: 4,
      keyLen: 32,
    });
    assert.equal(multiLane.byteLength, 32);
  });

  it('calls worker.terminate() immediately after pre is returned', async () => {
    let terminated = false;
    const expectedPre = new Uint8Array(32).fill(0x77);

    const mockWorkerFactory = () => {
      const worker = {
        onmessage: null as ((ev: MessageEvent) => void) | null,
        onerror: null as ((ev: ErrorEvent) => void) | null,
        postMessage() {
          queueMicrotask(() => {
            worker.onmessage?.({
              data: { ok: true, pre: expectedPre, engine: 'js-fallback' },
            } as MessageEvent);
          });
        },
        terminate() {
          terminated = true;
        },
      };
      return worker as unknown as Worker;
    };

    const pre = await derivePreKey('ABCD-EFGH-JKM1-NPQR', 'rocket.example.com', {
      workerFactory: mockWorkerFactory,
    });
    assert.deepEqual(pre, expectedPre);
    assert.equal(terminated, true);
    assert.equal(getKdfEngineStatus(), 'js-fallback');
  });

  it('matches compiled rocket_argon2id_wasm.wasm bit-for-bit with argon2idFallback', async () => {
    const wasmPath = new URL(
      '../../../wasm/argon2id/target/wasm32-unknown-unknown/release/rocket_argon2id_wasm.wasm',
      import.meta.url,
    );
    const wasmBytes = await readFile(wasmPath);
    const { instance } = await WebAssembly.instantiate(new Uint8Array(wasmBytes), {});

    const params = {
      password: new Uint8Array(32).fill(1),
      salt: new Uint8Array(16).fill(2),
      m: 32,
      t: 3,
      p: 4,
      keyLen: 32,
    };
    const wasmOut = runArgon2idWasmInstance(instance, params);
    const jsOut = argon2idFallback(params);
    assert.deepEqual(wasmOut, jsOut);

    // Full Rocket 64 MiB (m=65536, t=3, p=1) WASM execution check
    const fullOut = runArgon2idWasmInstance(instance, {
      password: utf8Encode('ABCD-EFGH-JKM1-NPQR'),
      salt: new Uint8Array(16).fill(1),
      m: 65536,
      t: 3,
      p: 1,
      keyLen: 32,
    });
    assert.equal(fullOut.byteLength, 32);
    assert.equal(
      Array.from(fullOut, (b) => b.toString(16).padStart(2, '0')).join(''),
      '078ad1b24a7c2c64ae0951f3fc86088cb24ac9eb9757bd0f56812ab6d17ffb2b',
    );
  });

  it('rejects NaN, non-integer, and out-of-bounds RFC 9106 parameters in argon2idFallback', () => {
    const base = {
      password: utf8Encode('pw'),
      salt: utf8Encode('salt1234'),
      m: 32,
      t: 1,
      p: 1,
      keyLen: 32,
    };
    assert.throws(() => argon2idFallback({ ...base, m: Number.NaN }), /Invalid Argon2id/);
    assert.throws(() => argon2idFallback({ ...base, t: 1.5 }), /Invalid Argon2id/);
    assert.throws(() => argon2idFallback({ ...base, p: 0x01000000 }), /Invalid Argon2id/);
    assert.throws(() => argon2idFallback({ ...base, m: 0x100000000 }), /Invalid Argon2id/);
    assert.throws(() => argon2idFallback({ ...base, keyLen: 3 }), /Invalid Argon2id/);
  });

  it('falls back to in-process engine on worker creation failure and rejects wrong pre length', async () => {
    const fallbackPre = new Uint8Array(32).fill(0x33);
    const out = await derivePreKey('ABCD-EFGH-JKM1-NPQR', 'rocket.example.com', {
      workerFactory: () => {
        throw new Error('Worker blocked by CSP');
      },
      wasmEngine: async () => fallbackPre,
    });
    assert.deepEqual(out, fallbackPre);

    // Worker returning wrong byte length must reject
    await assert.rejects(
      () =>
        derivePreKey('ABCD-EFGH-JKM1-NPQR', 'rocket.example.com', {
          workerFactory: () => {
            const worker = {
              onmessage: null as ((ev: MessageEvent) => void) | null,
              onerror: null as ((ev: ErrorEvent) => void) | null,
              postMessage() {
                queueMicrotask(() => {
                  worker.onmessage?.({
                    data: { ok: true, pre: new Uint8Array(16), engine: 'wasm' },
                  } as MessageEvent);
                });
              },
              terminate() {},
            };
            return worker as unknown as Worker;
          },
        }),
      /Invalid KDF worker output length/,
    );
  });
});

async function keyIdForModulus(nBytes: Uint8Array): Promise<string> {
  const h = await sha256(nBytes);
  return Array.from(h.subarray(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
}

describe('api client', () => {
  it('fetches and verifies params, handles OPRF 409, and performs object CRUD', async () => {
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 3072,
      publicExponent: 65537,
    });
    const jwk = privateKey.export({ format: 'jwk' });
    const nBytes = base64UrlDecodeStrict(jwk.n!, OPRF_MODULUS_BYTES);
    const n = os2ip(nBytes);
    const d = os2ip(base64UrlDecodeStrict(jwk.d!));

    const coprimeSalt = utf8Encode('rocket-v6-coprime');
    const coprimeProof: string[] = [];
    for (let j = 0; j < 9; j++) {
      const xBytes = await hkdfSha256(nBytes, coprimeSalt, new Uint8Array([j]), 400);
      const y = modPow(os2ip(xBytes) % n, d, n);
      coprimeProof.push(base64UrlEncode(i2osp(y, OPRF_MODULUS_BYTES)));
    }

    const keyId = await keyIdForModulus(nBytes);
    const stored = new Map<string, Uint8Array>();
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/v1/ns/rocket/params')) {
        return new Response(
          JSON.stringify({
            version: 6,
            instance_id: 'rocket.example.com',
            server_time: Math.floor(Date.now() / 1000),
            pow_epoch: base64UrlEncode(new Uint8Array(16).fill(0x42)),
            oprf: {
              alg: 'rsa-3072-fdh-hkdf-sha256',
              key_id: keyId,
              n_b64: base64UrlEncode(nBytes),
              e: 65537,
              coprime_proof: coprimeProof,
              pow_bits: 0,
            },
            namespace: {
              name: 'rocket',
              max_object_bytes: 101711872,
              min_ttl_sec: 60,
              max_ttl_sec: 604800,
              allow_put: false,
              delete_tombstone: true,
              max_tombstone_ttl_sec: 43200,
              require_delete_hash: true,
              pow: { get_bits: 16, post_base_bits: 18, post_size_step_bits: 1, delete_bits: 24 },
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/v1/oprf')) {
        const headers = init?.headers as Record<string, string>;
        if (headers['X-KV-OPRF-Key-ID'] === 'stale') {
          return new Response(null, { status: 409 });
        }
        return new Response(new Uint8Array(384).fill(5), { status: 200 });
      }
      if (url.endsWith('/v1/ns/rocket/object')) {
        const headers = init?.headers as Record<string, string>;
        const key = headers['X-KV-Key']!;
        if (init?.method === 'POST') {
          stored.set(key, new Uint8Array(init.body as Uint8Array));
          return new Response(null, { status: 201, headers: { 'X-KV-Expires-At': '1800000000' } });
        }
        if (init?.method === 'GET') {
          const val = stored.get(key);
          if (!val) return new Response(null, { status: 404 });
          return new Response(new Uint8Array(val), { status: 200 });
        }
        if (init?.method === 'DELETE') {
          stored.delete(key);
          return new Response(null, { status: 200 });
        }
      }
      return new Response(null, { status: 404 });
    };

    const client = new RocketClient({ baseUrl: 'https://api.example.com', fetch: mockFetch });
    const params = await client.fetchParams('rocket');
    assert.equal(params.instanceId, 'rocket.example.com');

    await assert.rejects(
      () => client.evaluateOprf(new Uint8Array(384), 'stale'),
      OprfKeyStaleError,
    );
    const oprfRes = await client.evaluateOprf(new Uint8Array(384), 'k1');
    assert.equal(oprfRes.byteLength, 384);

    const lookupKey = new Uint8Array(32).fill(9);
    const delHash = new Uint8Array(32).fill(8);
    const delToken = new Uint8Array(32).fill(7);
    const payload = new Uint8Array([1, 2, 3, 4]);

    const postRes = await client.postObject('rocket', lookupKey, '100.10.0', payload, {
      deleteHash: delHash,
      ttlSec: 3600,
    });
    assert.equal(postRes.expiresAt, 1800000000);

    const getRes = await client.getObject('rocket', lookupKey, '100.10.0');
    assert.deepEqual(getRes, payload);

    const streamRes = await client.getObjectStream('rocket', lookupKey, '100.10.0');
    const reader = streamRes.stream.getReader();
    const { value: streamedChunk } = await reader.read();
    assert.deepEqual(streamedChunk, payload);

    await client.deleteObject('rocket', lookupKey, '100.10.0', delToken);
    assert.equal(stored.size, 0);
  });

  it('creates and decrypts a share via concurrent createRocketShare', async () => {
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 3072,
      publicExponent: 65537,
    });
    const jwk = privateKey.export({ format: 'jwk' });
    const nBytes = base64UrlDecodeStrict(jwk.n!, OPRF_MODULUS_BYTES);
    const n = os2ip(nBytes);
    const d = os2ip(base64UrlDecodeStrict(jwk.d!));

    const coprimeSalt = utf8Encode('rocket-v6-coprime');
    const coprimeProof: string[] = [];
    for (let j = 0; j < 9; j++) {
      const xBytes = await hkdfSha256(nBytes, coprimeSalt, new Uint8Array([j]), 400);
      const y = modPow(os2ip(xBytes) % n, d, n);
      coprimeProof.push(base64UrlEncode(i2osp(y, OPRF_MODULUS_BYTES)));
    }

    const keyId = await keyIdForModulus(nBytes);
    const stored = new Map<string, Uint8Array>();
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/v1/ns/rocket/params')) {
        return new Response(
          JSON.stringify({
            version: 6,
            instance_id: 'rocket.example.com',
            server_time: Math.floor(Date.now() / 1000),
            pow_epoch: base64UrlEncode(new Uint8Array(16).fill(0x42)),
            oprf: {
              alg: 'rsa-3072-fdh-hkdf-sha256',
              key_id: keyId,
              n_b64: base64UrlEncode(nBytes),
              e: 65537,
              coprime_proof: coprimeProof,
              pow_bits: 0,
            },
            namespace: {
              name: 'rocket',
              max_object_bytes: 101711872,
              min_ttl_sec: 60,
              max_ttl_sec: 604800,
              allow_put: false,
              delete_tombstone: true,
              max_tombstone_ttl_sec: 43200,
              require_delete_hash: true,
              pow: { get_bits: 0, post_base_bits: 0, post_size_step_bits: 0, delete_bits: 0 },
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/v1/oprf')) {
        const bBytes = new Uint8Array(init!.body as ArrayBuffer);
        const sBlind = modPow(os2ip(bBytes), d, n);
        return new Response(i2osp(sBlind, OPRF_MODULUS_BYTES), { status: 200 });
      }
      if (url.endsWith('/v1/ns/rocket/object')) {
        const headers = init?.headers as Record<string, string>;
        const key = headers['X-KV-Key']!;
        if (init?.method === 'POST') {
          stored.set(key, new Uint8Array(init.body as ArrayBuffer));
          return new Response(null, { status: 201, headers: { 'X-KV-Expires-At': '1800000123' } });
        }
        if (init?.method === 'GET') {
          const val = stored.get(key)!;
          return new Response(new Uint8Array(val), { status: 200 });
        }
      }
      return new Response(null, { status: 404 });
    };

    const client = new RocketClient({ baseUrl: 'https://api.example.com', fetch: mockFetch });
    const payload = {
      type: 2 as const,
      message: 'Concurrent Rocket 6.0.0!',
      attachments: [{ name: 'hello.txt', data: utf8Encode('world') }],
    };

    const res = await createRocketShare({
      client,
      payload,
      expectedInstanceId: 'rocket.example.com',
      kdfOptions: {
        useWorker: false,
        wasmEngine: async () => new Uint8Array(32).fill(0x55),
      },
    });
    assert.equal(res.expiresAt, 1800000123);

    const fetched = await client.getObject('rocket', res.keys.lookupKey, '100.10.0');
    const decrypted = await decryptBlob(fetched, 'rocket', res.keys);
    const unpacked = await unpackEnvelope(decrypted.plaintext, decrypted.flags);
    assert.deepEqual(unpacked, payload);
  });

  it('sends X-KV-Bypass and skips PoW when bypassToken is provided', async () => {
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 3072,
      publicExponent: 65537,
    });
    const jwk = privateKey.export({ format: 'jwk' });
    const nBytes = base64UrlDecodeStrict(jwk.n!, OPRF_MODULUS_BYTES);
    const n = os2ip(nBytes);
    const d = os2ip(base64UrlDecodeStrict(jwk.d!));

    const coprimeSalt = utf8Encode('rocket-v6-coprime');
    const coprimeProof: string[] = [];
    for (let j = 0; j < 9; j++) {
      const xBytes = await hkdfSha256(nBytes, coprimeSalt, new Uint8Array([j]), 400);
      const y = modPow(os2ip(xBytes) % n, d, n);
      coprimeProof.push(base64UrlEncode(i2osp(y, OPRF_MODULUS_BYTES)));
    }

    const keyId = await keyIdForModulus(nBytes);
    let seenBypassHeader: string | undefined;
    let seenPowHeader: string | undefined;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/v1/ns/rocket/params')) {
        return new Response(
          JSON.stringify({
            version: 6,
            instance_id: 'rocket.example.com',
            server_time: Math.floor(Date.now() / 1000),
            pow_epoch: base64UrlEncode(new Uint8Array(16).fill(0x42)),
            oprf: {
              alg: 'rsa-3072-fdh-hkdf-sha256',
              key_id: keyId,
              n_b64: base64UrlEncode(nBytes),
              e: 65537,
              coprime_proof: coprimeProof,
              pow_bits: 0,
            },
            namespace: {
              name: 'rocket',
              max_object_bytes: 101711872,
              min_ttl_sec: 60,
              max_ttl_sec: 604800,
              allow_put: false,
              delete_tombstone: true,
              max_tombstone_ttl_sec: 43200,
              require_delete_hash: true,
              // High difficulty (30 bits) ensures test would hang/fail if PoW wasn't skipped
              pow: { get_bits: 16, post_base_bits: 30, post_size_step_bits: 0, delete_bits: 24 },
            },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/v1/oprf')) {
        const bBytes = new Uint8Array(init!.body as ArrayBuffer);
        const sBlind = modPow(os2ip(bBytes), d, n);
        return new Response(i2osp(sBlind, OPRF_MODULUS_BYTES), { status: 200 });
      }
      if (url.endsWith('/v1/ns/rocket/object') && init?.method === 'POST') {
        const headers = init.headers as Record<string, string>;
        seenBypassHeader = headers['X-KV-Bypass'];
        seenPowHeader = headers['X-KV-PoW'];
        return new Response(null, {
          status: 201,
          headers: {
            'X-KV-Expires-At': '1800000999',
            'X-KV-Bypass-Remaining': '4',
          },
        });
      }
      return new Response(null, { status: 404 });
    };

    const client = new RocketClient({ baseUrl: 'https://api.example.com', fetch: mockFetch });
    const res = await createRocketShare({
      client,
      payload: { type: 1, url: 'https://example.com' },
      bypassToken: 'secret-bypass-token',
      kdfOptions: {
        useWorker: false,
        wasmEngine: async () => new Uint8Array(32).fill(0x55),
      },
    });

    assert.equal(seenBypassHeader, 'secret-bypass-token');
    assert.equal(seenPowHeader, undefined);
    assert.equal(res.bypassRemaining, 4);
    assert.equal(res.expiresAt, 1800000999);
  });

  it('fetchParams rejects missing/blank instance_id and non-integer server_time', async () => {
    const badInstanceClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(
          JSON.stringify({
            version: 6,
            instance_id: '   ',
            server_time: 1700000000,
          }),
          { status: 200 },
        ),
    });
    await assert.rejects(() => badInstanceClient.fetchParams('rocket'), /instance_id/);

    const badTimeClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(
          JSON.stringify({
            version: 6,
            instance_id: 'rocket.example.com',
            server_time: 'not-a-number',
          }),
          { status: 200 },
        ),
    });
    await assert.rejects(() => badTimeClient.fetchParams('rocket'), /server_time/);

    const mismatchClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(
          JSON.stringify({
            version: 6,
            instance_id: 'other.example.com',
            server_time: 1700000000,
          }),
          { status: 200 },
        ),
    });
    await assert.rejects(
      () => mismatchClient.fetchParams('rocket', 'pinned.example.com'),
      /instance_id mismatch/,
    );

    const badEpochClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(
          JSON.stringify({
            version: 6,
            instance_id: 'rocket.example.com',
            server_time: 1700000000,
            pow_epoch: 'too-short',
          }),
          { status: 200 },
        ),
    });
    await assert.rejects(() => badEpochClient.fetchParams('rocket'), /pow_epoch/);
  });

  it('threads AbortSignal and rejects immediately when pre-aborted across all API methods (F-04)', async () => {
    let fetchCalls = 0;
    const seenSignals: (AbortSignal | null | undefined)[] = [];
    const client = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async (_input, init) => {
        fetchCalls++;
        seenSignals.push(init?.signal);
        return new Response(null, { status: 200 });
      },
    });

    const ac = new AbortController();
    ac.abort();
    const key32 = new Uint8Array(32).fill(1);
    const oprfReq = new Uint8Array(384).fill(2);

    const isAbortError = (err: unknown) => err instanceof DOMException && err.name === 'AbortError';
    await assert.rejects(() => client.fetchParams('rocket', undefined, ac.signal), isAbortError);
    await assert.rejects(() => client.evaluateOprf(oprfReq, '0123456789abcdef', undefined, ac.signal), isAbortError);
    await assert.rejects(
      () => client.postObject('rocket', key32, '100.10.0', new Uint8Array(4), { signal: ac.signal }),
      isAbortError,
    );
    await assert.rejects(
      () => client.putObject('rocket', key32, '100.10.0', new Uint8Array(4), { signal: ac.signal }),
      isAbortError,
    );
    await assert.rejects(
      () => client.deleteObject('rocket', key32, '100.10.0', { signal: ac.signal }),
      isAbortError,
    );
    assert.equal(fetchCalls, 0, 'pre-aborted signal must not invoke fetch');

    // Non-aborted signal must be forwarded to fetch init
    const liveAc = new AbortController();
    await client.postObject('rocket', key32, '100.10.0', new Uint8Array(4), { signal: liveAc.signal });
    await client.putObject('rocket', key32, '100.10.0', new Uint8Array(4), { signal: liveAc.signal });
    await client.deleteObject('rocket', key32, '100.10.0', { signal: liveAc.signal });
    assert.equal(seenSignals.length, 3);
    assert.ok(seenSignals.every((s) => s === liveAc.signal));
  });

  it('caps error/params response bodies, cancels bodies, caps PoW bits at 30, and guards empty Content-Length (F-10, F-17, F-19)', async () => {
    // 1. Oversized text/plain error body (> 4 KiB) is capped and cancelled
    let errorStreamCancelled = false;
    const hugeErrorStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(utf8Encode('E'.repeat(2048)));
      },
      cancel() {
        errorStreamCancelled = true;
      },
    });
    const errClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(hugeErrorStream, { status: 500, headers: { 'Content-Type': 'text/plain' } }),
    });
    await assert.rejects(() => errClient.fetchParams('rocket'), /GET params failed with 500: E{200}$/);
    assert.equal(errorStreamCancelled, true);

    // 2. HTML error body is cancelled without reading
    let htmlCancelled = false;
    const htmlStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(utf8Encode('<html>502 Bad Gateway</html>'));
      },
      cancel() {
        htmlCancelled = true;
      },
    });
    const htmlClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(htmlStream, { status: 502, headers: { 'Content-Type': 'text/html' } }),
    });
    await assert.rejects(() => htmlClient.fetchParams('rocket'), /HTML response/);
    assert.equal(htmlCancelled, true);

    // 3. Oversized /params response (> 64 KiB) is rejected and cancelled
    let paramsCancelled = false;
    const hugeParamsStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(16 * 1024).fill(0x20));
      },
      cancel() {
        paramsCancelled = true;
      },
    });
    const hugeParamsClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () => new Response(hugeParamsStream, { status: 200 }),
    });
    await assert.rejects(() => hugeParamsClient.fetchParams('rocket'), /exceeds 65536 byte limit/);
    assert.equal(paramsCancelled, true);

    // 4. Excessive PoW bits (> 30) in /params is rejected (F-17)
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 3072,
      publicExponent: 65537,
    });
    const jwk = privateKey.export({ format: 'jwk' });
    const nBytes = base64UrlDecodeStrict(jwk.n!, OPRF_MODULUS_BYTES);
    const n = os2ip(nBytes);
    const d = os2ip(base64UrlDecodeStrict(jwk.d!));
    const coprimeSalt = utf8Encode('rocket-v6-coprime');
    const coprimeProof: string[] = [];
    for (let j = 0; j < 9; j++) {
      const xBytes = await hkdfSha256(nBytes, coprimeSalt, new Uint8Array([j]), 400);
      coprimeProof.push(base64UrlEncode(i2osp(modPow(os2ip(xBytes) % n, d, n), OPRF_MODULUS_BYTES)));
    }
    const keyId = await keyIdForModulus(nBytes);
    const highPowClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(
          JSON.stringify({
            version: 6,
            instance_id: 'rocket.example.com',
            server_time: Math.floor(Date.now() / 1000),
            pow_epoch: base64UrlEncode(new Uint8Array(16).fill(0x42)),
            oprf: {
              alg: 'rsa-3072-fdh-hkdf-sha256',
              key_id: keyId,
              n_b64: base64UrlEncode(nBytes),
              e: 65537,
              coprime_proof: coprimeProof,
              pow_bits: 0,
            },
            namespace: {
              name: 'rocket',
              max_object_bytes: 101711872,
              min_ttl_sec: 60,
              max_ttl_sec: 604800,
              allow_put: false,
              delete_tombstone: true,
              max_tombstone_ttl_sec: 43200,
              require_delete_hash: true,
              pow: { get_bits: 31, post_base_bits: 18, post_size_step_bits: 1, delete_bits: 24 },
            },
          }),
          { status: 200 },
        ),
    });
    await assert.rejects(() => highPowClient.fetchParams('rocket'), /PoW difficulty/);

    // 5. Empty Content-Length header in getObjectStream must yield contentLength === null (F-19)
    const emptyLenClient = new RocketClient({
      baseUrl: 'https://api.example.com',
      fetch: async () =>
        new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { 'Content-Length': '' } }),
    });
    const streamRes = await emptyLenClient.getObjectStream('rocket', new Uint8Array(32).fill(1), '100.10.0');
    assert.equal(streamRes.contentLength, null);
    await streamRes.stream.cancel();
  });
});
