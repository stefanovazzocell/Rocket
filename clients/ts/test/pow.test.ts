import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { sha256, utf8Encode } from '../src/encoding.ts';
import {
  buildPowInput,
  calculatePowBits,
  hasLeadingZeroBits,
  sha256Sync,
  sizeBucketForLength,
  solvePow,
  solvePowAsync,
} from '../src/pow.ts';

describe('pow', () => {
  it('matches WebCrypto SHA-256 across block boundaries', async () => {
    const lengths = [0, 1, 55, 56, 64, 71, 128, 300];
    for (const len of lengths) {
      const data = new Uint8Array(len);
      for (let i = 0; i < len; i++) data[i] = (i * 31) & 0xff;
      const syncDigest = sha256Sync(data);
      const webDigest = await sha256(data);
      assert.deepEqual(syncDigest, webDigest, `mismatch at length ${len}`);
    }
  });

  it('computes size_bucket and exact difficulty formulas', () => {
    assert.equal(sizeBucketForLength(0), 10);
    assert.equal(sizeBucketForLength(1024), 10);
    assert.equal(sizeBucketForLength(1025), 11);
    assert.equal(sizeBucketForLength(256 * 1024), 18);
    assert.equal(sizeBucketForLength(96 * 1024 * 1024), 27);
    assert.throws(() => sizeBucketForLength(128 * 1024 * 1024 + 1));

    const policy = {
      get_bits: 16,
      post_base_bits: 18,
      post_size_step_bits: 1,
      delete_bits: 24,
    };
    assert.equal(calculatePowBits('G', policy, 10), 16);
    assert.equal(calculatePowBits('P', policy, 18), 18);
    assert.equal(calculatePowBits('P', policy, 27), 22);
    assert.equal(calculatePowBits('D', policy, 10), 24);
    assert.equal(calculatePowBits('U', policy, 18), 24);
    assert.equal(calculatePowBits('O', policy, 10, 12), 12);
  });

  it('solves a 10-bit Hashcash PoW and verifies the 95-byte input digest', async () => {
    const keySlot = await sha256(utf8Encode('test-key'));
    const instanceId = 'rkt.one';
    const powEpoch = new Uint8Array(16).fill(0xab);
    const sol = solvePow({
      namespace: 'rocket',
      op: 'G',
      keySlot,
      bits: 10,
      instanceId,
      powEpoch,
      sizeBucket: 10,
      clockOffsetSec: 0,
    });

    assert.match(sol.header, /^\d+\.10\.[0-9a-f]{1,16}$/);
    const input = buildPowInput('rocket', 'G', keySlot, sol.timestampSec, sol.sizeBucket, instanceId, powEpoch, sol.nonce);
    assert.equal(input.byteLength, 95);
    const digest = await sha256(input);
    assert.equal(hasLeadingZeroBits(digest, 10), true);

    // Changing instanceId or powEpoch changes the input digest (blocks cross-instance / wrong-epoch replay)
    const otherInstInput = buildPowInput('rocket', 'G', keySlot, sol.timestampSec, sol.sizeBucket, 'other.example', powEpoch, sol.nonce);
    assert.ok(otherInstInput.some((b, i) => b !== input[i]));
    const otherEpochInput = buildPowInput('rocket', 'G', keySlot, sol.timestampSec, sol.sizeBucket, instanceId, new Uint8Array(16).fill(0xcd), sol.nonce);
    assert.ok(otherEpochInput.some((b, i) => b !== input[i]));
  });

  it('solvePowAsync supports workerFactory and terminates worker on completion and AbortSignal', async () => {
    const keySlot = await sha256(utf8Encode('async-pow-key'));
    const instanceId = 'rkt.one';
    const powEpoch = new Uint8Array(16).fill(0x22);
    let terminatedCount = 0;

    const okFactory = () => {
      const worker = {
        onmessage: null as ((ev: MessageEvent) => void) | null,
        onerror: null as ((ev: ErrorEvent) => void) | null,
        postMessage(req: Parameters<typeof solvePow>[0]) {
          queueMicrotask(() => {
            const result = solvePow(req);
            worker.onmessage?.({ data: { ok: true, result } } as MessageEvent);
          });
        },
        terminate() {
          terminatedCount++;
        },
      };
      return worker as unknown as Worker;
    };

    const sol = await solvePowAsync({
      namespace: 'rocket',
      op: 'G',
      keySlot,
      bits: 8,
      instanceId,
      powEpoch,
      workerFactory: okFactory,
    });
    assert.match(sol.header, /^\d+\.10\.[0-9a-f]{1,16}$/);
    assert.equal(terminatedCount, 1);

    // Worker progress forwarding
    let sawProgress = false;
    const progressFactory = () => {
      const worker = {
        onmessage: null as ((ev: MessageEvent) => void) | null,
        onerror: null as ((ev: ErrorEvent) => void) | null,
        postMessage(req: Parameters<typeof solvePow>[0]) {
          queueMicrotask(() => {
            worker.onmessage?.({
              data: { progress: { hashes: 65536, expected: 256 } },
            } as MessageEvent);
            const result = solvePow(req);
            worker.onmessage?.({ data: { ok: true, result } } as MessageEvent);
          });
        },
        terminate() {
          terminatedCount++;
        },
      };
      return worker as unknown as Worker;
    };

    const solWithProg = await solvePowAsync({
      namespace: 'rocket',
      op: 'G',
      keySlot,
      bits: 8,
      instanceId,
      powEpoch,
      workerFactory: progressFactory,
      onProgress: (p) => {
        if (p.hashes === 65536 && p.expected === 256) sawProgress = true;
      },
    });
    assert.match(solWithProg.header, /^\d+\.10\.[0-9a-f]{1,16}$/);
    assert.equal(sawProgress, true);
    assert.equal(terminatedCount, 2);

    // AbortSignal terminates worker immediately
    const ac = new AbortController();
    const slowFactory = () => {
      const worker = {
        onmessage: null as ((ev: MessageEvent) => void) | null,
        onerror: null as ((ev: ErrorEvent) => void) | null,
        postMessage() {
          // Never resolves on its own
        },
        terminate() {
          terminatedCount++;
        },
      };
      return worker as unknown as Worker;
    };

    const pending = solvePowAsync({
      namespace: 'rocket',
      op: 'D',
      keySlot,
      bits: 24,
      instanceId,
      powEpoch,
      signal: ac.signal,
      workerFactory: slowFactory,
    });
    ac.abort();
    await assert.rejects(pending, /aborted/);
    assert.equal(terminatedCount, 3);
  });

  it('validates keySlot/sizeBucket/instanceId/powEpoch and samples random 64-bit nonce when bits === 0', async () => {
    const keySlot = await sha256(utf8Encode('zero-bits-key'));
    const instanceId = 'rkt.one';
    const powEpoch = new Uint8Array(16).fill(0x33);
    assert.throws(
      () => solvePow({ namespace: 'rocket', op: 'G', keySlot: new Uint8Array(16), bits: 0, instanceId, powEpoch }),
      /keySlot must be 32 bytes/,
    );
    assert.throws(
      () => solvePow({ namespace: 'rocket', op: 'P', keySlot, bits: 0, instanceId, powEpoch, sizeBucket: 9 }),
      /sizeBucket must be an integer/,
    );
    assert.throws(
      () => solvePow({ namespace: 'rocket', op: 'G', keySlot, bits: 0, instanceId: '  ', powEpoch }),
      /instanceId must be a non-empty string/,
    );
    assert.throws(
      () => solvePow({ namespace: 'rocket', op: 'G', keySlot, bits: 0, instanceId, powEpoch: new Uint8Array(8) }),
      /powEpoch must be 16 bytes/,
    );

    const s1 = solvePow({ namespace: 'rocket', op: 'G', keySlot, bits: 0, instanceId, powEpoch });
    const s2 = solvePow({ namespace: 'rocket', op: 'G', keySlot, bits: 0, instanceId, powEpoch });
    assert.match(s1.header, /^\d+\.10\.[0-9a-f]{1,16}$/);
    assert.notEqual(s1.nonce, s2.nonce);
  });

  it('hasLeadingZeroBits rejects negative, non-integer, and out-of-range bit counts', () => {
    const zeros = new Uint8Array(32);
    assert.equal(hasLeadingZeroBits(zeros, 0), true);
    assert.equal(hasLeadingZeroBits(zeros, 256), true);
    assert.equal(hasLeadingZeroBits(zeros, -1), false);
    assert.equal(hasLeadingZeroBits(zeros, 257), false);
    assert.equal(hasLeadingZeroBits(zeros, Number.NaN), false);
    assert.equal(hasLeadingZeroBits(zeros, 8.5), false);
  });
});
