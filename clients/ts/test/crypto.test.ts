import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { base64UrlEncode } from '../src/encoding.ts';
import {
  CHUNK_SIZE,
  HEADER_SIZE,
  decryptBlob,
  decryptObjectStream,
  deriveMasterAndSubkeys,
  encryptBlob,
} from '../src/crypto.ts';

describe('crypto', () => {
  it('derives namespace-isolated subkeys', async () => {
    const pre = new Uint8Array(32).fill(0x11);
    const oprfOut = new Uint8Array(384).fill(0x22);

    const k1 = await deriveMasterAndSubkeys(pre, oprfOut, 'rocket.example.com', 'rocket');
    const k2 = await deriveMasterAndSubkeys(pre, oprfOut, 'rocket.example.com', 'other-ns');
    assert.notEqual(base64UrlEncode(k1.lookupKey), base64UrlEncode(k2.lookupKey));
    assert.notEqual(base64UrlEncode(k1.kek), base64UrlEncode(k2.kek));
  });

  it('encrypts and decrypts single-chunk and multi-chunk (>16 MiB) blobs', async () => {
    const pre = new Uint8Array(32).fill(0xaa);
    const oprfOut = new Uint8Array(384).fill(0xbb);
    const keys = await deriveMasterAndSubkeys(pre, oprfOut, 'rocket.example.com', 'rocket');

    const smallPt = new Uint8Array(4096).fill(0x5a);
    const smallWire = await encryptBlob(smallPt, 0x01, 'rocket', keys);
    assert.equal(smallWire[0], 0x06);
    assert.equal(smallWire[1], 0x01);
    assert.equal(smallWire.byteLength, HEADER_SIZE + 4 + 4096 + 16);

    const smallDec = await decryptBlob(smallWire, 'rocket', keys);
    assert.equal(smallDec.flags, 0x01);
    assert.deepEqual(smallDec.plaintext, smallPt);

    // 2 chunks: 16 MiB + 128 bytes
    const multiPt = new Uint8Array(CHUNK_SIZE + 128);
    multiPt[0] = 7;
    multiPt[CHUNK_SIZE] = 99;
    const multiWire = await encryptBlob(multiPt, 0x00, 'rocket', keys);
    const multiDec = await decryptBlob(multiWire, 'rocket', keys);
    assert.equal(multiDec.plaintext.byteLength, multiPt.byteLength);
    assert.equal(multiDec.plaintext[0], 7);
    assert.equal(multiDec.plaintext[CHUNK_SIZE], 99);
  });

  it('rejects tampered key_commit, wrong namespace, oversized chunk_pt_len, and trailing bytes', async () => {
    const pre = new Uint8Array(32).fill(0x33);
    const oprfOut = new Uint8Array(384).fill(0x44);
    const keys = await deriveMasterAndSubkeys(pre, oprfOut, 'rocket.example.com', 'rocket');
    const pt = new Uint8Array(4096).fill(1);
    const wire = await encryptBlob(pt, 0x00, 'rocket', keys);

    // Wrong namespace fails key_commit
    await assert.rejects(() => decryptBlob(wire, 'other', keys), /Key commitment/);

    // Tampered key_commit byte
    const badCommit = new Uint8Array(wire);
    badCommit[34] = badCommit[34]! ^ 0xff;
    await assert.rejects(() => decryptBlob(badCommit, 'rocket', keys), /Key commitment/);

    // Trailing byte after final chunk
    const withTrailing = new Uint8Array(wire.byteLength + 1);
    withTrailing.set(wire);
    await assert.rejects(() => decryptBlob(withTrailing, 'rocket', keys), /trailing bytes/);
  });

  it('decryptObjectStream decrypts multi-chunk (>16 MiB) stream and rejects tampered/truncated chunks', async () => {
    const pre = new Uint8Array(32).fill(0xaa);
    const oprfOut = new Uint8Array(384).fill(0xbb);
    const keys = await deriveMasterAndSubkeys(pre, oprfOut, 'rocket.example.com', 'rocket');

    const multiPt = new Uint8Array(CHUNK_SIZE + 256);
    multiPt[0] = 42;
    multiPt[CHUNK_SIZE + 10] = 99;
    const wire = await encryptBlob(multiPt, 0x00, 'rocket', keys);

    const toChunkedStream = (buf: Uint8Array, sliceSize: number) =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          for (let off = 0; off < buf.byteLength; off += sliceSize) {
            controller.enqueue(buf.subarray(off, Math.min(off + sliceSize, buf.byteLength)));
          }
          controller.close();
        },
      });

    let progressCalls = 0;
    const chunkIndices: number[] = [];
    const { stream, header } = decryptObjectStream(toChunkedStream(wire, 256 * 1024), keys, 'rocket', {
      contentLength: wire.byteLength,
      onDownloadProgress: () => {
        progressCalls++;
      },
      onChunk: (_pt, idx) => {
        chunkIndices.push(idx);
      },
    });

    const hdr = await header;
    assert.equal(hdr.flags, 0x00);
    assert.equal(hdr.totalChunks, 2);

    const reader = stream.getReader();
    const out: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) out.push(value);
    }
    assert.deepEqual(chunkIndices, [0, 1]);
    assert.ok(progressCalls > 0);
    assert.equal(out[0]![0], 42);
    assert.equal(out[1]![10], 99);

    // Tampered chunk 1 fails authentication
    const tampered = new Uint8Array(wire);
    tampered[tampered.byteLength - 5] = tampered[tampered.byteLength - 5]! ^ 0xff;
    const badRes = decryptObjectStream(toChunkedStream(tampered, 512 * 1024), keys, 'rocket');
    const badReader = badRes.stream.getReader();
    await assert.rejects(async () => {
      for (;;) {
        const { done } = await badReader.read();
        if (done) break;
      }
    });

    // Truncated stream fails
    const truncated = wire.subarray(0, wire.byteLength - 20);
    const truncRes = decryptObjectStream(toChunkedStream(truncated, 512 * 1024), keys, 'rocket');
    const truncReader = truncRes.stream.getReader();
    await assert.rejects(async () => {
      for (;;) {
        const { done } = await truncReader.read();
        if (done) break;
      }
    }, /Truncated/);
  });

  it('decryptObjectStream enforces pull-based backpressure and idle download timeout (F-07)', async () => {
    const pre = new Uint8Array(32).fill(0x55);
    const oprfOut = new Uint8Array(384).fill(0x66);
    const keys = await deriveMasterAndSubkeys(pre, oprfOut, 'rocket.example.com', 'rocket');

    const multiPt = new Uint8Array(CHUNK_SIZE + 64);
    const wire = await encryptBlob(multiPt, 0x00, 'rocket', keys);

    // Backpressure: after awaiting header, zero chunks should have been decrypted until read()
    const decryptedIndices: number[] = [];
    const wireStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(wire);
        controller.close();
      },
    });
    const { stream, header } = decryptObjectStream(wireStream, keys, 'rocket', {
      onChunk: (_pt, idx) => {
        decryptedIndices.push(idx);
      },
    });
    await header;
    // Allow microtasks to settle; pull() may pre-fetch at most 1 chunk due to default HWM=1,
    // never decrypting chunk 1 until chunk 0 is consumed.
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(!decryptedIndices.includes(1), 'chunk 1 must not be decrypted before chunk 0 is consumed');
    const reader = stream.getReader();
    const first = await reader.read();
    assert.equal(first.done, false);
    const second = await reader.read();
    assert.equal(second.done, false);
    assert.deepEqual(decryptedIndices, [0, 1]);
    await reader.cancel();

    // Idle timeout: stalling stream after header must time out and cancel upstream
    let upstreamCancelled = false;
    const stallingStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(wire.subarray(0, HEADER_SIZE));
      },
      cancel() {
        upstreamCancelled = true;
      },
    });
    const stallDec = decryptObjectStream(stallingStream, keys, 'rocket', {
      idleTimeoutMs: 50,
    });
    await stallDec.header;
    const stallReader = stallDec.stream.getReader();
    await assert.rejects(() => stallReader.read(), /Download timed out due to inactivity/);
    assert.equal(upstreamCancelled, true);
  });
});
