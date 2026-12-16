import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  FLAG_COMPRESSED,
  PADME_MIN_BYTES,
  decodeEnvelope,
  encodeEnvelope,
  packEnvelope,
  padmeSize,
  unpackEnvelope,
  unpackEnvelopeStream,
} from '../src/envelope.ts';
import { concatByteArrays, utf8Encode } from '../src/encoding.ts';

describe('envelope', () => {
  it('encodes and decodes Type 1 URL envelopes', () => {
    const raw = encodeEnvelope({ type: 1, url: 'https://example.com/path?a=1&b=2' });
    const decoded = decodeEnvelope(raw);
    assert.deepEqual(decoded, { type: 1, url: 'https://example.com/path?a=1&b=2' });

    const withTrailing = new Uint8Array(raw.byteLength + 1);
    withTrailing.set(raw);
    assert.throws(() => decodeEnvelope(withTrailing), /Invalid URL envelope length/);
  });

  it('encodes and decodes Type 2 Message + Attachments envelopes', () => {
    const payload = {
      type: 2 as const,
      message: 'Hello Rocket 6.0.0!',
      attachments: [
        { name: 'a.txt', data: utf8Encode('file-a') },
        { name: 'b.bin', data: new Uint8Array([0, 1, 2, 255]) },
      ],
    };
    const raw = encodeEnvelope(payload);
    const decoded = decodeEnvelope(raw);
    assert.deepEqual(decoded, payload);
  });

  it('applies Padmé padding with 4 KiB floor and <= 12% overhead', () => {
    assert.equal(padmeSize(0), 0);
    assert.equal(padmeSize(1), 1);
    for (const n of [4096, 5000, 16384, 100_000, 1_234_567, 50_000_000]) {
      const p = padmeSize(n);
      assert.ok(p >= n);
      assert.ok((p - n) / n <= 0.125, `overhead too high for ${n}: ${p}`);
    }
  });

  it('packs and unpacks with deflate-raw when compressible and raw when incompressible', async () => {
    const compressible = {
      type: 2 as const,
      message: 'A'.repeat(20_000),
      attachments: [],
    };
    const packedComp = await packEnvelope(compressible, true);
    assert.equal(packedComp.flags, FLAG_COMPRESSED);
    assert.ok(packedComp.padded.byteLength >= PADME_MIN_BYTES);
    assert.deepEqual(await unpackEnvelope(packedComp.padded, packedComp.flags), compressible);

    const randomBytes = new Uint8Array(4096);
    crypto.getRandomValues(randomBytes);
    const incompressible = {
      type: 2 as const,
      message: '',
      attachments: [{ name: 'rand.bin', data: randomBytes }],
    };
    const packedRaw = await packEnvelope(incompressible, true);
    assert.equal(packedRaw.flags, 0x00);
    assert.deepEqual(await unpackEnvelope(packedRaw.padded, packedRaw.flags), incompressible);
  });

  it('rejects non-zero Padmé padding bytes in unpackEnvelope', async () => {
    const packed = await packEnvelope({ type: 1, url: 'https://example.com' }, false);
    const tampered = new Uint8Array(packed.padded);
    tampered[tampered.byteLength - 1] = 0x01;
    await assert.rejects(() => unpackEnvelope(tampered, packed.flags), /Non-zero Padmé padding/);
  });

  it('unpackEnvelopeStream fires progressive callbacks for compressed and raw envelopes', async () => {
    const payload = {
      type: 2 as const,
      message: 'Progressive stream message '.repeat(50),
      attachments: [
        { name: 'photo.png', data: new Uint8Array([1, 2, 3, 4, 5]) },
        { name: 'notes.txt', data: utf8Encode('hello world') },
      ],
    };

    for (const compress of [true, false]) {
      const packed = await packEnvelope(payload, compress);
      const events: string[] = [];
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (let off = 0; off < packed.padded.byteLength; off += 64) {
            controller.enqueue(packed.padded.subarray(off, Math.min(off + 64, packed.padded.byteLength)));
          }
          controller.close();
        },
      });

      const unpacked = await unpackEnvelopeStream(
        stream,
        (packed.flags & FLAG_COMPRESSED) !== 0,
        {
          onHeader: (info) => {
            events.push(`hdr:${info.type}:${info.attachmentCount}`);
          },
          onAttachmentMeta: (idx, meta) => {
            events.push(`meta:${idx}:${meta.name}:${meta.mime}:${meta.size}`);
          },
          onAttachmentComplete: (idx, att) => {
            events.push(`done:${idx}:${att.data.byteLength}`);
          },
        },
      );

      assert.deepEqual(unpacked, payload);
      assert.deepEqual(events, [
        'hdr:2:2',
        'meta:0:photo.png:image/png:5',
        'done:0:5',
        'meta:1:notes.txt:text/plain:11',
        'done:1:11',
      ]);
    }

    // Non-zero Padmé padding byte must be rejected
    const packed = await packEnvelope(payload, false);
    const badPad = new Uint8Array(packed.padded);
    badPad[badPad.byteLength - 1] = 1;
    const badStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(badPad);
        controller.close();
      },
    });
    await assert.rejects(() => unpackEnvelopeStream(badStream, false), /Non-zero Padmé/);
  });

  it('unpackEnvelopeStream enforces 128 MiB decompression cap and respects AbortSignal', async () => {
    const ac = new AbortController();
    const slowStream = new ReadableStream<Uint8Array>({
      pull() {
        return new Promise(() => {
          // Never resolves unless aborted
        });
      },
    });
    const pending = unpackEnvelopeStream(slowStream, true, undefined, ac.signal);
    ac.abort();
    await assert.rejects(pending);

    // 130 MiB deflate-raw bomb across two 65 MiB attachments must hit the 128 MiB cap
    const att1Size = 65 * 1024 * 1024;
    const attHdr = new Uint8Array(1 + 4 + 2 + 2 + 1 + 8);
    const attView = new DataView(attHdr.buffer);
    attHdr[0] = 2; // Type 2 Message + Attachments
    attView.setUint32(1, 0, false); // msg_len = 0
    attView.setUint16(5, 2, false); // att_count = 2
    attView.setUint16(7, 1, false); // name_len = 1
    attHdr[9] = 0x61; // 'a'
    attView.setBigUint64(10, BigInt(att1Size), false);

    const att2Hdr = new Uint8Array(2 + 1 + 8);
    const att2View = new DataView(att2Hdr.buffer);
    att2View.setUint16(0, 1, false);
    att2Hdr[2] = 0x62; // 'b'
    att2View.setBigUint64(3, BigInt(att1Size), false);

    const zeroChunk = new Uint8Array(1024 * 1024);
    let step = 0;
    const rawSource = new ReadableStream<Uint8Array<ArrayBuffer>>({
      pull(controller) {
        if (step === 0) {
          step = 1;
          controller.enqueue(attHdr);
          return;
        }
        if (step <= 65) {
          step++;
          controller.enqueue(zeroChunk);
          return;
        }
        if (step === 66) {
          step = 67;
          controller.enqueue(att2Hdr);
          return;
        }
        if (step <= 131) {
          step++;
          controller.enqueue(zeroChunk);
          return;
        }
        controller.close();
      },
    });
    const cs = new CompressionStream('deflate-raw');
    const reader = rawSource.pipeThrough(cs).getReader();
    const compressedChunks: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) compressedChunks.push(value);
    }
    let compLen = 0;
    for (const c of compressedChunks) compLen += c.byteLength;
    const framed = new Uint8Array(8 + compLen);
    new DataView(framed.buffer).setBigUint64(0, BigInt(compLen), false);
    let off = 8;
    for (const c of compressedChunks) {
      framed.set(c, off);
      off += c.byteLength;
    }
    const bombStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(framed);
        controller.close();
      },
    });
    await assert.rejects(() => unpackEnvelopeStream(bombStream, true), /exceeds 134217728 byte limit/);
  });

  it('rejects deflate bomb exceeding 128 MiB via chunked streaming decompression', async () => {
    // Compress 130 MiB of zeros into a small deflate-raw stream (~130 KiB)
    const zeroChunk = new Uint8Array(1024 * 1024); // 1 MiB
    let chunksLeft = 130;
    const source = new ReadableStream<Uint8Array<ArrayBuffer>>({
      pull(controller) {
        if (chunksLeft <= 0) {
          controller.close();
          return;
        }
        chunksLeft--;
        controller.enqueue(zeroChunk);
      },
    });
    const reader = source.pipeThrough(new CompressionStream('deflate-raw')).getReader();
    const compressedChunks: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) compressedChunks.push(value);
    }
    const bomb = concatByteArrays(compressedChunks);

    const padded = new Uint8Array(8 + bomb.byteLength);
    new DataView(padded.buffer).setBigUint64(0, BigInt(bomb.byteLength), false);
    padded.set(bomb, 8);

    await assert.rejects(
      () => unpackEnvelope(padded, FLAG_COMPRESSED),
      /exceeds 134217728 byte limit/,
    );
  });

  it('concatByteArrays handles large arrays (200k chunks) without call-stack overflow', () => {
    const count = 200_000;
    const slices: Uint8Array[] = new Array(count);
    for (let i = 0; i < count; i++) {
      slices[i] = new Uint8Array([i & 0xff]);
    }
    const joined = concatByteArrays(slices);
    assert.equal(joined.byteLength, count);
    assert.equal(joined[0], 0);
    assert.equal(joined[255], 255);
    assert.equal(joined[count - 1], (count - 1) & 0xff);
  });

  it('unpackEnvelopeStream cancels upstream plaintextStream on parse error (F-07)', async () => {
    let cancelled = false;
    // Unknown envelope type 0xFF with 8 bytes of inner_stream_len while stream stays open for padding
    const badStart = new Uint8Array(16);
    new DataView(badStart.buffer).setBigUint64(0, 8n, false);
    badStart[8] = 0xff; // invalid envelope type
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(badStart);
      },
      cancel() {
        cancelled = true;
      },
    });
    await assert.rejects(() => unpackEnvelopeStream(stream, false), /Unknown envelope type/);
    assert.equal(cancelled, true);
  });
});
