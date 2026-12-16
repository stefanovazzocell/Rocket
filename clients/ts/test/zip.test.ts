import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildStoreZipBlob, buildStoreZipParts, crc32 } from '../src/zip.ts';
import { concatByteArrays, utf8Decode, utf8Encode } from '../src/encoding.ts';

describe('zip (store-only zero-copy)', () => {
  it('computes standard IEEE 802.3 CRC-32', () => {
    assert.equal(crc32(utf8Encode('123456789')), 0xcbf43926);
    assert.equal(crc32(new Uint8Array(0)), 0x00000000);
  });

  it('packages entries without copying payload buffers and deduplicates sanitized filenames (F-11)', async () => {
    const file1 = utf8Encode('hello world');
    const file2 = utf8Encode('second copy');
    const file3 = new Uint8Array(0);

    const entries = [
      { name: 'dir/report.txt', data: file1 },
      { name: 'dir\\report.txt', data: file2 }, // collides after sanitization
      { name: 'empty.bin', data: file3 },
    ];

    const parts = buildStoreZipParts(entries);
    // Zero-copy check: exact Uint8Array references for non-empty payloads must be reused
    assert.ok(parts.includes(file1));
    assert.ok(parts.includes(file2));

    const zipBytes = concatByteArrays(parts);
    const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);

    // Parse Local File Headers sequentially
    let off = 0;
    const names: string[] = [];
    const payloads: Uint8Array[] = [];
    for (let i = 0; i < entries.length; i++) {
      assert.equal(view.getUint32(off, true), 0x04034b50); // LFH sig
      assert.equal(view.getUint16(off + 6, true), 0x0800); // UTF-8 flag
      assert.equal(view.getUint16(off + 8, true), 0); // STORE method
      const crc = view.getUint32(off + 14, true);
      const compSize = view.getUint32(off + 18, true);
      const uncompSize = view.getUint32(off + 22, true);
      assert.equal(compSize, uncompSize);
      const nameLen = view.getUint16(off + 26, true);
      const extraLen = view.getUint16(off + 28, true);
      const name = utf8Decode(zipBytes.subarray(off + 30, off + 30 + nameLen));
      const dataStart = off + 30 + nameLen + extraLen;
      const data = zipBytes.subarray(dataStart, dataStart + compSize);
      assert.equal(crc, crc32(data));
      names.push(name);
      payloads.push(data);
      off = dataStart + compSize;
    }

    assert.deepEqual(names, ['dir_report.txt', 'dir_report (1).txt', 'empty.bin']);
    assert.deepEqual(payloads[0], file1);
    assert.deepEqual(payloads[1], file2);
    assert.deepEqual(payloads[2], file3);

    // Central Directory starts at `off`
    const cdStart = off;
    for (let i = 0; i < entries.length; i++) {
      assert.equal(view.getUint32(off, true), 0x02014b50); // CDH sig
      const nameLen = view.getUint16(off + 28, true);
      off += 46 + nameLen;
    }
    const cdSize = off - cdStart;

    // EOCD at `off`
    assert.equal(view.getUint32(off, true), 0x06054b50);
    assert.equal(view.getUint16(off + 8, true), 3);
    assert.equal(view.getUint16(off + 10, true), 3);
    assert.equal(view.getUint32(off + 12, true), cdSize);
    assert.equal(view.getUint32(off + 16, true), cdStart);
    assert.equal(off + 22, zipBytes.byteLength);

    const blob = buildStoreZipBlob(entries);
    assert.equal(blob.type, 'application/zip');
    assert.equal(blob.size, zipBytes.byteLength);
  });
});
