import { utf8Encode } from './encoding.ts';
import { sanitizeFilename } from './sniff.ts';

export interface StoreZipEntry {
  name: string;
  data: Uint8Array;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/** Computes standard IEEE 802.3 CRC-32 over a byte array. */
export function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.byteLength; i++) {
    crc = CRC32_TABLE[(crc ^ data[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function deduplicateName(rawName: string, usedLower: Set<string>): string {
  const baseSafe = sanitizeFilename(rawName);
  const lower = baseSafe.toLowerCase();
  if (!usedLower.has(lower)) {
    usedLower.add(lower);
    return baseSafe;
  }
  const dot = baseSafe.lastIndexOf('.');
  const stem = dot > 0 ? baseSafe.slice(0, dot) : baseSafe;
  const ext = dot > 0 ? baseSafe.slice(dot) : '';
  for (let n = 1; ; n++) {
    const suffix = ` (${n})`;
    const maxStemLen = Math.max(1, 255 - suffix.length - ext.length);
    const candidate = `${stem.slice(0, maxStemLen)}${suffix}${ext}`;
    const candLower = candidate.toLowerCase();
    if (!usedLower.has(candLower)) {
      usedLower.add(candLower);
      return candidate;
    }
  }
}

/**
 * Builds an uncompressed (STORE, method 0) ZIP archive as an array of `Uint8Array`
 * slices without copying attachment payload buffers. Suitable for passing directly
 * to `new Blob(parts, { type: 'application/zip' })`.
 */
export function buildStoreZipParts(entries: ReadonlyArray<StoreZipEntry>): Uint8Array<ArrayBuffer>[] {
  const parts: Uint8Array<ArrayBuffer>[] = [];
  const centralHeaders: Uint8Array<ArrayBuffer>[] = [];
  const usedNames = new Set<string>();

  let offset = 0;
  let centralSize = 0;

  for (const entry of entries) {
    const safeName = deduplicateName(entry.name, usedNames);
    const nameBytes = utf8Encode(safeName);
    const data = entry.data;
    const size = data.byteLength;
    const checksum = crc32(data);

    // Local File Header (30 bytes + filename)
    const lfh = new Uint8Array(30 + nameBytes.byteLength);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true); // Local file header signature
    lv.setUint16(4, 20, true); // Version needed to extract (2.0)
    lv.setUint16(6, 0x0800, true); // General purpose bit flag: UTF-8 filename
    lv.setUint16(8, 0, true); // Compression method: 0 (STORE)
    lv.setUint16(10, 0, true); // Mod time
    lv.setUint16(12, 0, true); // Mod date
    lv.setUint32(14, checksum, true);
    lv.setUint32(18, size, true); // Compressed size
    lv.setUint32(22, size, true); // Uncompressed size
    lv.setUint16(26, nameBytes.byteLength, true);
    lv.setUint16(28, 0, true); // Extra field length
    lfh.set(nameBytes, 30);

    parts.push(lfh);
    if (size > 0) {
      // Zero-copy slice when backed by ArrayBuffer
      parts.push(
        data.buffer instanceof ArrayBuffer
          ? (data as Uint8Array<ArrayBuffer>)
          : new Uint8Array(data),
      );
    }

    // Central Directory File Header (46 bytes + filename)
    const cdh = new Uint8Array(46 + nameBytes.byteLength);
    const cv = new DataView(cdh.buffer);
    cv.setUint32(0, 0x02014b50, true); // Central directory signature
    cv.setUint16(4, 20, true); // Version made by
    cv.setUint16(6, 20, true); // Version needed to extract
    cv.setUint16(8, 0x0800, true); // UTF-8 filename flag
    cv.setUint16(10, 0, true); // Compression method: STORE
    cv.setUint16(12, 0, true); // Mod time
    cv.setUint16(14, 0, true); // Mod date
    cv.setUint32(16, checksum, true);
    cv.setUint32(20, size, true);
    cv.setUint32(24, size, true);
    cv.setUint16(28, nameBytes.byteLength, true);
    cv.setUint16(30, 0, true); // Extra field length
    cv.setUint16(32, 0, true); // File comment length
    cv.setUint16(34, 0, true); // Disk number start
    cv.setUint16(36, 0, true); // Internal file attributes
    cv.setUint32(38, 0, true); // External file attributes
    cv.setUint32(42, offset, true); // Relative offset of local header
    cdh.set(nameBytes, 46);

    centralHeaders.push(cdh);
    centralSize += cdh.byteLength;
    offset += lfh.byteLength + size;
  }

  for (const cdh of centralHeaders) {
    parts.push(cdh);
  }

  // End of Central Directory Record (22 bytes)
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true); // EOCD signature
  ev.setUint16(4, 0, true); // Disk number
  ev.setUint16(6, 0, true); // Disk with central directory
  ev.setUint16(8, entries.length & 0xffff, true);
  ev.setUint16(10, entries.length & 0xffff, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true); // Comment length
  parts.push(eocd);

  return parts;
}

/**
 * Packages attachments into an uncompressed store-only ZIP `Blob` without copying
 * attachment data buffers.
 */
export function buildStoreZipBlob(entries: ReadonlyArray<StoreZipEntry>): Blob {
  return new Blob(buildStoreZipParts(entries), { type: 'application/zip' });
}
