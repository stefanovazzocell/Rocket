import { concatByteArrays, toBufferSource } from './encoding.ts';

export type ImageFormat = 'jpeg' | 'png' | 'webp' | 'other';

export interface ImageDimensions {
  width: number;
  height: number;
  format: 'png' | 'jpeg' | 'gif' | 'webp';
}

export const MAX_IMAGE_DIMENSION = 16384;
export const MAX_IMAGE_PIXELS = 40_000_000;

export interface StripMetadataResult {
  bytes: Uint8Array<ArrayBuffer>;
  stripped: boolean;
  format: ImageFormat;
}

export interface CompressImageOptions {
  quality?: number;
  maxDimension?: number;
}

export interface CompressImageResult {
  bytes: Uint8Array<ArrayBuffer>;
  compressed: boolean;
  mime: string;
}

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const PNG_ALLOW_CHUNKS = new Set([
  'IHDR',
  'PLTE',
  'IDAT',
  'IEND',
  'tRNS',
  'gAMA',
  'cHRM',
  'sRGB',
  'iCCP',
  'sBIT',
  'pHYs',
  'sPLT',
  'bKGD',
  'hIST',
  'acTL',
  'fcTL',
  'fdAT',
]);
const WEBP_ALLOW_CHUNKS = new Set(['VP8 ', 'VP8L', 'VP8X', 'ALPH', 'ANIM', 'ANMF', 'ICCP']);
const COMPRESSIBLE_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);

/**
 * Losslessly strips metadata from JPEG (APP1..APP15, COM, post-EOI data), PNG
 * (strict chunk allowlist + post-IEND data), and WebP (RIFF EXIF/XMP chunks +
 * VP8X flags) without re-encoding image pixels.
 * Returns a copy of the original bytes with `stripped: false` on malformed input
 * or unsupported formats.
 */
export function stripImageMetadata(bytes: Uint8Array): StripMetadataResult {
  if (bytes.byteLength >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    return stripJpegMetadata(bytes);
  }
  if (isPngSignature(bytes)) {
    return stripPngMetadata(bytes);
  }
  if (isWebpSignature(bytes)) {
    return stripWebpMetadata(bytes);
  }
  return { bytes: new Uint8Array(bytes), stripped: false, format: 'other' };
}

function stripJpegMetadata(bytes: Uint8Array): StripMetadataResult {
  const len = bytes.byteLength;
  const view = new DataView(bytes.buffer, bytes.byteOffset, len);
  const kept: Uint8Array[] = [];
  let keepStart = 0;
  let offset = 2;
  let stripped = false;
  let sawSos = false;
  let sawEoi = false;

  while (offset < len) {
    const segStart = offset;
    if (bytes[offset] !== 0xff) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'jpeg' };
    }
    while (offset < len && bytes[offset] === 0xff) {
      offset++;
    }
    if (offset >= len) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'jpeg' };
    }

    const marker = bytes[offset++]!;
    if (marker === 0x00) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'jpeg' };
    }
    if (marker === 0xd9) {
      // EOI
      sawEoi = true;
      if (offset < len) {
        // Strip any trailing data after EOI (MPF secondary images, Ultra HDR gain maps, appended EXIF).
        stripped = true;
      }
      if (offset > keepStart) {
        kept.push(bytes.subarray(keepStart, offset));
      }
      break;
    }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }

    if (offset + 2 > len) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'jpeg' };
    }
    const segLen = view.getUint16(offset, false);
    if (segLen < 2 || offset + segLen > len) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'jpeg' };
    }

    if (marker === 0xda) {
      // SOS: scan entropy-coded data (skipping 0xFF00 byte stuffing and RST0..RST7)
      // so progressive scans and post-scan APP1..APP15/COM/EOI are properly parsed.
      sawSos = true;
      offset += segLen;
      while (offset < len) {
        if (bytes[offset] !== 0xff) {
          offset++;
          continue;
        }
        const ffPos = offset;
        while (offset < len && bytes[offset] === 0xff) {
          offset++;
        }
        if (offset >= len) {
          return { bytes: new Uint8Array(bytes), stripped: false, format: 'jpeg' };
        }
        const nextByte = bytes[offset]!;
        if (nextByte === 0x00 || (nextByte >= 0xd0 && nextByte <= 0xd7)) {
          offset++;
          continue;
        }
        offset = ffPos;
        break;
      }
      continue;
    }

    const segEnd = offset + segLen;
    const isMetadata = (marker >= 0xe1 && marker <= 0xef) || marker === 0xfe;
    if (isMetadata) {
      if (segStart > keepStart) {
        kept.push(bytes.subarray(keepStart, segStart));
      }
      keepStart = segEnd;
      stripped = true;
    }
    offset = segEnd;
  }

  if (!sawSos || !sawEoi) {
    return { bytes: new Uint8Array(bytes), stripped: false, format: 'jpeg' };
  }
  return { bytes: stripped ? concatByteArrays(kept) : new Uint8Array(bytes), stripped, format: 'jpeg' };
}

function isPngSignature(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 8) return false;
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_SIG[i]) return false;
  }
  return true;
}

function stripPngMetadata(bytes: Uint8Array): StripMetadataResult {
  const len = bytes.byteLength;
  const view = new DataView(bytes.buffer, bytes.byteOffset, len);
  const kept: Uint8Array[] = [bytes.subarray(0, 8)];
  let offset = 8;
  let stripped = false;
  let sawIhdr = false;
  let sawIend = false;

  while (offset < len) {
    if (offset + 12 > len) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'png' };
    }
    const chunkLen = view.getUint32(offset, false);
    if (chunkLen > 0x7fffffff || offset + 12 + chunkLen > len) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'png' };
    }
    const type = String.fromCharCode(
      bytes[offset + 4]!,
      bytes[offset + 5]!,
      bytes[offset + 6]!,
      bytes[offset + 7]!,
    );

    if (!sawIhdr) {
      if (type !== 'IHDR') {
        return { bytes: new Uint8Array(bytes), stripped: false, format: 'png' };
      }
      sawIhdr = true;
    }

    const totalChunkLen = 12 + chunkLen;
    if (PNG_ALLOW_CHUNKS.has(type)) {
      kept.push(bytes.subarray(offset, offset + totalChunkLen));
    } else {
      stripped = true;
    }
    offset += totalChunkLen;

    if (type === 'IEND') {
      sawIend = true;
      if (offset < len) {
        // Strip any trailing bytes appended after IEND.
        stripped = true;
      }
      break;
    }
  }

  if (!sawIhdr || !sawIend) {
    return { bytes: new Uint8Array(bytes), stripped: false, format: 'png' };
  }
  return { bytes: stripped ? concatByteArrays(kept) : new Uint8Array(bytes), stripped, format: 'png' };
}

function isWebpSignature(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  );
}

function stripWebpMetadata(bytes: Uint8Array): StripMetadataResult {
  const len = bytes.byteLength;
  const view = new DataView(bytes.buffer, bytes.byteOffset, len);
  const riffSize = view.getUint32(4, true);
  if (riffSize < 4 || 8 + riffSize > len) {
    return { bytes: new Uint8Array(bytes), stripped: false, format: 'webp' };
  }
  const riffEnd = 8 + riffSize;
  const kept: Uint8Array[] = [];
  let offset = 12;
  let stripped = riffEnd < len;
  let sawImageChunk = false;

  while (offset < riffEnd) {
    if (offset + 8 > riffEnd) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'webp' };
    }
    const fourcc = String.fromCharCode(
      bytes[offset]!,
      bytes[offset + 1]!,
      bytes[offset + 2]!,
      bytes[offset + 3]!,
    );
    const chunkSize = view.getUint32(offset + 4, true);
    const paddedSize = chunkSize + (chunkSize & 1);
    if (offset + 8 + chunkSize > riffEnd) {
      return { bytes: new Uint8Array(bytes), stripped: false, format: 'webp' };
    }
    const nextOffset = Math.min(riffEnd, offset + 8 + paddedSize);

    if (WEBP_ALLOW_CHUNKS.has(fourcc)) {
      if (fourcc === 'VP8 ' || fourcc === 'VP8L' || fourcc === 'ANMF') {
        sawImageChunk = true;
      }
      if (fourcc === 'VP8X') {
        if (chunkSize < 10) {
          return { bytes: new Uint8Array(bytes), stripped: false, format: 'webp' };
        }
        const chunkCopy = new Uint8Array(nextOffset - offset);
        chunkCopy.set(bytes.subarray(offset, nextOffset));
        const origFlags = chunkCopy[8]!;
        const newFlags = origFlags & ~(0x08 | 0x04); // Clear EXIF (bit 3) and XMP (bit 2)
        if (newFlags !== origFlags) {
          chunkCopy[8] = newFlags;
          stripped = true;
        }
        kept.push(chunkCopy);
      } else {
        // Ensure even-byte padding when rebuilding RIFF container
        if (nextOffset - offset === 8 + chunkSize && (chunkSize & 1) === 1) {
          const padded = new Uint8Array(8 + chunkSize + 1);
          padded.set(bytes.subarray(offset, offset + 8 + chunkSize));
          kept.push(padded);
        } else {
          kept.push(bytes.subarray(offset, nextOffset));
        }
      }
    } else {
      stripped = true;
    }

    offset = nextOffset;
  }

  if (!sawImageChunk || kept.length === 0) {
    return { bytes: new Uint8Array(bytes), stripped: false, format: 'webp' };
  }
  if (!stripped) {
    return { bytes: new Uint8Array(bytes), stripped: false, format: 'webp' };
  }

  let bodyLen = 4; // 'WEBP'
  for (const chunk of kept) {
    bodyLen += chunk.byteLength;
  }
  const header = new Uint8Array(12);
  header.set([0x52, 0x49, 0x46, 0x46], 0);
  new DataView(header.buffer).setUint32(4, bodyLen, true);
  header.set([0x57, 0x45, 0x42, 0x50], 8);
  return { bytes: concatByteArrays([header, ...kept]), stripped: true, format: 'webp' };
}

/**
 * Parses pixel dimensions from PNG, JPEG, GIF, or WebP headers without decoding image data.
 * Returns `null` if the header is unrecognized or malformed.
 */
export function getImageDimensions(bytes: Uint8Array): ImageDimensions | null {
  const len = bytes.byteLength;
  const view = new DataView(bytes.buffer, bytes.byteOffset, len);

  // PNG: 8-byte sig + IHDR chunk (width at 16, height at 20)
  if (isPngSignature(bytes) && len >= 24) {
    if (
      bytes[12] === 0x49 &&
      bytes[13] === 0x48 &&
      bytes[14] === 0x44 &&
      bytes[15] === 0x52
    ) {
      const width = view.getUint32(16, false);
      const height = view.getUint32(20, false);
      if (width > 0 && height > 0) {
        return { width, height, format: 'png' };
      }
    }
    return null;
  }

  // GIF: GIF87a / GIF89a (Logical Screen Descriptor + Image Descriptors 0x2C)
  if (
    len >= 10 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    let maxWidth = view.getUint16(6, true);
    let maxHeight = view.getUint16(8, true);
    if (maxWidth === 0 || maxHeight === 0) {
      return null;
    }
    if (len >= 13) {
      const packed = bytes[10]!;
      let offset = 13 + ((packed & 0x80) !== 0 ? 3 * (1 << ((packed & 0x07) + 1)) : 0);
      const maxBlocks = 10_000;
      let blocks = 0;
      while (offset < len && blocks < maxBlocks) {
        blocks++;
        const intro = bytes[offset++]!;
        if (intro === 0x3b) break; // Trailer
        if (intro === 0x00) continue; // Padding
        if (intro === 0x21) {
          // Extension block: label + sub-blocks
          if (offset >= len) break;
          offset++; // label
          while (offset < len) {
            const subLen = bytes[offset++]!;
            if (subLen === 0) break;
            offset += subLen;
          }
          continue;
        }
        if (intro === 0x2c) {
          // Image Descriptor: left(2), top(2), width(2), height(2), packed(1)
          if (offset + 9 > len) return null;
          const left = view.getUint16(offset, true);
          const top = view.getUint16(offset + 2, true);
          const frameW = view.getUint16(offset + 4, true);
          const frameH = view.getUint16(offset + 6, true);
          const framePacked = bytes[offset + 8]!;
          offset += 9;
          maxWidth = Math.max(maxWidth, frameW, left + frameW);
          maxHeight = Math.max(maxHeight, frameH, top + frameH);
          if ((framePacked & 0x80) !== 0) {
            offset += 3 * (1 << ((framePacked & 0x07) + 1));
          }
          if (offset >= len) break;
          offset++; // LZW minimum code size
          while (offset < len) {
            const subLen = bytes[offset++]!;
            if (subLen === 0) break;
            offset += subLen;
          }
          continue;
        }
        break;
      }
      if (blocks >= maxBlocks && offset < len) {
        return null;
      }
    }
    return { width: maxWidth, height: maxHeight, format: 'gif' };
  }

  // WebP: RIFF....WEBP followed by VP8 / VP8L / VP8X
  if (
    len >= 25 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    const chunk = String.fromCharCode(bytes[12]!, bytes[13]!, bytes[14]!, bytes[15]!);
    if (chunk === 'VP8 ' && len >= 30 && bytes[23] === 0x9d && bytes[24] === 0x01 && bytes[25] === 0x2a) {
      const width = view.getUint16(26, true) & 0x3fff;
      const height = view.getUint16(28, true) & 0x3fff;
      if (width > 0 && height > 0) return { width, height, format: 'webp' };
    } else if (chunk === 'VP8L' && len >= 25 && bytes[20] === 0x2f) {
      const bits = view.getUint32(21, true);
      const width = (bits & 0x3fff) + 1;
      const height = ((bits >>> 14) & 0x3fff) + 1;
      if (width > 0 && height > 0) return { width, height, format: 'webp' };
    } else if (chunk === 'VP8X' && len >= 30) {
      const width = 1 + (bytes[24]! | (bytes[25]! << 8) | (bytes[26]! << 16));
      const height = 1 + (bytes[27]! | (bytes[28]! << 8) | (bytes[29]! << 16));
      if (width > 0 && height > 0) return { width, height, format: 'webp' };
    }
    return null;
  }

  // JPEG: SOI followed by SOF0..SOF15 (excluding DHT 0xC4, JPG 0xC8, DAC 0xCC)
  if (len >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset < len) {
      if (bytes[offset] !== 0xff) return null;
      while (offset < len && bytes[offset] === 0xff) offset++;
      if (offset >= len) return null;
      const marker = bytes[offset++]!;
      if (marker === 0x00 || marker === 0xd9 || marker === 0xda) return null;
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (offset + 2 > len) return null;
      const segLen = view.getUint16(offset, false);
      if (segLen < 2 || offset + segLen > len) return null;
      const isSof =
        marker >= 0xc0 &&
        marker <= 0xcf &&
        marker !== 0xc4 &&
        marker !== 0xc8 &&
        marker !== 0xcc;
      if (isSof) {
        if (segLen < 7) return null;
        const height = view.getUint16(offset + 3, false);
        const width = view.getUint16(offset + 5, false);
        if (width > 0 && height > 0) {
          return { width, height, format: 'jpeg' };
        }
        return null;
      }
      offset += segLen;
    }
  }

  return null;
}

/**
 * Returns true if `dims` is non-null and within safe decoding bounds
 * (`<= 16384` px per side and `<= 40,000,000` total pixels).
 */
export function isSafeImageDimensions(dims: ImageDimensions | null): boolean {
  if (!dims) return false;
  if (dims.width <= 0 || dims.height <= 0) return false;
  if (dims.width > MAX_IMAGE_DIMENSION || dims.height > MAX_IMAGE_DIMENSION) return false;
  if (dims.width * dims.height > MAX_IMAGE_PIXELS) return false;
  return true;
}

/**
 * Detects whether canvas pixel readback is blocked or randomized by browser
 * anti-fingerprinting (e.g., Firefox `privacy.resistFingerprinting` or Tor Browser).
 */
export function detectCanvasFingerprintProtection(): boolean {
  try {
    let ctx: OffscreenCanvasRenderingContext2D | CanvasRenderingContext2D | null = null;
    if (typeof OffscreenCanvas !== 'undefined') {
      const c = new OffscreenCanvas(4, 4);
      ctx = c.getContext('2d');
    } else if (typeof document !== 'undefined') {
      const c = document.createElement('canvas');
      c.width = 4;
      c.height = 4;
      ctx = c.getContext('2d');
    } else {
      return true;
    }

    if (!ctx) return true;
    ctx.fillStyle = 'rgba(17, 131, 211, 1)';
    ctx.fillRect(0, 0, 4, 4);
    const data = ctx.getImageData(0, 0, 4, 4).data;
    for (let i = 0; i < data.length; i += 4) {
      if (data[i] !== 17 || data[i + 1] !== 131 || data[i + 2] !== 211 || data[i + 3] !== 255) {
        return true;
      }
    }
    return false;
  } catch {
    return true;
  }
}

/**
 * Re-encodes JPEG/PNG/WebP images via Canvas (stripping metadata and optionally
 * downscaling), returning the compressed bytes only when smaller than the input
 * and canvas anti-fingerprinting protection is not active.
 */
export async function compressImageViaCanvas(
  bytes: Uint8Array,
  mime: string,
  options: CompressImageOptions = {},
): Promise<CompressImageResult> {
  const normalizedMime = mime.toLowerCase();
  const dims = getImageDimensions(bytes);
  if (dims && !isSafeImageDimensions(dims)) {
    throw new Error(
      `Image dimensions ${dims.width}x${dims.height} exceed safe bounds (max ${MAX_IMAGE_DIMENSION}px side, ${MAX_IMAGE_PIXELS} pixels)`,
    );
  }
  if (
    !COMPRESSIBLE_MIMES.has(normalizedMime) ||
    !dims ||
    typeof createImageBitmap !== 'function' ||
    detectCanvasFingerprintProtection()
  ) {
    return { bytes: new Uint8Array(bytes), compressed: false, mime };
  }

  const quality = options.quality ?? 0.82;
  const maxDimension = options.maxDimension ?? 2560;

  let bitmap: ImageBitmap | undefined;
  try {
    bitmap = await createImageBitmap(new Blob([toBufferSource(bytes)], { type: normalizedMime }));
    let width = bitmap.width;
    let height = bitmap.height;
    if (width > maxDimension || height > maxDimension) {
      const scale = maxDimension / Math.max(width, height);
      width = Math.max(1, Math.round(width * scale));
      height = Math.max(1, Math.round(height * scale));
    }

    let blob: Blob | null = null;
    let outMime = 'image/webp';

    if (typeof OffscreenCanvas !== 'undefined') {
      const canvas = new OffscreenCanvas(width, height);
      const ctx = canvas.getContext('2d');
      if (!ctx) return { bytes: new Uint8Array(bytes), compressed: false, mime };
      ctx.drawImage(bitmap, 0, 0, width, height);
      try {
        blob = await canvas.convertToBlob({ type: 'image/webp', quality });
      } catch {
        outMime = 'image/jpeg';
        blob = await canvas.convertToBlob({ type: 'image/jpeg', quality });
      }
      if (blob.type && blob.type !== outMime) {
        outMime = blob.type;
      }
    } else if (typeof document !== 'undefined') {
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext('2d');
      if (!ctx) return { bytes: new Uint8Array(bytes), compressed: false, mime };
      ctx.drawImage(bitmap, 0, 0, width, height);
      blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/webp', quality));
      if (!blob || (blob.type && blob.type !== 'image/webp')) {
        outMime = 'image/jpeg';
        blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/jpeg', quality));
      }
    } else {
      return { bytes: new Uint8Array(bytes), compressed: false, mime };
    }

    if (!blob) {
      return { bytes: new Uint8Array(bytes), compressed: false, mime };
    }
    const newBytes = new Uint8Array(await blob.arrayBuffer());
    if (newBytes.byteLength >= bytes.byteLength) {
      return { bytes: new Uint8Array(bytes), compressed: false, mime };
    }
    return { bytes: newBytes, compressed: true, mime: outMime };
  } finally {
    bitmap?.close();
  }
}
