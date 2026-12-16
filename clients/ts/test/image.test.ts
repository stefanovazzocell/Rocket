import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  compressImageViaCanvas,
  detectCanvasFingerprintProtection,
  getImageDimensions,
  isSafeImageDimensions,
  stripImageMetadata,
} from '../src/image.ts';
import { concatBytes, utf8Encode } from '../src/encoding.ts';

function makeJpegSegment(marker: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff;
  out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
}

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.byteLength);
  new DataView(out.buffer).setUint32(0, data.byteLength, false);
  out.set(utf8Encode(type), 4);
  out.set(data, 8);
  // Dummy 4-byte CRC for structural tests
  return out;
}

describe('image', () => {
  it('strips JPEG APP1..APP15 and COM while preserving APP0, tables, and SOS..EOI', () => {
    const soi = new Uint8Array([0xff, 0xd8]);
    const app0 = makeJpegSegment(0xe0, utf8Encode('JFIF\0'));
    const app1 = makeJpegSegment(0xe1, utf8Encode('Exif\0\0secret-gps'));
    const com = makeJpegSegment(0xfe, utf8Encode('comment'));
    const dqt = makeJpegSegment(0xdb, new Uint8Array([0, 1, 2, 3]));
    const sos = makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 0]));
    const scanDataAndEoi = new Uint8Array([0x12, 0x34, 0xff, 0xd9]);

    const jpeg = concatBytes(soi, app0, app1, com, dqt, sos, scanDataAndEoi);
    const res = stripImageMetadata(jpeg);

    assert.equal(res.format, 'jpeg');
    assert.equal(res.stripped, true);
    assert.deepEqual(res.bytes, concatBytes(soi, app0, dqt, sos, scanDataAndEoi));
  });

  it('strips PNG eXIf, tEXt, iTXt, zTXt, and tIME while preserving IHDR, IDAT, and IEND', () => {
    const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = makePngChunk('IHDR', new Uint8Array(13));
    const exif = makePngChunk('eXIf', utf8Encode('II*\0'));
    const text = makePngChunk('tEXt', utf8Encode('Author\0Alice'));
    const itxt = makePngChunk('iTXt', utf8Encode('Comment\0\0\0\0\0hi'));
    const ztxt = makePngChunk('zTXt', utf8Encode('Raw\0\0compressed'));
    const time = makePngChunk('tIME', new Uint8Array(7));
    const idat = makePngChunk('IDAT', new Uint8Array([1, 2, 3, 4]));
    const iend = makePngChunk('IEND', new Uint8Array(0));

    const png = concatBytes(sig, ihdr, exif, text, itxt, ztxt, time, idat, iend);
    const res = stripImageMetadata(png);

    assert.equal(res.format, 'png');
    assert.equal(res.stripped, true);
    assert.deepEqual(res.bytes, concatBytes(sig, ihdr, idat, iend));
  });

  it('returns original copy with stripped=false on malformed JPEG/PNG or other formats', () => {
    const badJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x50]); // truncated segLen
    const r1 = stripImageMetadata(badJpeg);
    assert.equal(r1.format, 'jpeg');
    assert.equal(r1.stripped, false);
    assert.deepEqual(r1.bytes, badJpeg);

    const badPng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x04]);
    const r2 = stripImageMetadata(badPng);
    assert.equal(r2.format, 'png');
    assert.equal(r2.stripped, false);
    assert.deepEqual(r2.bytes, badPng);

    const other = utf8Encode('plain text');
    const r3 = stripImageMetadata(other);
    assert.equal(r3.format, 'other');
    assert.equal(r3.stripped, false);
    assert.deepEqual(r3.bytes, other);
  });

  it('detectCanvasFingerprintProtection returns true in non-browser Node runtime and skips compression', async () => {
    assert.equal(detectCanvasFingerprintProtection(), true);
    const input = new Uint8Array([1, 2, 3, 4]);
    const res = await compressImageViaCanvas(input, 'image/png');
    assert.equal(res.compressed, false);
    assert.deepEqual(res.bytes, input);
  });

  it('strips progressive JPEG post-SOS APP1/COM and trailing MPF/Ultra HDR data after EOI', () => {
    const soi = new Uint8Array([0xff, 0xd8]);
    const sos1 = makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 0]));
    // Entropy data containing stuffed 0xFF00 and RST0 (0xFFD0)
    const scan1 = new Uint8Array([0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56]);
    const postSosApp1 = makeJpegSegment(0xe1, utf8Encode('Exif\0\0progressive-gps'));
    const postSosCom = makeJpegSegment(0xfe, utf8Encode('hidden-comment'));
    const sos2 = makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 0]));
    const scan2 = new Uint8Array([0x78, 0x9a]);
    const eoi = new Uint8Array([0xff, 0xd9]);
    const trailingMpf = concatBytes(
      new Uint8Array([0xff, 0xd8]),
      makeJpegSegment(0xe1, utf8Encode('Exif\0\0mpf-secondary-gps')),
      new Uint8Array([0xff, 0xd9]),
    );

    const jpeg = concatBytes(soi, sos1, scan1, postSosApp1, postSosCom, sos2, scan2, eoi, trailingMpf);
    const res = stripImageMetadata(jpeg);

    assert.equal(res.format, 'jpeg');
    assert.equal(res.stripped, true);
    assert.deepEqual(res.bytes, concatBytes(soi, sos1, scan1, sos2, scan2, eoi));

    // EOI before SOS must return stripped=false
    const eoiBeforeSos = concatBytes(soi, postSosApp1, eoi);
    const badRes = stripImageMetadata(eoiBeforeSos);
    assert.equal(badRes.stripped, false);
    assert.deepEqual(badRes.bytes, eoiBeforeSos);
  });

  it('parses PNG/JPEG/GIF/WebP dimensions and rejects oversized images in compressImageViaCanvas', async () => {
    // PNG 640x480
    const pngIhdr = new Uint8Array(13);
    new DataView(pngIhdr.buffer).setUint32(0, 640, false);
    new DataView(pngIhdr.buffer).setUint32(4, 480, false);
    const png = concatBytes(
      new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      makePngChunk('IHDR', pngIhdr),
    );
    assert.deepEqual(getImageDimensions(png), { width: 640, height: 480, format: 'png' });
    assert.equal(isSafeImageDimensions(getImageDimensions(png)), true);

    // JPEG SOF0 800x600
    const sof0Payload = new Uint8Array(7);
    new DataView(sof0Payload.buffer).setUint16(1, 600, false);
    new DataView(sof0Payload.buffer).setUint16(3, 800, false);
    const jpeg = concatBytes(new Uint8Array([0xff, 0xd8]), makeJpegSegment(0xc0, sof0Payload));
    assert.deepEqual(getImageDimensions(jpeg), { width: 800, height: 600, format: 'jpeg' });

    // GIF 320x240
    const gif = new Uint8Array(10);
    gif.set(utf8Encode('GIF89a'), 0);
    new DataView(gif.buffer).setUint16(6, 320, true);
    new DataView(gif.buffer).setUint16(8, 240, true);
    assert.deepEqual(getImageDimensions(gif), { width: 320, height: 240, format: 'gif' });

    // WebP VP8X 1024x768
    const webp = new Uint8Array(30);
    webp.set(utf8Encode('RIFF'), 0);
    webp.set(utf8Encode('WEBP'), 8);
    webp.set(utf8Encode('VP8X'), 12);
    const wMinus1 = 1024 - 1;
    const hMinus1 = 768 - 1;
    webp[24] = wMinus1 & 0xff;
    webp[25] = (wMinus1 >> 8) & 0xff;
    webp[26] = (wMinus1 >> 16) & 0xff;
    webp[27] = hMinus1 & 0xff;
    webp[28] = (hMinus1 >> 8) & 0xff;
    webp[29] = (hMinus1 >> 16) & 0xff;
    assert.deepEqual(getImageDimensions(webp), { width: 1024, height: 768, format: 'webp' });

    // Oversized PNG (20000x20000) must be rejected before createImageBitmap
    const hugeIhdr = new Uint8Array(13);
    new DataView(hugeIhdr.buffer).setUint32(0, 20000, false);
    new DataView(hugeIhdr.buffer).setUint32(4, 20000, false);
    const hugePng = concatBytes(
      new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      makePngChunk('IHDR', hugeIhdr),
    );
    assert.equal(isSafeImageDimensions(getImageDimensions(hugePng)), false);
    await assert.rejects(() => compressImageViaCanvas(hugePng, 'image/png'), /exceed safe bounds/);
  });

  it('enforces PNG strict allowlist and strips trailing bytes after IEND (F-05)', () => {
    const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = makePngChunk('IHDR', new Uint8Array(13));
    const srgb = makePngChunk('sRGB', new Uint8Array([0]));
    const cabx = makePngChunk('caBX', utf8Encode('c2pa-provenance'));
    const zxif = makePngChunk('zXIf', utf8Encode('compressed-exif'));
    const idat = makePngChunk('IDAT', new Uint8Array([1, 2, 3]));
    const iend = makePngChunk('IEND', new Uint8Array(0));
    const trailing = utf8Encode('appended-secret-payload');

    const png = concatBytes(sig, ihdr, srgb, cabx, zxif, idat, iend, trailing);
    const res = stripImageMetadata(png);
    assert.equal(res.format, 'png');
    assert.equal(res.stripped, true);
    assert.deepEqual(res.bytes, concatBytes(sig, ihdr, srgb, idat, iend));
  });

  it('strips WebP RIFF EXIF and XMP chunks, updates VP8X flags and RIFF size (F-05)', () => {
    const makeRiffChunk = (fourcc: string, data: Uint8Array): Uint8Array => {
      const pad = data.byteLength & 1;
      const out = new Uint8Array(8 + data.byteLength + pad);
      out.set(utf8Encode(fourcc), 0);
      new DataView(out.buffer).setUint32(4, data.byteLength, true);
      out.set(data, 8);
      return out;
    };

    const vp8xData = new Uint8Array(10);
    vp8xData[0] = 0x10 | 0x08 | 0x04; // Alpha + EXIF + XMP
    const vp8x = makeRiffChunk('VP8X', vp8xData);
    const vp8 = makeRiffChunk('VP8 ', new Uint8Array([1, 2, 3, 4]));
    const exif = makeRiffChunk('EXIF', utf8Encode('Exif\0\0gps'));
    const xmp = makeRiffChunk('XMP ', utf8Encode('<xmp/>'));
    const body = concatBytes(vp8x, vp8, exif, xmp);

    const header = new Uint8Array(12);
    header.set(utf8Encode('RIFF'), 0);
    new DataView(header.buffer).setUint32(4, 4 + body.byteLength, true);
    header.set(utf8Encode('WEBP'), 8);
    const webp = concatBytes(header, body, utf8Encode('trailing'));

    const res = stripImageMetadata(webp);
    assert.equal(res.format, 'webp');
    assert.equal(res.stripped, true);

    const outView = new DataView(res.bytes.buffer, res.bytes.byteOffset, res.bytes.byteLength);
    assert.equal(outView.getUint32(4, true), res.bytes.byteLength - 8);
    // VP8X flags should retain Alpha (0x10) and clear EXIF (0x08) and XMP (0x04)
    assert.equal(res.bytes[20], 0x10);
    // Output must not contain EXIF or XMP bytes
    const asText = new TextDecoder('latin1').decode(res.bytes);
    assert.ok(!asText.includes('EXIF'));
    assert.ok(!asText.includes('XMP '));
    assert.ok(!asText.includes('trailing'));
  });

  it('scans GIF Image Descriptors and enforces 40M pixel cap (F-15)', () => {
    // 10x10 logical screen, no GCT, followed by 0x2C Image Descriptor of 8000x8000
    const gif = new Uint8Array(13 + 10 + 3);
    gif.set(utf8Encode('GIF89a'), 0);
    const v = new DataView(gif.buffer);
    v.setUint16(6, 10, true); // logical width
    v.setUint16(8, 10, true); // logical height
    gif[10] = 0x00; // no GCT
    gif[13] = 0x2c; // Image Descriptor
    v.setUint16(14, 0, true); // left
    v.setUint16(16, 0, true); // top
    v.setUint16(18, 8000, true); // frame width
    v.setUint16(20, 8000, true); // frame height
    gif[22] = 0x00; // no LCT
    gif[23] = 0x02; // LZW min code size
    gif[24] = 0x00; // empty sub-block
    gif[25] = 0x3b; // trailer

    const dims = getImageDimensions(gif);
    assert.deepEqual(dims, { width: 8000, height: 8000, format: 'gif' });
    assert.equal(isSafeImageDimensions(dims), false); // 64M > 40M cap

    // 7000x7000 = 49M pixels exceeds 40M cap (even though <= 16384 per side)
    assert.equal(isSafeImageDimensions({ width: 7000, height: 7000, format: 'png' }), false);
    assert.equal(isSafeImageDimensions({ width: 6000, height: 6000, format: 'png' }), true);

    // Crafted GIF with >= 10,000 padding bytes before an oversized frame must fail closed (null)
    const paddedGif = new Uint8Array(13 + 10_005 + 10);
    paddedGif.set(utf8Encode('GIF89a'), 0);
    const pv = new DataView(paddedGif.buffer);
    pv.setUint16(6, 10, true);
    pv.setUint16(8, 10, true);
    paddedGif[10] = 0x00;
    paddedGif[13 + 10_005] = 0x2c;
    pv.setUint16(13 + 10_005 + 5, 65535, true);
    pv.setUint16(13 + 10_005 + 7, 65535, true);
    assert.equal(getImageDimensions(paddedGif), null);
  });
});
