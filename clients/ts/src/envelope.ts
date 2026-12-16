import { StreamByteReader, concatByteArrays, utf8Decode, utf8Encode } from './encoding.ts';

export const ENVELOPE_TYPE_URL = 1;
export const ENVELOPE_TYPE_MESSAGE = 2;

export const FLAG_COMPRESSED = 0x01;
export const PADME_MIN_BYTES = 4096;
export const MAX_ROCKET_PAYLOAD_BYTES = 96 * 1024 * 1024; // 96 MiB
export const MAX_DECOMPRESS_BYTES = 128 * 1024 * 1024; // 128 MiB
export const DECOMPRESS_TIMEOUT_MS = 120_000;

export interface Attachment {
  name: string;
  data: Uint8Array;
}

export type RocketPayload =
  | { type: 1; url: string }
  | { type: 2; message: string; attachments: Attachment[] };

export interface PackedEnvelope {
  padded: Uint8Array<ArrayBuffer>;
  flags: number;
}

/**
 * Encodes a Rocket inner plaintext envelope (type 1 URL or type 2 Message + Attachments).
 */
export function encodeEnvelope(payload: RocketPayload): Uint8Array<ArrayBuffer> {
  if (payload.type === ENVELOPE_TYPE_URL) {
    const urlBytes = utf8Encode(payload.url);
    const out = new Uint8Array(5 + urlBytes.byteLength);
    const view = new DataView(out.buffer);
    out[0] = ENVELOPE_TYPE_URL;
    view.setUint32(1, urlBytes.byteLength, false);
    out.set(urlBytes, 5);
    return out;
  }

  const msgBytes = utf8Encode(payload.message);
  if (payload.attachments.length > 0xffff) {
    throw new Error('Too many attachments (max 65535)');
  }

  const parts: Uint8Array[] = [];
  const header = new Uint8Array(7 + msgBytes.byteLength);
  const hView = new DataView(header.buffer);
  header[0] = ENVELOPE_TYPE_MESSAGE;
  hView.setUint32(1, msgBytes.byteLength, false);
  header.set(msgBytes, 5);
  hView.setUint16(5 + msgBytes.byteLength, payload.attachments.length, false);
  parts.push(header);

  for (const att of payload.attachments) {
    const nameBytes = utf8Encode(att.name);
    if (nameBytes.byteLength > 0xffff) {
      throw new Error(`Attachment name too long: ${att.name}`);
    }
    const attHdr = new Uint8Array(2 + nameBytes.byteLength + 8);
    const aView = new DataView(attHdr.buffer);
    aView.setUint16(0, nameBytes.byteLength, false);
    attHdr.set(nameBytes, 2);
    aView.setBigUint64(2 + nameBytes.byteLength, BigInt(att.data.byteLength), false);
    parts.push(attHdr, att.data);
  }

  return concatByteArrays(parts);
}

/**
 * Decodes a Rocket inner plaintext envelope, validating lengths and rejecting trailing bytes.
 */
export function decodeEnvelope(bytes: Uint8Array): RocketPayload {
  if (bytes.byteLength < 5) {
    throw new Error('Envelope too short');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = bytes[0]!;

  if (type === ENVELOPE_TYPE_URL) {
    const urlLen = view.getUint32(1, false);
    if (5 + urlLen !== bytes.byteLength) {
      throw new Error('Invalid URL envelope length');
    }
    return {
      type: 1,
      url: utf8Decode(bytes.subarray(5, 5 + urlLen)),
    };
  }

  if (type === ENVELOPE_TYPE_MESSAGE) {
    const msgLen = view.getUint32(1, false);
    let offset = 5 + msgLen;
    if (offset + 2 > bytes.byteLength) {
      throw new Error('Truncated message envelope');
    }
    const message = utf8Decode(bytes.subarray(5, offset));
    const attCount = view.getUint16(offset, false);
    offset += 2;

    const attachments: Attachment[] = [];
    for (let i = 0; i < attCount; i++) {
      if (offset + 2 > bytes.byteLength) {
        throw new Error('Truncated attachment name length');
      }
      const nameLen = view.getUint16(offset, false);
      offset += 2;
      if (offset + nameLen + 8 > bytes.byteLength) {
        throw new Error('Truncated attachment header');
      }
      const name = utf8Decode(bytes.subarray(offset, offset + nameLen));
      offset += nameLen;
      const dataLenBig = view.getBigUint64(offset, false);
      offset += 8;
      if (dataLenBig > BigInt(bytes.byteLength - offset)) {
        throw new Error('Truncated attachment data');
      }
      const dataLen = Number(dataLenBig);
      const data = bytes.subarray(offset, offset + dataLen);
      offset += dataLen;
      attachments.push({ name, data });
    }

    if (offset !== bytes.byteLength) {
      throw new Error('Unexpected trailing bytes in message envelope');
    }
    return { type: 2, message, attachments };
  }

  throw new Error(`Unknown envelope type: ${type}`);
}

/**
 * Computes Padmé bucketed size (<= ~12% overhead).
 */
export function padmeSize(n: number): number {
  if (n <= 0) return 0;
  if (n <= 1) return 1;
  const e = Math.floor(Math.log2(n));
  const s = Math.floor(Math.log2(e)) + 1;
  const lastBits = e - s;
  if (lastBits <= 0) return n;
  const step = 2 ** lastBits;
  return Math.ceil(n / step) * step;
}

/**
 * Packs a Rocket payload with optional `deflate-raw` compression and Padmé padding
 * (4 KiB floor, 96 MiB ceiling, 8-byte `inner_stream_len` prefix).
 */
export async function packEnvelope(
  payload: RocketPayload,
  compress = true,
): Promise<PackedEnvelope> {
  const raw = encodeEnvelope(payload);
  let stream: Uint8Array = raw;
  let flags = 0x00;

  if (compress && typeof CompressionStream !== 'undefined') {
    const compressed = await deflateRaw(raw);
    if (compressed.byteLength < raw.byteLength) {
      stream = compressed;
      flags = FLAG_COMPRESSED;
    }
  }

  const unpaddedLen = 8 + stream.byteLength;
  if (unpaddedLen > MAX_ROCKET_PAYLOAD_BYTES) {
    throw new Error(`Payload size ${unpaddedLen} exceeds 96 MiB Rocket limit`);
  }

  const paddedTotal = Math.min(
    MAX_ROCKET_PAYLOAD_BYTES,
    Math.max(PADME_MIN_BYTES, padmeSize(unpaddedLen)),
  );
  const padded = new Uint8Array(paddedTotal);
  const view = new DataView(padded.buffer);
  view.setBigUint64(0, BigInt(stream.byteLength), false);
  padded.set(stream, 8);
  return { padded, flags };
}

/**
 * Strips Padmé padding, optionally decompresses `deflate-raw` (capped at 128 MiB and 120s),
 * and decodes the inner Rocket payload.
 */
export async function unpackEnvelope(
  padded: Uint8Array,
  flags: number,
): Promise<RocketPayload> {
  if ((flags & ~FLAG_COMPRESSED) !== 0) {
    throw new Error(`Unsupported envelope flags: 0x${flags.toString(16)}`);
  }
  if (padded.byteLength < 8) {
    throw new Error('Padded payload too short');
  }
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const streamLenBig = view.getBigUint64(0, false);
  if (streamLenBig > BigInt(padded.byteLength - 8)) {
    throw new Error('Invalid inner_stream_len');
  }
  const streamLen = Number(streamLenBig);
  const padding = padded.subarray(8 + streamLen);
  for (let i = 0; i < padding.byteLength; i++) {
    if (padding[i] !== 0) {
      throw new Error('Non-zero Padmé padding byte');
    }
  }
  const stream = padded.subarray(8, 8 + streamLen);

  const raw =
    (flags & FLAG_COMPRESSED) !== 0
      ? await inflateRawBounded(stream, MAX_DECOMPRESS_BYTES, DECOMPRESS_TIMEOUT_MS)
      : stream;

  return decodeEnvelope(raw);
}

const STREAM_CHUNK_BYTES = 16 * 1024;

function createChunkedSource(input: Uint8Array): ReadableStream<Uint8Array<ArrayBuffer>> {
  let offset = 0;
  return new ReadableStream<Uint8Array<ArrayBuffer>>({
    pull(controller) {
      if (offset >= input.byteLength) {
        controller.close();
        return;
      }
      const end = Math.min(offset + STREAM_CHUNK_BYTES, input.byteLength);
      const slice = input.subarray(offset, end);
      offset = end;
      controller.enqueue(
        slice.buffer instanceof ArrayBuffer
          ? (slice as Uint8Array<ArrayBuffer>)
          : new Uint8Array(slice),
      );
    },
  });
}

async function deflateRaw(input: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const cs = new CompressionStream('deflate-raw');
  const reader = createChunkedSource(input).pipeThrough(cs).getReader();
  const chunks: Uint8Array[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) chunks.push(value);
  }
  return concatByteArrays(chunks);
}

async function inflateRawBounded(
  input: Uint8Array,
  maxBytes: number,
  timeoutMs: number,
): Promise<Uint8Array<ArrayBuffer>> {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream is not available in this runtime');
  }

  const ds = new DecompressionStream('deflate-raw');
  const reader = createChunkedSource(input).pipeThrough(ds).getReader();

  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      void reader.cancel('Decompression timed out').catch(() => {});
      reject(new Error('Decompression timed out after 120s'));
    }, timeoutMs);
  });

  const decompressPromise = (async () => {
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel('Decompressed payload exceeds 128 MiB limit').catch(() => {});
          throw new Error(`Decompressed payload exceeds ${maxBytes} byte limit`);
        }
        chunks.push(value);
      }
    }
    return concatByteArrays(chunks);
  })();
  decompressPromise.catch(() => {});

  try {
    return await Promise.race([decompressPromise, timeoutPromise]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export interface UnpackHeaderInfo {
  type: 1 | 2;
  url?: string;
  message?: string;
  attachmentCount?: number;
}

export interface UnpackAttachmentMeta {
  name: string;
  mime: string;
  size: number;
}

export interface UnpackEnvelopeStreamCallbacks {
  onHeader?: (info: UnpackHeaderInfo) => void;
  onAttachmentMeta?: (index: number, meta: UnpackAttachmentMeta) => void;
  onAttachmentComplete?: (index: number, attachment: Attachment) => void;
}

const MIME_BY_EXT = new Map<string, string>([
  ['png', 'image/png'],
  ['jpg', 'image/jpeg'],
  ['jpeg', 'image/jpeg'],
  ['gif', 'image/gif'],
  ['webp', 'image/webp'],
  ['pdf', 'application/pdf'],
  ['txt', 'text/plain'],
  ['json', 'application/json'],
  ['zip', 'application/zip'],
  ['mp4', 'video/mp4'],
]);

function guessMimeFromName(name: string): string {
  const dot = name.lastIndexOf('.');
  if (dot < 0) return 'application/octet-stream';
  return MIME_BY_EXT.get(name.slice(dot + 1).toLowerCase()) ?? 'application/octet-stream';
}

/**
 * Incrementally unpacks a decrypted plaintext stream (stripping Padmé zero padding,
 * streaming through `DecompressionStream('deflate-raw')` with 128 MiB / 120s bounds
 * when `compressed` is true, and firing progressive header/attachment callbacks).
 */
export async function unpackEnvelopeStream(
  plaintextStream: ReadableStream<Uint8Array>,
  compressed: boolean,
  callbacks?: UnpackEnvelopeStreamCallbacks,
  signal?: AbortSignal,
): Promise<RocketPayload> {
  if (signal?.aborted) {
    throw new Error('Envelope unpacking aborted');
  }

  const ptReader = new StreamByteReader(plaintextStream);
  const onAbort = () => {
    void ptReader.cancel('Aborted').catch(() => {});
  };
  signal?.addEventListener('abort', onAbort, { once: true });

  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;
  let inDecompressRead = false;
  let activeDecompressMs = 0;
  let activeStartMs: number | null = null;
  let rejectTimeout: ((err: Error) => void) | undefined;
  let innerReader: StreamByteReader | undefined;
  let completed = false;

  const pauseDecompressTimer = () => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (activeStartMs !== null) {
      // Charge at least 1 ms per active tick to defeat coarse performance.now() quantization.
      activeDecompressMs += Math.max(1, performance.now() - activeStartMs);
      activeStartMs = null;
    }
  };

  const resumeDecompressTimer = () => {
    if (!inDecompressRead || !rejectTimeout || timedOut || timer !== undefined) return;
    const remainingMs = DECOMPRESS_TIMEOUT_MS - activeDecompressMs;
    if (remainingMs <= 0) {
      timedOut = true;
      void ptReader.cancel('Decompression timed out').catch(() => {});
      rejectTimeout(new Error('Decompression timed out after 120s'));
      return;
    }
    activeStartMs = performance.now();
    timer = setTimeout(() => {
      timedOut = true;
      void ptReader.cancel('Decompression timed out').catch(() => {});
      rejectTimeout?.(new Error('Decompression timed out after 120s'));
    }, remainingMs);
  };

  try {
    const lenBuf = await ptReader.readExact(8, 'Padded payload too short');
    const streamLenBig = new DataView(lenBuf.buffer).getBigUint64(0, false);
    if (streamLenBig > BigInt(MAX_ROCKET_PAYLOAD_BYTES - 8)) {
      throw new Error('Invalid inner_stream_len');
    }
    let remainingStreamBytes = Number(streamLenBig);

    // Feed exactly `inner_stream_len` bytes to the inner parser/decompressor,
    // leaving trailing Padmé zero-padding bytes in `ptReader` for verification.
    const boundedStream = new ReadableStream<Uint8Array<ArrayBuffer>>({
      async pull(controller) {
        if (remainingStreamBytes === 0) {
          controller.close();
          return;
        }
        // Do not count idle network/decryption wait toward the 120s decompression timeout.
        pauseDecompressTimer();
        let chunk: Uint8Array<ArrayBuffer>;
        try {
          chunk = await ptReader.readExact(
            Math.min(STREAM_CHUNK_BYTES, remainingStreamBytes),
            'Truncated inner envelope stream',
          );
        } finally {
          resumeDecompressTimer();
        }
        remainingStreamBytes -= chunk.byteLength;
        controller.enqueue(chunk);
      },
      async cancel(reason) {
        await ptReader.cancel(reason);
      },
    });

    let innerSource: ReadableStream<Uint8Array>;
    if (compressed) {
      if (typeof DecompressionStream === 'undefined') {
        throw new Error('DecompressionStream is not available in this runtime');
      }
      const ds = new DecompressionStream('deflate-raw');
      const decompressed = boundedStream.pipeThrough(ds);
      let decompressedBytes = 0;

      const timeoutPromise = new Promise<never>((_, reject) => {
        rejectTimeout = reject;
      });
      timeoutPromise.catch(() => {});

      const guarded = new ReadableStream<Uint8Array>({
        async pull(controller) {
          const reader = decompressed.getReader();
          inDecompressRead = true;
          resumeDecompressTimer();
          let readSettled = false;
          const readPromise = reader.read();
          readPromise.catch(() => {});
          try {
            const res = await Promise.race([readPromise, timeoutPromise]);
            readSettled = true;
            if (res.done) {
              inDecompressRead = false;
              pauseDecompressTimer();
              controller.close();
            } else if (res.value) {
              decompressedBytes += res.value.byteLength;
              if (decompressedBytes > MAX_DECOMPRESS_BYTES) {
                await reader.cancel('Decompressed payload exceeds 128 MiB limit').catch(() => {});
                throw new Error(`Decompressed payload exceeds ${MAX_DECOMPRESS_BYTES} byte limit`);
              }
              controller.enqueue(res.value);
            }
          } finally {
            inDecompressRead = false;
            pauseDecompressTimer();
            if (!readSettled) {
              await reader.cancel('Decompression timed out').catch(() => {});
            }
            reader.releaseLock();
          }
        },
        async cancel(reason) {
          inDecompressRead = false;
          pauseDecompressTimer();
          await decompressed.cancel(reason).catch(() => {});
        },
      });
      innerSource = guarded;
    } else {
      innerSource = boundedStream;
    }

    innerReader = new StreamByteReader(innerSource);
    const typeBuf = await innerReader.readExact(1, 'Envelope too short');
    const type = typeBuf[0]!;

    let result: RocketPayload;
    if (type === ENVELOPE_TYPE_URL) {
      const urlLenBuf = await innerReader.readExact(4, 'Truncated URL envelope');
      const urlLen = new DataView(urlLenBuf.buffer).getUint32(0, false);
      if (urlLen > MAX_DECOMPRESS_BYTES) {
        throw new Error('URL exceeds maximum size');
      }
      const urlBytes = await innerReader.readExact(urlLen, 'Invalid URL envelope length');
      const url = utf8Decode(urlBytes);
      callbacks?.onHeader?.({ type: 1, url });
      if (await innerReader.hasMore()) {
        throw new Error('Invalid URL envelope length');
      }
      result = { type: 1, url };
    } else if (type === ENVELOPE_TYPE_MESSAGE) {
      const msgLenBuf = await innerReader.readExact(4, 'Truncated message envelope');
      const msgLen = new DataView(msgLenBuf.buffer).getUint32(0, false);
      if (msgLen > MAX_DECOMPRESS_BYTES) {
        throw new Error('Message exceeds maximum size');
      }
      const msgBytes = await innerReader.readExact(msgLen, 'Truncated message envelope');
      const message = utf8Decode(msgBytes);
      const attCountBuf = await innerReader.readExact(2, 'Truncated message envelope');
      const attCount = new DataView(attCountBuf.buffer).getUint16(0, false);

      callbacks?.onHeader?.({ type: 2, message, attachmentCount: attCount });

      const attachments: Attachment[] = [];
      for (let i = 0; i < attCount; i++) {
        const nameLenBuf = await innerReader.readExact(2, 'Truncated attachment name length');
        const nameLen = new DataView(nameLenBuf.buffer).getUint16(0, false);
        const nameBytes = await innerReader.readExact(nameLen, 'Truncated attachment header');
        const name = utf8Decode(nameBytes);
        const dataLenBuf = await innerReader.readExact(8, 'Truncated attachment header');
        const dataLenBig = new DataView(dataLenBuf.buffer).getBigUint64(0, false);
        if (dataLenBig > BigInt(MAX_DECOMPRESS_BYTES)) {
          throw new Error('Attachment exceeds maximum size');
        }
        const size = Number(dataLenBig);
        callbacks?.onAttachmentMeta?.(i, { name, mime: guessMimeFromName(name), size });

        const data = await innerReader.readExact(size, 'Truncated attachment data');
        const att: Attachment = { name, data };
        attachments.push(att);
        callbacks?.onAttachmentComplete?.(i, att);
      }

      if (await innerReader.hasMore()) {
        throw new Error('Unexpected trailing bytes in message envelope');
      }
      result = { type: 2, message, attachments };
    } else {
      throw new Error(`Unknown envelope type: ${type}`);
    }

    // Drain and verify all trailing Padmé padding bytes are zero.
    for (;;) {
      const padChunk = await ptReader.readNextChunk();
      if (!padChunk) break;
      for (let i = 0; i < padChunk.byteLength; i++) {
        if (padChunk[i] !== 0) {
          throw new Error('Non-zero Padmé padding byte');
        }
      }
    }

    if (timedOut) {
      throw new Error('Decompression timed out after 120s');
    }
    completed = true;
    return result;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
    if (!completed) {
      await innerReader?.cancel('Envelope unpacking failed or aborted').catch(() => {});
      await ptReader.cancel('Envelope unpacking failed or aborted').catch(() => {});
    }
  }
}
