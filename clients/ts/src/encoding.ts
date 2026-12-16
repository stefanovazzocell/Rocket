/**
 * Shared byte, Base64URL, and WebCrypto HKDF/SHA-256 helpers.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export function utf8Encode(str: string): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(str) as Uint8Array<ArrayBuffer>;
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

/**
 * Concatenates an array of Uint8Arrays into a single newly allocated Uint8Array
 * without variadic spread (safe for large chunk counts).
 */
export function concatByteArrays(arrays: ReadonlyArray<Uint8Array>): Uint8Array<ArrayBuffer> {
  let totalLength = 0;
  for (const arr of arrays) {
    totalLength += arr.byteLength;
  }
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.byteLength;
  }
  return result;
}

/**
 * Concatenates multiple Uint8Arrays into a single newly allocated Uint8Array.
 */
export function concatBytes(...arrays: ReadonlyArray<Uint8Array>): Uint8Array<ArrayBuffer> {
  return concatByteArrays(arrays);
}

/**
 * Constant-time equality comparison for two equal-length byte arrays.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Encodes bytes as unpadded base64url (RFC 4648 §5).
 */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

/**
 * Decodes an unpadded base64url string with strict length and trailing-bit checks,
 * matching Go's `base64.RawURLEncoding.Strict()`.
 */
export function base64UrlDecodeStrict(encoded: string, expectedBytes?: number): Uint8Array<ArrayBuffer> {
  if (!BASE64URL_RE.test(encoded)) {
    throw new Error('Invalid base64url characters');
  }
  const rem = encoded.length % 4;
  if (rem === 1) {
    throw new Error('Invalid base64url length');
  }
  if (rem === 2 || rem === 3) {
    // Check that unused trailing bits are zero (strict canonical encoding).
    const lastChar = encoded.charAt(encoded.length - 1);
    const val = base64UrlCharValue(lastChar);
    const unusedBits = rem === 2 ? 4 : 2;
    const mask = (1 << unusedBits) - 1;
    if ((val & mask) !== 0) {
      throw new Error('Non-zero base64url padding bits');
    }
  }

  const padded = encoded.replace(/-/g, '+').replace(/_/g, '/') + (rem === 2 ? '==' : rem === 3 ? '=' : '');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (expectedBytes !== undefined && bytes.byteLength !== expectedBytes) {
    throw new Error(`Expected ${expectedBytes} decoded bytes, got ${bytes.byteLength}`);
  }
  return bytes;
}

function base64UrlCharValue(ch: string): number {
  const code = ch.charCodeAt(0);
  if (code >= 65 && code <= 90) return code - 65; // A-Z
  if (code >= 97 && code <= 122) return code - 71; // a-z
  if (code >= 48 && code <= 57) return code + 4; // 0-9
  if (code === 45) return 62; // -
  if (code === 95) return 63; // _
  throw new Error('Invalid base64url character');
}

/**
 * Computes SHA-256 via WebCrypto.
 */
export async function sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const buf = await crypto.subtle.digest('SHA-256', toBufferSource(data));
  return new Uint8Array(buf);
}

/**
 * Computes full HKDF-SHA256 (Extract + Expand) via WebCrypto.
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey('raw', toBufferSource(ikm), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toBufferSource(salt),
      info: toBufferSource(info),
    },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Returns a fresh ArrayBuffer-backed view safe for WebCrypto BufferSource arguments.
 */
export function toBufferSource(data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (data.buffer instanceof ArrayBuffer && data.byteOffset === 0 && data.byteLength === data.buffer.byteLength) {
    return data as Uint8Array<ArrayBuffer>;
  }
  return new Uint8Array(data);
}

/**
 * Incremental byte reader over a `ReadableStream<Uint8Array>` with exact-length
 * reads and 1-byte EOF lookahead.
 */
export class StreamByteReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly queue: Uint8Array[] = [];
  private headOffset = 0;
  private buffered = 0;
  private eof = false;
  bytesRead = 0;

  constructor(
    stream: ReadableStream<Uint8Array>,
    private readonly onBytes?: (totalRead: number) => void,
  ) {
    this.reader = stream.getReader();
  }

  async ensure(n: number): Promise<boolean> {
    while (this.buffered < n && !this.eof) {
      const { done, value } = await this.reader.read();
      if (done) {
        this.eof = true;
        break;
      }
      if (value && value.byteLength > 0) {
        this.queue.push(value);
        this.buffered += value.byteLength;
        this.bytesRead += value.byteLength;
        this.onBytes?.(this.bytesRead);
      }
    }
    return this.buffered >= n;
  }

  async readExact(n: number, eofMessage: string): Promise<Uint8Array<ArrayBuffer>> {
    if (n === 0) return new Uint8Array(0);
    if (!(await this.ensure(n))) {
      throw new Error(eofMessage);
    }
    const first = this.queue[0]!;
    const availInFirst = first.byteLength - this.headOffset;
    if (availInFirst >= n) {
      const slice = first.slice(this.headOffset, this.headOffset + n);
      this.headOffset += n;
      this.buffered -= n;
      if (this.headOffset === first.byteLength) {
        this.queue.shift();
        this.headOffset = 0;
      }
      return slice;
    }

    const out = new Uint8Array(n);
    let written = 0;
    while (written < n) {
      const chunk = this.queue[0]!;
      const take = Math.min(n - written, chunk.byteLength - this.headOffset);
      out.set(chunk.subarray(this.headOffset, this.headOffset + take), written);
      written += take;
      this.headOffset += take;
      this.buffered -= take;
      if (this.headOffset === chunk.byteLength) {
        this.queue.shift();
        this.headOffset = 0;
      }
    }
    return out;
  }

  async hasMore(): Promise<boolean> {
    return this.ensure(1);
  }

  async readNextChunk(): Promise<Uint8Array<ArrayBuffer> | null> {
    if (!(await this.ensure(1))) return null;
    const chunk = this.queue.shift()!;
    const slice = this.headOffset === 0 ? new Uint8Array(chunk) : chunk.slice(this.headOffset);
    this.headOffset = 0;
    this.buffered -= slice.byteLength;
    return slice;
  }

  async cancel(reason?: unknown): Promise<void> {
    await this.reader.cancel(reason).catch(() => {});
  }
}
