import {
  StreamByteReader,
  concatBytes,
  constantTimeEqual,
  hkdfSha256,
  sha256,
  toBufferSource,
  utf8Encode,
} from './encoding.ts';

export const WIRE_VERSION = 0x06;
export const HEADER_SIZE = 114;
export const CHUNK_SIZE = 16 * 1024 * 1024; // 16 MiB
export const MAX_CHUNKS = 6; // 96 MiB max
export const GCM_TAG_SIZE = 16;
export const DOWNLOAD_IDLE_TIMEOUT_MS = 60_000;

const EMPTY_SALT = new Uint8Array(0);
const CMT4_PREFIX = utf8Encode('rocket-v6-cmt4:');

export interface DerivedKeys {
  master: Uint8Array<ArrayBuffer>;
  lookupKey: Uint8Array<ArrayBuffer>;
  kek: Uint8Array<ArrayBuffer>;
  kCommit: Uint8Array<ArrayBuffer>;
  deleteToken: Uint8Array<ArrayBuffer>;
  deleteHash: Uint8Array<ArrayBuffer>;
}

export interface DecryptedBlob {
  plaintext: Uint8Array<ArrayBuffer>;
  flags: number;
}

export interface PreparedEncryptedChunks {
  dekBytes: Uint8Array<ArrayBuffer>;
  blobSalt: Uint8Array<ArrayBuffer>;
  flags: number;
  totalChunks: number;
  encryptedChunks: Uint8Array[];
  totalWireLen: number;
}

/**
 * Derives `master` and the 4 namespace-isolated subkeys + `delete_hash`
 * from `pre` (32 bytes) and `oprfOutput` (384-byte `I2OSP(s, 384)`).
 */
export async function deriveMasterAndSubkeys(
  pre: Uint8Array,
  oprfOutput: Uint8Array,
  instanceId: string,
  namespace: string,
): Promise<DerivedKeys> {
  if (pre.byteLength !== 32) {
    throw new Error(`pre must be 32 bytes, got ${pre.byteLength}`);
  }
  if (oprfOutput.byteLength !== 384) {
    throw new Error(`oprfOutput must be 384 bytes, got ${oprfOutput.byteLength}`);
  }

  const oprfHash = await sha256(oprfOutput);
  const ikm = concatBytes(pre, oprfHash);
  const masterSalt = utf8Encode(`rocket-v6-master:${instanceId}`);
  const masterInfo = utf8Encode(`v6:${namespace}`);
  const master = await hkdfSha256(ikm, masterSalt, masterInfo, 32);

  const [lookupKey, kek, kCommit, deleteToken] = await Promise.all([
    hkdfSha256(master, EMPTY_SALT, utf8Encode(`rocket-v6-lookup:${namespace}`), 32),
    hkdfSha256(master, EMPTY_SALT, utf8Encode(`rocket-v6-kek:${namespace}`), 32),
    hkdfSha256(master, EMPTY_SALT, utf8Encode(`rocket-v6-commit:${namespace}`), 32),
    hkdfSha256(master, EMPTY_SALT, utf8Encode(`rocket-v6-delete:${namespace}`), 32),
  ]);
  const deleteHash = await sha256(deleteToken);

  return {
    master,
    lookupKey,
    kek,
    kCommit,
    deleteToken,
    deleteHash,
  };
}

/**
 * Generates a fresh random DEK and blob_salt, and encrypts the plaintext stream
 * in 16 MiB AES-256-GCM chunks. Can run concurrently with Argon2id/OPRF key derivation.
 */
export async function encryptChunks(
  plaintextStream: Uint8Array,
  flags: number,
): Promise<PreparedEncryptedChunks> {
  if ((flags & 0xfe) !== 0) {
    throw new Error(`Invalid flags byte: 0x${flags.toString(16)}`);
  }
  const maxBytes = CHUNK_SIZE * MAX_CHUNKS;
  if (plaintextStream.byteLength > maxBytes) {
    throw new Error(`Plaintext exceeds ${maxBytes} byte maximum`);
  }

  const totalChunks = Math.max(1, Math.ceil(plaintextStream.byteLength / CHUNK_SIZE));
  const dekBytes = new Uint8Array(32);
  const blobSalt = new Uint8Array(16);
  crypto.getRandomValues(dekBytes);
  crypto.getRandomValues(blobSalt);

  const dekKey = await crypto.subtle.importKey('raw', dekBytes, 'AES-GCM', false, ['encrypt']);

  const encryptedChunks: Uint8Array[] = [];
  let totalWireLen = HEADER_SIZE;

  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE;
    const end = Math.min(start + CHUNK_SIZE, plaintextStream.byteLength);
    const chunkPt = plaintextStream.subarray(start, end);
    const isFinal = i === totalChunks - 1 ? 1 : 0;

    const iv = buildChunkIv(i);
    const aad = buildChunkAad(blobSalt, i, isFinal);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, dekKey, toBufferSource(chunkPt)),
    );

    const block = new Uint8Array(4 + ct.byteLength);
    new DataView(block.buffer).setUint32(0, chunkPt.byteLength, false);
    block.set(ct, 4);
    encryptedChunks.push(block);
    totalWireLen += block.byteLength;
  }

  return {
    dekBytes,
    blobSalt,
    flags,
    totalChunks,
    encryptedChunks,
    totalWireLen,
  };
}

/**
 * Wraps the DEK with `kek`, computes the CMT-4 `key_commit`, and prepends
 * the 114-byte Rocket 6.0.0 header to the encrypted chunks.
 */
export async function finalizeEncryptedBlob(
  prepared: PreparedEncryptedChunks,
  namespace: string,
  keys: DerivedKeys,
): Promise<Uint8Array<ArrayBuffer>> {
  const { dekBytes, blobSalt, flags, totalChunks, encryptedChunks, totalWireLen } = prepared;
  const wrapNonce = new Uint8Array(12);
  crypto.getRandomValues(wrapNonce);

  const kekKey = await crypto.subtle.importKey('raw', keys.kek, 'AES-GCM', false, ['encrypt']);
  const nsHash = (await sha256(utf8Encode(namespace))).subarray(0, 8);
  const wrapAad = buildWrapAad(flags, nsHash, keys.lookupKey, blobSalt, totalChunks);
  const wrappedDek = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapNonce, additionalData: wrapAad }, kekKey, dekBytes),
  );

  const keyCommit = await computeKeyCommit(
    keys.kCommit,
    nsHash,
    keys.lookupKey,
    blobSalt,
    wrapNonce,
    flags,
    totalChunks,
    wrappedDek,
  );

  const wire = new Uint8Array(totalWireLen);
  const hView = new DataView(wire.buffer);
  wire[0] = WIRE_VERSION;
  wire[1] = flags;
  wire.set(blobSalt, 2);
  wire.set(wrapNonce, 18);
  hView.setUint32(30, totalChunks, false);
  wire.set(keyCommit, 34);
  wire.set(wrappedDek, 66);

  let offset = HEADER_SIZE;
  for (const block of encryptedChunks) {
    wire.set(block, offset);
    offset += block.byteLength;
  }

  return wire;
}

/**
 * Encrypts a padded payload stream into the Rocket 6.0.0 114-byte header +
 * 16 MiB chunked AES-256-GCM wire format.
 */
export async function encryptBlob(
  plaintextStream: Uint8Array,
  flags: number,
  namespace: string,
  keys: DerivedKeys,
): Promise<Uint8Array<ArrayBuffer>> {
  const prepared = await encryptChunks(plaintextStream, flags);
  return finalizeEncryptedBlob(prepared, namespace, keys);
}

/**
 * Verifies the 114-byte Rocket header, checks `key_commit` in constant time
 * before any AES-GCM decrypt, unwraps the DEK, and decrypts all chunks.
 */
export async function decryptBlob(
  wire: Uint8Array,
  namespace: string,
  keys: DerivedKeys,
): Promise<DecryptedBlob> {
  if (wire.byteLength < HEADER_SIZE) {
    throw new Error('Ciphertext shorter than 114-byte header');
  }
  const version = wire[0]!;
  const flags = wire[1]!;
  if (version !== WIRE_VERSION) {
    throw new Error(`Unsupported wire version: 0x${version.toString(16)}`);
  }
  if ((flags & 0xfe) !== 0) {
    throw new Error(`Invalid flags byte: 0x${flags.toString(16)}`);
  }

  const hView = new DataView(wire.buffer, wire.byteOffset, HEADER_SIZE);
  const blobSalt = wire.subarray(2, 18);
  const wrapNonce = wire.subarray(18, 30);
  const totalChunks = hView.getUint32(30, false);
  if (totalChunks < 1 || totalChunks > MAX_CHUNKS) {
    throw new Error(`Invalid total_chunks: ${totalChunks}`);
  }

  const receivedCommit = wire.subarray(34, 66);
  const wrappedDek = wire.subarray(66, 114);
  const nsHash = (await sha256(utf8Encode(namespace))).subarray(0, 8);

  const expectedCommit = await computeKeyCommit(
    keys.kCommit,
    nsHash,
    keys.lookupKey,
    blobSalt,
    wrapNonce,
    flags,
    totalChunks,
    wrappedDek,
  );

  // Constant-time commitment check before any AES-GCM decryption.
  if (!constantTimeEqual(receivedCommit, expectedCommit)) {
    throw new Error('Key commitment verification failed');
  }

  const kekKey = await crypto.subtle.importKey('raw', keys.kek, 'AES-GCM', false, ['decrypt']);
  const wrapAad = buildWrapAad(flags, nsHash, keys.lookupKey, blobSalt, totalChunks);
  const dekBytes = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toBufferSource(wrapNonce), additionalData: wrapAad },
      kekKey,
      toBufferSource(wrappedDek),
    ),
  );
  const dekKey = await crypto.subtle.importKey('raw', dekBytes, 'AES-GCM', false, ['decrypt']);

  const ptChunks: Uint8Array[] = [];
  let offset = HEADER_SIZE;

  for (let i = 0; i < totalChunks; i++) {
    if (offset + 4 > wire.byteLength) {
      throw new Error(`Truncated chunk ${i} length`);
    }
    const chunkView = new DataView(wire.buffer, wire.byteOffset + offset, 4);
    const chunkPtLen = chunkView.getUint32(0, false);
    offset += 4;

    // Reject oversized chunk_pt_len before allocating or slicing.
    if (chunkPtLen > CHUNK_SIZE) {
      throw new Error(`Chunk ${i} plaintext length ${chunkPtLen} exceeds 16 MiB`);
    }
    if (i < totalChunks - 1 && chunkPtLen !== CHUNK_SIZE) {
      throw new Error(`Non-final chunk ${i} has length ${chunkPtLen}, expected ${CHUNK_SIZE}`);
    }

    const ctLen = chunkPtLen + GCM_TAG_SIZE;
    if (offset + ctLen > wire.byteLength) {
      throw new Error(`Truncated chunk ${i} ciphertext`);
    }

    const ct = wire.subarray(offset, offset + ctLen);
    offset += ctLen;

    const isFinal = i === totalChunks - 1 ? 1 : 0;
    const iv = buildChunkIv(i);
    const aad = buildChunkAad(blobSalt, i, isFinal);
    const pt = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, dekKey, toBufferSource(ct)),
    );
    ptChunks.push(pt);
  }

  if (offset !== wire.byteLength) {
    throw new Error(`Unexpected ${wire.byteLength - offset} trailing bytes after final chunk`);
  }

  return {
    plaintext: concatBytes(...ptChunks),
    flags,
  };
}

export interface DecryptStreamOptions {
  contentLength?: number | null;
  /** Maximum idle time (ms) without receiving bytes before aborting. Defaults to 60s. */
  idleTimeoutMs?: number;
  onDownloadProgress?: (bytesReceived: number, contentLength: number | null) => void;
  onHeader?: (info: { flags: number; totalChunks: number }) => void;
  onChunk?: (chunk: Uint8Array<ArrayBuffer>, chunkIndex: number, isFinal: boolean) => void;
}

export interface DecryptObjectStreamResult {
  stream: ReadableStream<Uint8Array<ArrayBuffer>>;
  header: Promise<{ flags: number; totalChunks: number }>;
}

/**
 * Incrementally verifies the 114-byte Rocket header, checks CMT-4 `key_commit`
 * in constant time, unwraps the DEK, and streams decrypted 16 MiB AES-256-GCM chunks
 * on demand via `pull()` backpressure with a 60s idle download timeout.
 */
export function decryptObjectStream(
  inputStream: ReadableStream<Uint8Array>,
  keys: DerivedKeys,
  namespace: string,
  options: DecryptStreamOptions = {},
): DecryptObjectStreamResult {
  let resolveHeader!: (info: { flags: number; totalChunks: number }) => void;
  let rejectHeader!: (err: unknown) => void;
  let headerSettled = false;

  const header = new Promise<{ flags: number; totalChunks: number }>((resolve, reject) => {
    resolveHeader = (info) => {
      headerSettled = true;
      resolve(info);
    };
    rejectHeader = (err) => {
      headerSettled = true;
      reject(err);
    };
  });
  header.catch(() => {});

  const contentLength = options.contentLength ?? null;
  const idleTimeoutMs = options.idleTimeoutMs ?? DOWNLOAD_IDLE_TIMEOUT_MS;
  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  let rejectIdle: ((err: Error) => void) | null = null;

  const clearIdleTimer = () => {
    if (idleTimer !== undefined) {
      clearTimeout(idleTimer);
      idleTimer = undefined;
    }
  };

  const resetIdleTimer = () => {
    clearIdleTimer();
    if (idleTimeoutMs <= 0 || !rejectIdle) return;
    const rejectFn = rejectIdle;
    idleTimer = setTimeout(() => {
      idleTimer = undefined;
      void reader.cancel('Download timed out due to inactivity');
      rejectFn(new Error('Download timed out due to inactivity'));
    }, idleTimeoutMs);
  };

  const reader = new StreamByteReader(inputStream, (bytesRead) => {
    if (rejectIdle) {
      resetIdleTimer();
    }
    options.onDownloadProgress?.(bytesRead, contentLength);
  });

  const withIdleTimeout = async <T>(op: () => Promise<T>): Promise<T> => {
    if (idleTimeoutMs <= 0) {
      return op();
    }
    let opDone = false;
    const idlePromise = new Promise<never>((_, reject) => {
      rejectIdle = reject;
    });
    idlePromise.catch(() => {});
    resetIdleTimer();
    const p = op();
    p.catch(() => {});
    try {
      const res = await Promise.race([p, idlePromise]);
      opDone = true;
      return res;
    } finally {
      clearIdleTimer();
      rejectIdle = null;
      if (!opDone) {
        void reader.cancel('Download timed out due to inactivity');
      }
    }
  };

  let dekKey: CryptoKey | undefined;
  let blobSalt: Uint8Array | undefined;
  let totalChunks = 0;
  let chunkIndex = 0;

  const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
    async start(controller) {
      try {
        const hdr = await withIdleTimeout(() =>
          reader.readExact(HEADER_SIZE, 'Ciphertext shorter than 114-byte header'),
        );
        const version = hdr[0]!;
        const flags = hdr[1]!;
        if (version !== WIRE_VERSION) {
          throw new Error(`Unsupported wire version: 0x${version.toString(16)}`);
        }
        if ((flags & 0xfe) !== 0) {
          throw new Error(`Invalid flags byte: 0x${flags.toString(16)}`);
        }

        const hView = new DataView(hdr.buffer, hdr.byteOffset, HEADER_SIZE);
        blobSalt = hdr.subarray(2, 18);
        const wrapNonce = hdr.subarray(18, 30);
        totalChunks = hView.getUint32(30, false);
        if (totalChunks < 1 || totalChunks > MAX_CHUNKS) {
          throw new Error(`Invalid total_chunks: ${totalChunks}`);
        }

        const receivedCommit = hdr.subarray(34, 66);
        const wrappedDek = hdr.subarray(66, 114);
        const nsHash = (await sha256(utf8Encode(namespace))).subarray(0, 8);

        const expectedCommit = await computeKeyCommit(
          keys.kCommit,
          nsHash,
          keys.lookupKey,
          blobSalt,
          wrapNonce,
          flags,
          totalChunks,
          wrappedDek,
        );

        if (!constantTimeEqual(receivedCommit, expectedCommit)) {
          throw new Error('Key commitment verification failed');
        }

        const kekKey = await crypto.subtle.importKey('raw', keys.kek, 'AES-GCM', false, ['decrypt']);
        const wrapAad = buildWrapAad(flags, nsHash, keys.lookupKey, blobSalt, totalChunks);
        const dekBytes = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: toBufferSource(wrapNonce), additionalData: wrapAad },
            kekKey,
            toBufferSource(wrappedDek),
          ),
        );
        dekKey = await crypto.subtle.importKey('raw', dekBytes, 'AES-GCM', false, ['decrypt']);

        const headerInfo = { flags, totalChunks };
        options.onHeader?.(headerInfo);
        resolveHeader(headerInfo);
      } catch (err) {
        clearIdleTimer();
        if (!headerSettled) {
          rejectHeader(err);
        }
        await reader.cancel(err);
        controller.error(err);
      }
    },
    async pull(controller) {
      if (chunkIndex >= totalChunks) {
        controller.close();
        return;
      }
      if (!dekKey || !blobSalt) {
        controller.error(new Error('Stream header not initialized'));
        return;
      }
      const i = chunkIndex++;
      try {
        const lenBytes = await withIdleTimeout(() =>
          reader.readExact(4, `Truncated chunk ${i} length`),
        );
        const chunkPtLen = new DataView(lenBytes.buffer).getUint32(0, false);

        if (chunkPtLen > CHUNK_SIZE) {
          throw new Error(`Chunk ${i} plaintext length ${chunkPtLen} exceeds 16 MiB`);
        }
        if (i < totalChunks - 1 && chunkPtLen !== CHUNK_SIZE) {
          throw new Error(`Non-final chunk ${i} has length ${chunkPtLen}, expected ${CHUNK_SIZE}`);
        }

        const ctLen = chunkPtLen + GCM_TAG_SIZE;
        const ct = await withIdleTimeout(() =>
          reader.readExact(ctLen, `Truncated chunk ${i} ciphertext`),
        );
        const moreBytes = await withIdleTimeout(() => reader.hasMore());
        if (i < totalChunks - 1 && !moreBytes) {
          throw new Error(`Truncated ciphertext stream before chunk ${i + 1}`);
        }
        if (i === totalChunks - 1 && moreBytes) {
          throw new Error('Unexpected trailing bytes after final chunk');
        }

        const isFinal = !moreBytes ? 1 : 0;
        const iv = buildChunkIv(i);
        const aad = buildChunkAad(blobSalt, i, isFinal);
        const pt = new Uint8Array(
          await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, dekKey, toBufferSource(ct)),
        );
        options.onChunk?.(pt, i, isFinal === 1);
        controller.enqueue(pt);
        if (chunkIndex >= totalChunks) {
          controller.close();
        }
      } catch (err) {
        clearIdleTimer();
        await reader.cancel(err);
        controller.error(err);
      }
    },
    async cancel(reason) {
      clearIdleTimer();
      await reader.cancel(reason);
    },
  });

  return { stream, header };
}

function buildChunkIv(chunkIndex: number): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setBigUint64(4, BigInt(chunkIndex), false);
  return iv;
}

function buildChunkAad(
  blobSalt: Uint8Array,
  chunkIndex: number,
  isFinal: number,
): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(25);
  aad[0] = WIRE_VERSION;
  aad.set(blobSalt, 1);
  const view = new DataView(aad.buffer);
  view.setUint32(17, chunkIndex, false);
  view.setUint32(21, isFinal, false);
  return aad;
}

function buildWrapAad(
  flags: number,
  nsHash: Uint8Array,
  lookupKey: Uint8Array,
  blobSalt: Uint8Array,
  totalChunks: number,
): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(62);
  aad[0] = WIRE_VERSION;
  aad[1] = flags;
  aad.set(nsHash, 2);
  aad.set(lookupKey, 10);
  aad.set(blobSalt, 42);
  new DataView(aad.buffer).setUint32(58, totalChunks, false);
  return aad;
}

async function computeKeyCommit(
  kCommit: Uint8Array,
  nsHash: Uint8Array,
  lookupKey: Uint8Array,
  blobSalt: Uint8Array,
  wrapNonce: Uint8Array,
  flags: number,
  totalChunks: number,
  wrappedDek: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const totalChunksBuf = new Uint8Array(4);
  new DataView(totalChunksBuf.buffer).setUint32(0, totalChunks, false);
  const input = concatBytes(
    CMT4_PREFIX,
    kCommit,
    nsHash,
    lookupKey,
    blobSalt,
    wrapNonce,
    new Uint8Array([flags]),
    totalChunksBuf,
    wrappedDek,
  );
  return sha256(input);
}
