import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';
import { writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  argon2idFallback,
  base64UrlEncode,
  blindOprfInput,
  buildPowInput,
  calculatePowBits,
  createRocketShare,
  decryptBlob,
  deriveMasterAndSubkeys,
  derivePreKey,
  encryptBlob,
  generateShareId,
  hashToOprfGroup,
  hkdfSha256,
  normalizeShareId,
  packEnvelope,
  padmeSize,
  RocketClient,
  sha256,
  sha256Sync,
  sizeBucketForLength,
  solvePow,
  unblindOprfOutput,
  unpackEnvelope,
  utf8Encode,
  type RocketPayload,
} from '../../../clients/ts/src/index.ts';

// --- Deterministic Seeded PRNG (Mulberry32) ---
class SeededRng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  nextU32(): number {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  }
  nextInt(min: number, maxInclusive: number): number {
    const span = maxInclusive - min + 1;
    return min + (this.nextU32() % span);
  }
  nextBytes(len: number): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(new ArrayBuffer(len));
    for (let i = 0; i < len; i++) {
      out[i] = this.nextU32() & 0xff;
    }
    return out;
  }
}

function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

function fromHex(hex: string): Uint8Array<ArrayBuffer> {
  const buf = Buffer.from(hex, 'hex');
  const out = new Uint8Array(new ArrayBuffer(buf.length));
  out.set(buf);
  return out;
}

class GoBatchClient {
  private proc: ChildProcessWithoutNullStreams;
  private lines: AsyncIterator<string>;

  constructor(binPath: string) {
    this.proc = spawn(binPath, ['batch'], { stdio: ['pipe', 'pipe', 'inherit'] });
    const rl = createInterface({ input: this.proc.stdout, crlfDelay: Infinity });
    this.lines = rl[Symbol.asyncIterator]();
  }

  async call(req: Record<string, unknown>): Promise<Record<string, any>> {
    this.proc.stdin.write(JSON.stringify(req) + '\n');
    const next = await this.lines.next();
    if (next.done) {
      throw new Error('Go batch process exited unexpectedly');
    }
    return JSON.parse(next.value) as Record<string, any>;
  }

  close(): void {
    this.proc.stdin.end();
    this.proc.kill();
  }
}

function runRustBatch(binPath: string, commands: string[]): string[] {
  const res = spawnSync(binPath, {
    input: commands.join('\n') + '\n',
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
  if (res.status !== 0) {
    throw new Error(`Rust helper failed (${res.status}): ${res.stderr}`);
  }
  return res.stdout
    .trim()
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
}

async function runKats(go: GoBatchClient, rustBin: string): Promise<number> {
  let checks = 0;

  // 1. RFC 9106 Section 5.3 Argon2id (with secret/ad in Rust; Go tested via go test)
  {
    const pwdHex = '01'.repeat(32);
    const saltHex = '02'.repeat(16);
    const secHex = '03'.repeat(8);
    const adHex = '04'.repeat(12);
    const [rustOut] = runRustBatch(rustBin, [
      `ARGON2ID 3 32 4 32 ${pwdHex} ${saltHex} ${secHex} ${adHex}`,
    ]);
    assert.equal(
      rustOut,
      '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
      'Rust RFC 9106 §5.3 Argon2id mismatch',
    );
    checks++;

    // Also verify Go, TS, and Rust agree on p=4, T=32, m=32, t=3 (without secret/ad)
    const pwd = fromHex(pwdHex);
    const salt = fromHex(saltHex);
    const tsHex = toHex(argon2idFallback({ password: pwd, salt, m: 32, t: 3, p: 4, keyLen: 32 }));
    const goRes = await go.call({
      op: 'argon2id',
      password_hex: pwdHex,
      salt_hex: saltHex,
      t: 3,
      m: 32,
      p: 4,
      key_len: 32,
    });
    assert.equal(goRes.ok, true, goRes.error);
    const [rustNoSecHex] = runRustBatch(rustBin, [
      `ARGON2ID 3 32 4 32 ${pwdHex} ${saltHex} - -`,
    ]);
    assert.equal(tsHex, goRes.hex, 'TS vs Go Argon2id (p=4,m=32,t=3) mismatch');
    assert.equal(tsHex, rustNoSecHex, 'TS vs Rust Argon2id (p=4,m=32,t=3) mismatch');
    checks++;
  }

  // 2. RFC 7693 Appendix A BLAKE2b-512("abc")
  {
    const abcHex = Buffer.from('abc', 'utf8').toString('hex');
    const [rustBlake] = runRustBatch(rustBin, [`BLAKE2B 64 ${abcHex}`]);
    const nodeBlake = createHash('blake2b512').update('abc').digest('hex');
    const expected =
      'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1' +
      '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923';
    assert.equal(rustBlake, expected, 'Rust RFC 7693 BLAKE2b-512 mismatch');
    assert.equal(nodeBlake, expected, 'Node RFC 7693 BLAKE2b-512 mismatch');
    checks++;
  }

  // 3. NIST FIPS 180-4 SHA-256
  const shaVectors: Array<[string, string]> = [
    ['', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
    ['abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
    [
      'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    ],
  ];
  for (const [msg, expected] of shaVectors) {
    const bytes = utf8Encode(msg);
    const tsAsync = toHex(await sha256(bytes));
    const tsSync = toHex(sha256Sync(bytes));
    const goRes = await go.call({ op: 'sha256', data_hex: toHex(bytes) });
    assert.equal(goRes.ok, true);
    assert.equal(tsAsync, expected, `TS async SHA-256 mismatch for ${JSON.stringify(msg)}`);
    assert.equal(tsSync, expected, `TS sync SHA-256 mismatch for ${JSON.stringify(msg)}`);
    assert.equal(goRes.hex, expected, `Go SHA-256 mismatch for ${JSON.stringify(msg)}`);
    checks++;
  }

  // 4. RFC 5869 Appendix A.1 HKDF-SHA256
  {
    const ikmHex = '0b'.repeat(22);
    const saltHex = '000102030405060708090a0b0c';
    const infoHex = 'f0f1f2f3f4f5f6f7f8f9';
    const expected =
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf' +
      '34007208d5b887185865';
    const tsOut = toHex(await hkdfSha256(fromHex(ikmHex), fromHex(saltHex), fromHex(infoHex), 42));
    const goRes = await go.call({
      op: 'hkdf_sha256',
      ikm_hex: ikmHex,
      salt_hex: saltHex,
      info_hex: infoHex,
      len: 42,
    });
    assert.equal(goRes.ok, true, goRes.error);
    assert.equal(tsOut, expected, 'TS RFC 5869 A.1 HKDF-SHA256 mismatch');
    assert.equal(goRes.hex, expected, 'Go RFC 5869 A.1 HKDF-SHA256 mismatch');
    checks++;
  }

  return checks;
}

async function runFuzz(go: GoBatchClient, rustBin: string): Promise<Record<string, number>> {
  const rng = new SeededRng(0x524f434b);
  const counts: Record<string, number> = {
    argon2id: 0,
    share_id: 0,
    padme: 0,
    envelope: 0,
    crypto: 0,
    pow: 0,
  };

  // 1. 30 Argon2id cases across Go, TS, and Rust
  {
    const rustCmds: string[] = [];
    const tsHexes: string[] = [];
    const goHexes: string[] = [];
    const mChoices = [8, 10, 16, 24, 32, 48, 64, 128, 256, 512, 1024];
    const keyLens = [4, 16, 32, 64];

    for (let i = 0; i < 30; i++) {
      const p = i < 4 ? i + 1 : rng.nextInt(1, 4);
      const validMs = mChoices.filter((m) => m >= 8 * p && (i < 25 || m <= 256));
      const m = validMs[rng.nextInt(0, validMs.length - 1)]!;
      const t = rng.nextInt(1, 3);
      const keyLen = keyLens[rng.nextInt(0, keyLens.length - 1)]!;
      const pwdLen = i === 0 ? 0 : rng.nextInt(1, 64);
      const saltLen = rng.nextInt(8, 32);
      const pwd = rng.nextBytes(pwdLen);
      const salt = rng.nextBytes(saltLen);

      const pwdHex = toHex(pwd);
      const saltHex = toHex(salt);

      tsHexes.push(toHex(argon2idFallback({ password: pwd, salt, m, t, p, keyLen })));
      const goRes = await go.call({
        op: 'argon2id',
        password_hex: pwdHex,
        salt_hex: saltHex,
        t,
        m,
        p,
        key_len: keyLen,
      });
      assert.equal(goRes.ok, true, `Go argon2id case ${i} failed: ${goRes.error}`);
      goHexes.push(goRes.hex);
      rustCmds.push(
        `ARGON2ID ${t} ${m} ${p} ${keyLen} ${pwdHex || '-'} ${saltHex || '-'} - -`,
      );
    }

    const rustHexes = runRustBatch(rustBin, rustCmds);
    assert.equal(rustHexes.length, 30);
    for (let i = 0; i < 30; i++) {
      assert.equal(tsHexes[i], goHexes[i], `Argon2id fuzz case ${i}: TS != Go`);
      assert.equal(tsHexes[i], rustHexes[i], `Argon2id fuzz case ${i}: TS != Rust`);
      counts.argon2id++;
    }
  }

  // 2. 30 Share ID normalization cases (20 Crockford grouped + 5 custom passphrases + 5 invalid)
  {
    const aliasMap: Record<string, string> = { '0': 'o', '1': 'l' };
    for (let i = 0; i < 20; i++) {
      const bits = i % 2 === 0 ? 80 : 60;
      const base = generateShareId(bits);
      let mutated = '';
      for (const ch of base) {
        if (ch === '-') {
          mutated += '-';
          continue;
        }
        const r = rng.nextInt(0, 4);
        if (r === 0 && aliasMap[ch]) {
          mutated += aliasMap[ch];
        } else if (r === 1) {
          mutated += ch.toLowerCase();
        } else {
          mutated += ch;
        }
      }
      if (rng.nextInt(0, 1) === 0) mutated = `  ${mutated}  `;
      const tsNorm = normalizeShareId(mutated);
      const goRes = await go.call({ op: 'normalize_share_id', share_id: mutated });
      assert.equal(goRes.ok, true, `Go normalize_share_id failed for ${mutated}: ${goRes.error}`);
      assert.equal(tsNorm, goRes.normalized, `ShareID mismatch for ${mutated}`);
      counts.share_id++;
    }

    const customIds = [
      '  Custom-Passphrase-With-U  ',
      'ABCD-EFGH-JKLM-NPQU',
      'mixedCase12345',
      'rocket_v6.share~1',
      'x'.repeat(256),
    ];
    for (const custom of customIds) {
      const tsNorm = normalizeShareId(custom);
      const goRes = await go.call({ op: 'normalize_share_id', share_id: custom });
      assert.equal(goRes.ok, true, `Go normalize_share_id failed for ${custom}: ${goRes.error}`);
      assert.equal(tsNorm, goRes.normalized, `Custom ShareID mismatch for ${custom}`);
      counts.share_id++;
    }

    const invalidIds = [
      '',
      'a',
      'abc',
      '   ab   ',
      'x'.repeat(257),
      'rocket-🚀-share',
      '\uFF41bcd-efgh-jkm1',
      '\u00A0test1234',
    ];
    for (const bad of invalidIds) {
      let tsErr = false;
      try {
        normalizeShareId(bad);
      } catch {
        tsErr = true;
      }
      const goRes = await go.call({ op: 'normalize_share_id', share_id: bad });
      assert.equal(tsErr, true, `TS should reject invalid share ID ${JSON.stringify(bad)}`);
      assert.equal(goRes.ok, false, `Go should reject invalid share ID ${JSON.stringify(bad)}`);
      counts.share_id++;
    }
  }

  // 3. 30 Padme length cases
  {
    const fixed = [0, 1, 2, 3, 4095, 4096, 4097, 65535, 65536, 16 * 1024 * 1024];
    for (let i = 0; i < 30; i++) {
      const n = i < fixed.length ? fixed[i]! : rng.nextInt(0, 64 * 1024 * 1024);
      const tsLen = padmeSize(n);
      const goRes = await go.call({ op: 'padme', n });
      assert.equal(goRes.ok, true);
      assert.equal(tsLen, goRes.padme_size, `Padme mismatch for n=${n}`);
      counts.padme++;
    }
  }

  // 4. 30 Type 1/2 Envelope + deflate-raw cross-unpacking cases
  {
    for (let i = 0; i < 30; i++) {
      let payload: RocketPayload;
      let goReq: Record<string, unknown>;
      if (i % 3 === 0) {
        const url =
          i === 0
            ? 'https://example.com/rocket?x=1#frag'
            : `https://example.com/${'a'.repeat(rng.nextInt(10, 500))}/${rng.nextU32()}`;
        payload = { type: 1, url };
        goReq = { op: 'pack_envelope', type: 1, url };
      } else {
        const msg =
          i % 2 === 0
            ? `Message #${i}: ` + 'hello rocket '.repeat(rng.nextInt(1, 50))
            : `Unicode 🚀 ${i} ${toHex(rng.nextBytes(16))}`;
        const attCount = rng.nextInt(0, 3);
        const attachments = [];
        const goAtts = [];
        for (let a = 0; a < attCount; a++) {
          const name = `file-${i}-${a}.bin`;
          const data =
            a % 2 === 0
              ? utf8Encode('compressible-data-'.repeat(rng.nextInt(0, 200)))
              : rng.nextBytes(rng.nextInt(0, 4096));
          attachments.push({ name, data });
          goAtts.push({ name, data_hex: toHex(data) });
        }
        payload = { type: 2, message: msg, attachments };
        goReq = { op: 'pack_envelope', type: 2, message: msg, attachments: goAtts };
      }

      // TS -> Go
      const tsPacked = await packEnvelope(payload, true);
      const goUnpack = await go.call({
        op: 'unpack_envelope',
        padded_hex: toHex(tsPacked.padded),
        flags: tsPacked.flags,
      });
      assert.equal(goUnpack.ok, true, `Go unpack failed on case ${i}: ${goUnpack.error}`);
      assert.equal(goUnpack.type, payload.type);
      if (payload.type === 1) {
        assert.equal(goUnpack.url, payload.url);
      } else {
        assert.equal(goUnpack.message, payload.message);
        assert.equal(goUnpack.attachments.length, payload.attachments.length);
        for (let a = 0; a < payload.attachments.length; a++) {
          assert.equal(goUnpack.attachments[a].name, payload.attachments[a]!.name);
          assert.equal(goUnpack.attachments[a].data_hex, toHex(payload.attachments[a]!.data));
        }
      }

      // Go -> TS
      const goPacked = await go.call(goReq);
      assert.equal(goPacked.ok, true, `Go pack failed on case ${i}: ${goPacked.error}`);
      const tsUnpack = await unpackEnvelope(fromHex(goPacked.padded_hex), goPacked.flags);
      assert.equal(tsUnpack.type, payload.type);
      if (payload.type === 1) {
        assert.equal(tsUnpack.url, payload.url);
      } else {
        assert.equal(tsUnpack.message, payload.message);
        assert.equal(tsUnpack.attachments.length, payload.attachments.length);
        for (let a = 0; a < payload.attachments.length; a++) {
          assert.equal(tsUnpack.attachments[a]!.name, payload.attachments[a]!.name);
          assert.equal(toHex(tsUnpack.attachments[a]!.data), toHex(payload.attachments[a]!.data));
        }
      }

      counts.envelope++;
    }
  }

  // 5. 30 Key Derivation + 114-byte Header + Chunked AES-256-GCM + CMT-4 cases (including 1 multi-chunk >16 MiB)
  {
    for (let i = 0; i < 30; i++) {
      const pre = rng.nextBytes(32);
      const oprfS = rng.nextBytes(384);
      const instanceId = `inst-${i}.rocket.local`;
      const ns = i % 2 === 0 ? 'rocket' : `ns_${i}`;

      const tsKeys = await deriveMasterAndSubkeys(pre, oprfS, instanceId, ns);
      const goKeys = await go.call({
        op: 'derive_keys',
        pre_hex: toHex(pre),
        oprf_s_hex: toHex(oprfS),
        instance_id: instanceId,
        namespace: ns,
      });
      assert.equal(goKeys.ok, true, goKeys.error);
      assert.equal(toHex(tsKeys.master), goKeys.master_hex, `Master key mismatch at ${i}`);
      assert.equal(toHex(tsKeys.lookupKey), goKeys.lookup_hex, `LookupKey mismatch at ${i}`);
      assert.equal(toHex(tsKeys.kek), goKeys.kek_hex, `KEK mismatch at ${i}`);
      assert.equal(toHex(tsKeys.kCommit), goKeys.kcommit_hex, `KCommit mismatch at ${i}`);
      assert.equal(toHex(tsKeys.deleteToken), goKeys.delete_token_hex, `DeleteToken mismatch at ${i}`);
      assert.equal(toHex(tsKeys.deleteHash), goKeys.delete_hash_hex, `DeleteHash mismatch at ${i}`);

      const plainLen = i === 29 ? 16 * 1024 * 1024 + 1234 : i === 0 ? 1 : rng.nextInt(1, 32768);
      const plain = rng.nextBytes(plainLen);
      const flags = i % 2;

      // TS encrypt -> Go decrypt
      const tsWire = await encryptBlob(plain, flags, ns, tsKeys);
      const goDec = await go.call({
        op: 'decrypt_blob',
        lookup_key_hex: toHex(tsKeys.lookupKey),
        kek_hex: toHex(tsKeys.kek),
        kcommit_hex: toHex(tsKeys.kCommit),
        namespace: ns,
        wire_hex: toHex(tsWire),
      });
      assert.equal(goDec.ok, true, `Go decrypt_blob failed at ${i} (len=${plainLen}): ${goDec.error}`);
      assert.equal(goDec.flags, flags);
      assert.equal(goDec.plain_hex, toHex(plain));

      // Go encrypt -> TS decrypt
      const goEnc = await go.call({
        op: 'encrypt_blob',
        lookup_key_hex: toHex(tsKeys.lookupKey),
        kek_hex: toHex(tsKeys.kek),
        kcommit_hex: toHex(tsKeys.kCommit),
        namespace: ns,
        flags,
        plaintext_hex: toHex(plain),
      });
      assert.equal(goEnc.ok, true, `Go encrypt_blob failed at ${i}: ${goEnc.error}`);
      const tsDec = await decryptBlob(fromHex(goEnc.wire_hex), ns, tsKeys);
      assert.equal(tsDec.flags, flags);
      assert.equal(toHex(tsDec.plaintext), toHex(plain));

      counts.crypto++;
    }
  }

  // 6. 30 71-byte Hashcash PoW cases
  {
    const ops = ['G', 'P', 'U', 'D', 'O'] as const;
    const bodySizes = [0, 1, 1024, 1025, 262144, 262145, 1048576, 33554432, 96 * 1024 * 1024];
    for (let i = 0; i < 30; i++) {
      const bodyBytes = i < bodySizes.length ? bodySizes[i]! : rng.nextInt(0, 96 * 1024 * 1024);
      const op = ops[i % ops.length]!;
      const ns = i % 2 === 0 ? 'rocket' : 'custom_ns';
      const keySlot = rng.nextBytes(32);
      const timestampSec = 1700000000 + rng.nextInt(0, 1000000);
      const nonce = BigInt(rng.nextU32()) | (BigInt(rng.nextU32()) << 32n);
      const policy = {
        get_bits: 16,
        post_base_bits: 18,
        post_size_step_bits: 1,
        delete_bits: 24,
      };
      const oprfPowBits = 12;

      const tsSizeBucket = sizeBucketForLength(bodyBytes);
      const tsDiff = calculatePowBits(op, policy, tsSizeBucket, oprfPowBits);
      const tsInput = buildPowInput(ns, op, keySlot, timestampSec, tsSizeBucket, nonce);
      const tsDigest = sha256Sync(tsInput);

      const goRes = await go.call({
        op: 'pow_info',
        body_bytes: bodyBytes,
        pow_op: op,
        namespace: ns,
        key_slot_hex: toHex(keySlot),
        timestamp_sec: timestampSec,
        size_bucket: tsSizeBucket,
        nonce: Number(nonce & 0x1fffffffffffffn), // only use 53-bit safe nonces for JSON roundtrip
        policy,
        oprf_pow_bits: oprfPowBits,
      });

      // Re-test with 53-bit safe nonce so JSON number in Go matches BigInt in TS
      const safeNonce = BigInt(rng.nextU32()) | (BigInt(rng.nextInt(0, 0x1fffff)) << 32n);
      const tsInputSafe = buildPowInput(ns, op, keySlot, timestampSec, tsSizeBucket, safeNonce);
      const tsDigestSafe = sha256Sync(tsInputSafe);
      const goResSafe = await go.call({
        op: 'pow_info',
        body_bytes: bodyBytes,
        pow_op: op,
        namespace: ns,
        key_slot_hex: toHex(keySlot),
        timestamp_sec: timestampSec,
        size_bucket: tsSizeBucket,
        nonce: Number(safeNonce),
        policy,
        oprf_pow_bits: oprfPowBits,
      });

      assert.equal(goResSafe.ok, true, goResSafe.error);
      assert.equal(tsSizeBucket, goResSafe.size_bucket, `SizeBucket mismatch at ${i}`);
      assert.equal(tsDiff, goResSafe.difficulty, `Difficulty mismatch at ${i}`);
      assert.equal(toHex(tsInputSafe), goResSafe.hex, `PoW input 71B mismatch at ${i}`);
      assert.equal(tsInputSafe.byteLength, 71);
      // Verify leading zero bits agrees with Go
      let lzb = 0;
      for (const b of tsDigestSafe) {
        if (b === 0) {
          lzb += 8;
        } else {
          lzb += Math.clz32(b) - 24;
          break;
        }
      }
      assert.equal(lzb, goResSafe.leading_zero, `LeadingZeroBits mismatch at ${i}`);
      void goRes;
      void tsDigest;
      counts.pow++;
    }
  }

  return counts;
}

async function tsGetEnvelope(client: RocketClient, ns: string, shareId: string): Promise<RocketPayload> {
  const params = await client.fetchParams(ns);
  const norm = normalizeShareId(shareId);
  const pre = await derivePreKey(norm, params.instanceId);
  const h = await hashToOprfGroup(pre, params.instanceId, params.oprfKey);
  const { bBytes, r } = blindOprfInput(h, params.oprfKey);

  let oprfPowHeader: string | undefined;
  if (params.oprfKey.powBits > 0) {
    const keySlot = await sha256(bBytes);
    oprfPowHeader = solvePow({
      namespace: ns,
      op: 'O',
      keySlot,
      bits: params.oprfKey.powBits,
      sizeBucket: 10,
      clockOffsetSec: params.clockOffsetSec,
    }).header;
  }
  const sBlind = await client.evaluateOprf(bBytes, params.oprfKey.keyId, oprfPowHeader);
  const oprfOut = unblindOprfOutput(sBlind, r, h, params.oprfKey);
  const keys = await deriveMasterAndSubkeys(pre, oprfOut, params.instanceId, ns);

  const pow = solvePow({
    namespace: ns,
    op: 'G',
    keySlot: keys.lookupKey,
    bits: params.namespace.pow.get_bits,
    sizeBucket: 10,
    clockOffsetSec: params.clockOffsetSec,
  });
  const wire = await client.getObject(ns, keys.lookupKey, pow.header);
  const { plaintext, flags } = await decryptBlob(wire, ns, keys);
  return unpackEnvelope(plaintext, flags);
}

async function runE2E(goBin: string, baseUrl: string): Promise<number> {
  const client = new RocketClient({ baseUrl });
  const ns = 'rocket';
  let checks = 0;

  // --- 1. TS -> Server -> Go (URL share) ---
  const urlPayload: RocketPayload = { type: 1, url: 'https://rocket.example.com/interop/ts-to-go?ok=1' };
  const tsUrlRes = await createRocketShare({
    client,
    payload: urlPayload,
    namespace: ns,
    ttlSec: 300,
  });
  const goGetUrl = spawnSync(goBin, ['e2e-get', baseUrl, ns, tsUrlRes.shareId], { encoding: 'utf8' });
  assert.equal(goGetUrl.status, 0, `Go e2e-get URL failed: ${goGetUrl.stderr}`);
  const goUrlJson = JSON.parse(goGetUrl.stdout);
  assert.equal(goUrlJson.type, 1);
  assert.equal(goUrlJson.url, urlPayload.url);
  checks++;

  // --- 2. TS -> Server -> Go (Message + Attachments share) ---
  const attBin = new Uint8Array(new ArrayBuffer(2048));
  for (let i = 0; i < attBin.length; i++) attBin[i] = (i * 37) & 0xff;
  const msgPayload: RocketPayload = {
    type: 2,
    message: 'Hello from TS to Go! 🚀',
    attachments: [
      { name: 'hello.txt', data: utf8Encode('plain text attachment') },
      { name: 'binary.dat', data: attBin },
    ],
  };
  const tsMsgRes = await createRocketShare({
    client,
    payload: msgPayload,
    namespace: ns,
    ttlSec: 300,
  });
  const goGetMsg = spawnSync(goBin, ['e2e-get', baseUrl, ns, tsMsgRes.shareId], { encoding: 'utf8' });
  assert.equal(goGetMsg.status, 0, `Go e2e-get Msg failed: ${goGetMsg.stderr}`);
  const goMsgJson = JSON.parse(goGetMsg.stdout);
  assert.equal(goMsgJson.type, 2);
  assert.equal(goMsgJson.message, msgPayload.message);
  assert.equal(goMsgJson.attachments.length, 2);
  assert.equal(goMsgJson.attachments[0].name, 'hello.txt');
  assert.equal(Buffer.from(goMsgJson.attachments[0].data_b64, 'base64').toString('utf8'), 'plain text attachment');
  assert.equal(goMsgJson.attachments[1].name, 'binary.dat');
  assert.equal(
    Buffer.from(goMsgJson.attachments[1].data_b64, 'base64').toString('hex'),
    Buffer.from(attBin).toString('hex'),
  );
  checks++;

  // --- 3. Go -> Server -> TS (URL share) ---
  const goUrlShareId = generateShareId(80);
  const tmpUrlFile = join(tmpdir(), `rocket-interop-url-${Date.now()}.json`);
  writeFileSync(tmpUrlFile, JSON.stringify({ type: 1, url: 'https://rocket.example.com/interop/go-to-ts' }));
  try {
    const goCreateUrl = spawnSync(goBin, ['e2e-create', baseUrl, ns, goUrlShareId, tmpUrlFile, '300'], {
      encoding: 'utf8',
    });
    assert.equal(goCreateUrl.status, 0, `Go e2e-create URL failed: ${goCreateUrl.stderr}`);
  } finally {
    unlinkSync(tmpUrlFile);
  }
  const tsFetchedUrl = await tsGetEnvelope(client, ns, goUrlShareId);
  assert.equal(tsFetchedUrl.type, 1);
  assert.equal(tsFetchedUrl.url, 'https://rocket.example.com/interop/go-to-ts');
  checks++;

  // --- 4. Go -> Server -> TS (Message + Attachments share) ---
  const goMsgShareId = generateShareId(80);
  const tmpMsgFile = join(tmpdir(), `rocket-interop-msg-${Date.now()}.json`);
  writeFileSync(
    tmpMsgFile,
    JSON.stringify({
      type: 2,
      message: 'Hello from Go to TS!',
      attachments: [
        { name: 'note.md', data_b64: Buffer.from('# Rocket 6.0.0\n').toString('base64') },
        { name: 'rand.bin', data_b64: Buffer.from(attBin).toString('base64') },
      ],
    }),
  );
  try {
    const goCreateMsg = spawnSync(goBin, ['e2e-create', baseUrl, ns, goMsgShareId, tmpMsgFile, '300'], {
      encoding: 'utf8',
    });
    assert.equal(goCreateMsg.status, 0, `Go e2e-create Msg failed: ${goCreateMsg.stderr}`);
  } finally {
    unlinkSync(tmpMsgFile);
  }
  const tsFetchedMsg = await tsGetEnvelope(client, ns, goMsgShareId);
  assert.equal(tsFetchedMsg.type, 2);
  assert.equal(tsFetchedMsg.message, 'Hello from Go to TS!');
  assert.equal(tsFetchedMsg.attachments.length, 2);
  assert.equal(tsFetchedMsg.attachments[0]!.name, 'note.md');
  assert.equal(Buffer.from(tsFetchedMsg.attachments[0]!.data).toString('utf8'), '# Rocket 6.0.0\n');
  assert.equal(tsFetchedMsg.attachments[1]!.name, 'rand.bin');
  assert.equal(toHex(tsFetchedMsg.attachments[1]!.data), toHex(attBin));
  checks++;

  // --- 5. Expiration & Tombstone checks ---
  const params = await client.fetchParams(ns);
  const lookupKeyB64 = base64UrlEncode(tsUrlRes.keys.lookupKey);

  // 5a. GET must NOT include X-KV-Expires-At header
  const getPow = solvePow({
    namespace: ns,
    op: 'G',
    keySlot: tsUrlRes.keys.lookupKey,
    bits: params.namespace.pow.get_bits,
    sizeBucket: 10,
    clockOffsetSec: params.clockOffsetSec,
  });
  const rawGetRes = await fetch(`${baseUrl}/v1/ns/${ns}/object`, {
    method: 'GET',
    headers: { 'X-KV-Key': lookupKeyB64, 'X-KV-PoW': getPow.header },
  });
  assert.equal(rawGetRes.status, 200);
  assert.equal(
    rawGetRes.headers.get('X-KV-Expires-At'),
    null,
    'GET response MUST NOT expose X-KV-Expires-At',
  );
  checks++;

  // 5b. DELETE removes the share
  const delPow = solvePow({
    namespace: ns,
    op: 'D',
    keySlot: tsUrlRes.keys.lookupKey,
    bits: params.namespace.pow.delete_bits,
    sizeBucket: 10,
    clockOffsetSec: params.clockOffsetSec,
  });
  await client.deleteObject(ns, tsUrlRes.keys.lookupKey, delPow.header, tsUrlRes.keys.deleteToken);

  const getAfterDelPow = solvePow({
    namespace: ns,
    op: 'G',
    keySlot: tsUrlRes.keys.lookupKey,
    bits: params.namespace.pow.get_bits,
    sizeBucket: 10,
    clockOffsetSec: params.clockOffsetSec + 1,
  });
  const getAfterDel = await fetch(`${baseUrl}/v1/ns/${ns}/object`, {
    method: 'GET',
    headers: { 'X-KV-Key': lookupKeyB64, 'X-KV-PoW': getAfterDelPow.header },
  });
  assert.equal(getAfterDel.status, 404, `Expected 404 after DELETE, got ${getAfterDel.status}`);
  checks++;

  // 5c. Re-POSTing the same key returns 409 Conflict (tombstone)
  const dummyBody = new Uint8Array(new ArrayBuffer(128));
  const repostPow = solvePow({
    namespace: ns,
    op: 'P',
    keySlot: tsUrlRes.keys.lookupKey,
    bits: calculatePowBits('P', params.namespace.pow, sizeBucketForLength(dummyBody.byteLength)),
    sizeBucket: sizeBucketForLength(dummyBody.byteLength),
    clockOffsetSec: params.clockOffsetSec + 1,
  });
  const repostRes = await fetch(`${baseUrl}/v1/ns/${ns}/object`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/octet-stream',
      'X-KV-Key': lookupKeyB64,
      'X-KV-PoW': repostPow.header,
      'X-KV-Delete-Hash': base64UrlEncode(tsUrlRes.keys.deleteHash),
      'X-KV-TTL': '300',
    },
    body: dummyBody,
  });
  assert.equal(repostRes.status, 409, `Expected 409 Conflict on tombstoned key, got ${repostRes.status}`);
  checks++;

  return checks;
}

async function main(): Promise<void> {
  const mode = process.argv[2];
  const goBin = process.argv[3]!;
  const arg3 = process.argv[4]!;

  if (mode === 'unit') {
    const rustBin = arg3;
    const go = new GoBatchClient(goBin);
    try {
      const katCount = await runKats(go, rustBin);
      console.log(`KATs passed: ${katCount} checks`);
      const fuzzCounts = await runFuzz(go, rustBin);
      console.log(`Differential fuzzing passed: ${JSON.stringify(fuzzCounts)}`);
    } finally {
      go.close();
    }
  } else if (mode === 'e2e') {
    const baseUrl = arg3;
    const e2eCount = await runE2E(goBin, baseUrl);
    console.log(`Live E2E server interop passed: ${e2eCount} checks`);
  } else {
    console.error('usage: interop <unit|e2e> <goBin> <rustBin|baseUrl>');
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
