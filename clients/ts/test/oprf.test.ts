import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  base64UrlDecodeStrict,
  base64UrlEncode,
  hkdfSha256,
  sha256,
  utf8Encode,
} from '../src/encoding.ts';
import {
  OPRF_MODULUS_BYTES,
  blindOprfInput,
  hashToOprfGroup,
  i2osp,
  modPow,
  os2ip,
  unblindOprfOutput,
  verifyOprfParams,
} from '../src/oprf.ts';

describe('oprf & strict base64url', () => {
  it('enforces strict unpadded base64url decoding', () => {
    const raw = new Uint8Array([1, 2, 3, 4, 5]);
    const enc = base64UrlEncode(raw);
    assert.deepEqual(base64UrlDecodeStrict(enc, 5), raw);

    assert.throws(() => base64UrlDecodeStrict(enc + '='), /Invalid base64url/);
    // Modify last char so unused trailing bits are non-zero
    const bad = enc.slice(0, -1) + 'B';
    assert.throws(() => base64UrlDecodeStrict(bad), /Non-zero base64url padding bits/);
  });

  it('verifies 9-challenge coprimality proof and performs full Blind RSA-3072 OPRF round-trip', async () => {
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 3072,
      publicExponent: 65537,
    });
    const jwk = privateKey.export({ format: 'jwk' });
    const nBytes = base64UrlDecodeStrict(jwk.n!, OPRF_MODULUS_BYTES);
    const n = os2ip(nBytes);
    const d = os2ip(base64UrlDecodeStrict(jwk.d!));

    const coprimeSalt = utf8Encode('rocket-v6-coprime');
    const coprimeProof: string[] = [];
    for (let j = 0; j < 9; j++) {
      const xBytes = await hkdfSha256(nBytes, coprimeSalt, new Uint8Array([j]), 400);
      const x = os2ip(xBytes) % n;
      const y = modPow(x, d, n);
      coprimeProof.push(base64UrlEncode(i2osp(y, OPRF_MODULUS_BYTES)));
    }

    const nHash = await sha256(nBytes);
    const keyId = Array.from(nHash.subarray(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');

    const verifiedKey = await verifyOprfParams({
      alg: 'rsa-3072-fdh-hkdf-sha256',
      key_id: keyId,
      n_b64: base64UrlEncode(nBytes),
      e: 65537,
      coprime_proof: coprimeProof,
      pow_bits: 0,
    });

    const pre = new Uint8Array(32).fill(0x42);
    const h = await hashToOprfGroup(pre, 'rocket.example.com', verifiedKey);
    const { b, bBytes, r } = blindOprfInput(h, verifiedKey);

    // Server evaluation: s_blind = b^d mod N
    const sBlind = modPow(os2ip(bBytes), d, n);
    const sBlindBytes = i2osp(sBlind, OPRF_MODULUS_BYTES);

    const sBytes = unblindOprfOutput(sBlindBytes, r, h, verifiedKey);
    const expectedS = i2osp(modPow(h, d, n), OPRF_MODULUS_BYTES);
    assert.deepEqual(sBytes, expectedS);
    assert.notEqual(b, h);

    // Tampered response must fail verification
    const tampered = new Uint8Array(sBlindBytes);
    tampered[383] = tampered[383]! ^ 1;
    assert.throws(() => unblindOprfOutput(tampered, r, h, verifiedKey), /verification failed|out of range/);

    // Tampered coprimality proof must fail
    const badProof = [...coprimeProof];
    badProof[4] = base64UrlEncode(i2osp(2n, OPRF_MODULUS_BYTES));
    await assert.rejects(
      () =>
        verifyOprfParams({
          alg: 'rsa-3072-fdh-hkdf-sha256',
          key_id: keyId,
          n_b64: base64UrlEncode(nBytes),
          e: 65537,
          coprime_proof: badProof,
          pow_bits: 0,
        }),
      /coprimality proof failed/,
    );

    // Mismatched key_id must fail
    await assert.rejects(
      () =>
        verifyOprfParams({
          alg: 'rsa-3072-fdh-hkdf-sha256',
          key_id: '0000000000000000',
          n_b64: base64UrlEncode(nBytes),
          e: 65537,
          coprime_proof: coprimeProof,
          pow_bits: 0,
        }),
      /key_id mismatch/,
    );

    // Empty or malformed key_id must fail (F-19)
    await assert.rejects(
      () =>
        verifyOprfParams({
          alg: 'rsa-3072-fdh-hkdf-sha256',
          key_id: '',
          n_b64: base64UrlEncode(nBytes),
          e: 65537,
          coprime_proof: coprimeProof,
          pow_bits: 0,
        }),
      /Invalid or missing OPRF key_id/,
    );
    await assert.rejects(
      () =>
        verifyOprfParams({
          alg: 'rsa-3072-fdh-hkdf-sha256',
          key_id: 'not-16-hex',
          n_b64: base64UrlEncode(nBytes),
          e: 65537,
          coprime_proof: coprimeProof,
          pow_bits: 0,
        }),
      /Invalid or missing OPRF key_id/,
    );

    // y >= n in coprime_proof must fail
    const outOfRangeProof = [...coprimeProof];
    outOfRangeProof[0] = base64UrlEncode(nBytes);
    await assert.rejects(
      () =>
        verifyOprfParams({
          alg: 'rsa-3072-fdh-hkdf-sha256',
          key_id: keyId,
          n_b64: base64UrlEncode(nBytes),
          e: 65537,
          coprime_proof: outOfRangeProof,
          pow_bits: 0,
        }),
      /out of range/,
    );

    // Modulus with small odd prime factor (3) must fail
    const smallFactorN = (1n << 3071n) + 1n; // 2^3071 + 1 is divisible by 3 (since 2^odd + 1 ≡ 0 mod 3)
    const smallFactorBytes = i2osp(smallFactorN, OPRF_MODULUS_BYTES);
    const smallHash = await sha256(smallFactorBytes);
    const smallKeyId = Array.from(smallHash.subarray(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
    await assert.rejects(
      () =>
        verifyOprfParams({
          alg: 'rsa-3072-fdh-hkdf-sha256',
          key_id: smallKeyId,
          n_b64: base64UrlEncode(smallFactorBytes),
          e: 65537,
          coprime_proof: coprimeProof,
          pow_bits: 0,
        }),
      /small prime factor/,
    );
  });

  it('modPow rejects negative exponents and returns 0n for mod === 1n', () => {
    assert.throws(() => modPow(2n, -1n, 7n), /Exponent must be non-negative/);
    assert.equal(modPow(123n, 0n, 1n), 0n);
    assert.equal(modPow(123n, 5n, 1n), 0n);
  });
});
