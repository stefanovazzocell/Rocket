import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  estimateEntropyBits,
  estimateShareIdEntropy,
  generateShareId,
  isCrockfordGrouped,
  isUriUnreserved,
  normalizeShareId,
  parseShareId,
} from '../src/share-id.ts';

describe('share-id', () => {
  it('generates 80-bit and 60-bit Crockford Base32 IDs without I, L, O, U', () => {
    for (let i = 0; i < 20; i++) {
      const id80 = generateShareId(80);
      assert.equal(id80.length, 19);
      assert.equal(isCrockfordGrouped(id80), true);
      assert.doesNotMatch(id80, /[ILOU]/);

      const id60 = generateShareId(60);
      assert.equal(id60.length, 14);
      assert.equal(isCrockfordGrouped(id60), true);
      assert.doesNotMatch(id60, /[ILOU]/);
    }
  });

  it('normalizes Crockford IDs (ASCII trim, uppercase, O->0, I/L->1) and rejects Unicode/NFKC', () => {
    const parsed = parseShareId('  abcd-efgh-ijkl-mnop  ', { isGenerated: true });
    assert.equal(parsed.isCrockford, true);
    assert.equal(parsed.normalized, 'ABCD-EFGH-1JK1-MN0P');
    assert.equal(parsed.entropyBits, 80);

    const parsed60 = parseShareId('abcd-efgh-jkm1', { isGenerated: true });
    assert.equal(parsed60.isCrockford, true);
    assert.equal(parsed60.entropyBits, 60);

    // Fullwidth NFKC, emoji, and NBSP characters must be rejected
    assert.throws(() => parseShareId('\uFF41bcd-efgh-jkm1'), /URI-unreserved/);
    assert.throws(() => parseShareId('\u00A0abcd-efgh-jkm1'), /URI-unreserved/);
    assert.throws(() => parseShareId('rocket-🚀-share'), /URI-unreserved/);
  });

  it('scores user-typed weak repeated Crockford IDs low unless isGenerated is true', () => {
    const weak16 = parseShareId('aaaa-aaaa-aaaa-aaaa');
    assert.equal(weak16.isCrockford, true);
    assert.ok(weak16.entropyBits < 40, `expected < 40 bits, got ${weak16.entropyBits}`);

    const weak12 = parseShareId('0000-0000-0000');
    assert.equal(weak12.isCrockford, true);
    assert.ok(weak12.entropyBits < 40, `expected < 40 bits, got ${weak12.entropyBits}`);

    assert.equal(estimateShareIdEntropy('AAAA-AAAA-AAAA-AAAA', { isGenerated: true }), 80);
    assert.ok(estimateShareIdEntropy('AAAA-AAAA-AAAA-AAAA') < 40);
  });

  it('keeps URI-friendly custom share IDs (including ones with U/u) verbatim', () => {
    const withU = parseShareId('  abcd-efgu-ijkl-mnop  ');
    assert.equal(withU.isCrockford, false);
    assert.equal(withU.normalized, 'abcd-efgu-ijkl-mnop');

    const passphrase = normalizeShareId('Correct-Horse_Battery.Staple~1');
    assert.equal(passphrase, 'Correct-Horse_Battery.Staple~1');
    assert.ok(estimateShareIdEntropy(passphrase) > 80);

    // 15-char hyphenated custom ID must score strictly < 80 bits (not inflated by hyphens)
    assert.ok(estimateEntropyBits('TYAB-5RE7-X8T8-KE5') < 80);
  });

  it('restricts custom share IDs to RFC 3986 unreserved ASCII', () => {
    assert.equal(isUriUnreserved('Valid_ID-123.~test'), true);
    assert.equal(isUriUnreserved('bad!id'), false);
    assert.equal(isUriUnreserved('has space'), false);
    assert.equal(isUriUnreserved('path/slash'), false);
    assert.equal(isUriUnreserved('café'), false);

    assert.throws(() => normalizeShareId('bad!share'), /URI-unreserved/);
    assert.throws(() => normalizeShareId('bad share'), /URI-unreserved/);
    assert.throws(() => normalizeShareId('bad/share'), /URI-unreserved/);
  });

  it('enforces [4..256] UTF-8 byte length bounds', () => {
    assert.throws(() => normalizeShareId('abc'), /between 4 and 256/);
    assert.equal(normalizeShareId('abcd'), 'abcd');
    assert.throws(() => normalizeShareId('a'.repeat(257)), /between 4 and 256/);
  });
});
