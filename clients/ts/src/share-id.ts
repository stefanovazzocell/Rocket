import { utf8Encode } from './encoding.ts';

/** Crockford Base32 alphabet (excludes I, L, O, U). */
export const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export const MIN_SHARE_ID_BYTES = 4;
export const MAX_SHARE_ID_BYTES = 256;

/**
 * Checks whether `s` matches the 12-char (60-bit) or 16-char (80-bit)
 * grouped Crockford pattern `xxxx-xxxx-xxxx` or `xxxx-xxxx-xxxx-xxxx`
 * (excluding 'U' and 'u') using a linear charCodeAt scan without regex.
 */
export function isCrockfordGrouped(s: string): boolean {
  const len = s.length;
  if (len !== 14 && len !== 19) {
    return false;
  }
  for (let i = 0; i < len; i++) {
    const code = s.charCodeAt(i);
    if (i === 4 || i === 9 || i === 14) {
      if (code !== 45) return false; // '-'
      continue;
    }
    const isDigit = code >= 48 && code <= 57; // 0-9
    const isUpper = (code >= 65 && code <= 84) || (code >= 86 && code <= 90); // A-T, V-Z
    const isLower = (code >= 97 && code <= 116) || (code >= 118 && code <= 122); // a-t, v-z
    if (!isDigit && !isUpper && !isLower) {
      return false;
    }
  }
  return true;
}

/**
 * Checks whether `s` contains only RFC 3986 unreserved ASCII characters
 * (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) using a linear charCodeAt scan.
 */
export function isUriUnreserved(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    const ok =
      (code >= 65 && code <= 90) || // A-Z
      (code >= 97 && code <= 122) || // a-z
      (code >= 48 && code <= 57) || // 0-9
      code === 45 || // -
      code === 46 || // .
      code === 95 || // _
      code === 126; // ~
    if (!ok) {
      return false;
    }
  }
  return s.length > 0;
}

export type ShareIdBits = 60 | 80;

export interface NormalizedShareId {
  normalized: string;
  isCrockford: boolean;
  utf8Bytes: number;
  entropyBits: number;
}

/**
 * Generates a cryptographically random Crockford Base32 share ID.
 * Uses `crypto.getRandomValues()` with 5 bits per character (zero modulo bias since 32 | 256).
 *
 * - `80` bits (default): `xxxx-xxxx-xxxx-xxxx` (19 chars)
 * - `60` bits (compact): `xxxx-xxxx-xxxx` (14 chars)
 */
export function generateShareId(bits: ShareIdBits = 80): string {
  const charCount = bits === 60 ? 12 : 16;
  const bytes = new Uint8Array(charCount);
  crypto.getRandomValues(bytes);

  const groups: string[] = [];
  let current = '';
  for (let i = 0; i < charCount; i++) {
    current += CROCKFORD_ALPHABET[bytes[i]! & 0x1f]!;
    if (current.length === 4) {
      groups.push(current);
      current = '';
    }
  }
  return groups.join('-');
}

const ASCII_WHITESPACE_TRIM_RE = /^[ \t\r\n\v\f]+|[ \t\r\n\v\f]+$/g;

export interface ParseShareIdOptions {
  /** Set true only for freshly generated CSPRNG share IDs. */
  isGenerated?: boolean;
}

/**
 * Normalizes a share ID according to Rocket 6.0.0 rules:
 * 1. Trim leading/trailing ASCII whitespace (` `, `\t`, `\r`, `\n`, `\v`, `\f`) only.
 * 2. Require all remaining characters to be RFC 3986 unreserved ASCII.
 * 3. If it matches the Crockford grouped pattern (excluding U/u), uppercase,
 *    map O -> 0, I/L -> 1, and keep hyphens.
 * 4. Otherwise keep case and characters verbatim.
 *
 * Throws if the normalized UTF-8 byte length is outside [4, 256].
 */
export function normalizeShareId(raw: string): string {
  return parseShareId(raw).normalized;
}

/**
 * Normalizes a share ID and returns metadata including Crockford detection,
 * UTF-8 byte length, and estimated entropy in bits.
 */
export function parseShareId(raw: string, options?: ParseShareIdOptions): NormalizedShareId {
  const trimmed = raw.replace(ASCII_WHITESPACE_TRIM_RE, '');

  if (trimmed.length === 0) {
    throw new Error(
      `Share ID must be between ${MIN_SHARE_ID_BYTES} and ${MAX_SHARE_ID_BYTES} UTF-8 bytes after normalization (got 0)`,
    );
  }

  if (!isUriUnreserved(trimmed)) {
    throw new Error('Share ID may only contain URI-unreserved ASCII characters (A-Z, a-z, 0-9, -, _, ., ~)');
  }

  const isCrockford = isCrockfordGrouped(trimmed);
  const normalized = isCrockford
    ? trimmed.toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1')
    : trimmed;

  const utf8Bytes = utf8Encode(normalized).byteLength;
  if (utf8Bytes < MIN_SHARE_ID_BYTES || utf8Bytes > MAX_SHARE_ID_BYTES) {
    throw new Error(
      `Share ID must be between ${MIN_SHARE_ID_BYTES} and ${MAX_SHARE_ID_BYTES} UTF-8 bytes after normalization (got ${utf8Bytes})`,
    );
  }

  const entropyBits = estimateShareIdEntropy(normalized, options);

  return {
    normalized,
    isCrockford,
    utf8Bytes,
    entropyBits,
  };
}

/**
 * Estimates entropy in bits for a normalized share ID.
 * Returns fixed 80 or 60 bits only when `options?.isGenerated === true` for
 * standard/compact Crockford IDs; otherwise scores user-typed IDs via character-class
 * and uniqueness estimation (capped at 80/60 when Crockford-shaped).
 */
export function estimateShareIdEntropy(normalized: string, options?: ParseShareIdOptions): number {
  if (isCrockfordGrouped(normalized)) {
    const cap = normalized.length === 19 ? 80 : 60;
    if (options?.isGenerated === true) {
      return cap;
    }
    return Math.min(cap, estimateCustomEntropy(normalized));
  }
  return estimateCustomEntropy(normalized);
}

/** Alias for `estimateShareIdEntropy`. */
export const estimateEntropyBits = estimateShareIdEntropy;

function estimateCustomEntropy(str: string): number {
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasOther = false;

  // Strip common separators ('-', '_', ' ') so they do not inflate length or symbol pool.
  const chars = Array.from(str).filter((ch) => ch !== '-' && ch !== '_' && ch !== ' ');
  const unique = new Set(chars);

  for (const ch of chars) {
    const code = ch.codePointAt(0)!;
    if (code >= 97 && code <= 122) hasLower = true;
    else if (code >= 65 && code <= 90) hasUpper = true;
    else if (code >= 48 && code <= 57) hasDigit = true;
    else hasOther = true;
  }

  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasOther) pool += 16;

  if (pool <= 1 || chars.length === 0) {
    return 0;
  }

  // Discount repeated characters so "aaaaaaaa" scores low.
  const uniquenessRatio = unique.size / chars.length;
  const effectiveLen = chars.length * (0.25 + 0.75 * uniquenessRatio);
  return Math.round(effectiveLen * Math.log2(pool));
}
