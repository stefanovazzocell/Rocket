//! Zero-dependency `#![no_std]` BLAKE2b (RFC 7693) and Argon2 `H'` (RFC 9106 §3.3).

use core::ptr;

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Overwrites `buf` with zeros using volatile writes so the compiler cannot elide it.
#[inline]
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Overwrites `buf` of `u64` words with zeros using volatile writes so the compiler cannot elide it.
#[inline]
pub fn zeroize_u64_slice(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(w, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(always)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

pub struct Blake2b {
    h: [u64; 8],
    t: u128,
    buf: [u8; 128],
    buflen: usize,
    outlen: usize,
}

impl Blake2b {
    /// Creates a new unkeyed BLAKE2b hasher with digest length `outlen` (1..=64).
    pub fn new(outlen: usize) -> Self {
        debug_assert!((1..=64).contains(&outlen));
        let mut h = IV;
        h[0] ^= 0x01010000 ^ (outlen as u64);
        Self {
            h,
            t: 0,
            buf: [0u8; 128],
            buflen: 0,
            outlen,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        if input.is_empty() {
            return;
        }
        if input.len() > 128 - self.buflen {
            let take = 128 - self.buflen;
            self.buf[self.buflen..128].copy_from_slice(&input[..take]);
            self.t += 128;
            let mut block = self.buf;
            self.compress(&block, false);
            zeroize_slice(&mut block);
            self.buflen = 0;
            input = &input[take..];

            while input.len() > 128 {
                self.t += 128;
                self.compress(&input[..128], false);
                input = &input[128..];
            }
        }
        self.buf[self.buflen..self.buflen + input.len()].copy_from_slice(input);
        self.buflen += input.len();
    }

    #[inline]
    pub fn update_u32_le(&mut self, val: u32) {
        self.update(&val.to_le_bytes());
    }

    pub fn finalize_into(mut self, out: &mut [u8]) {
        debug_assert!(out.len() >= self.outlen);
        self.t += self.buflen as u128;
        self.buf[self.buflen..128].fill(0);
        let mut block = self.buf;
        self.compress(&block, true);
        zeroize_slice(&mut block);

        let mut full = [0u8; 64];
        for (i, word) in self.h.iter().enumerate() {
            full[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out[..self.outlen].copy_from_slice(&full[..self.outlen]);

        zeroize_slice(&mut full);
        zeroize_slice(&mut self.buf);
        zeroize_u64_slice(&mut self.h);
    }

    fn compress(&mut self, block: &[u8], last: bool) {
        let mut m = [0u64; 16];
        for (i, chunk) in block.chunks_exact(8).enumerate() {
            m[i] = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
        }

        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= self.t as u64;
        v[13] ^= (self.t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }

        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }

        zeroize_u64_slice(&mut m);
        zeroize_u64_slice(&mut v);
    }
}

/// RFC 9106 §3.3 variable-length hash `H'(input)` producing `out.len()` bytes (`out.len() >= 4`).
///
/// The input is passed as two slices `(a, b)` so callers can avoid extra copies.
pub fn h_prime(a: &[u8], b: &[u8], out: &mut [u8]) {
    let t = out.len();
    debug_assert!(t >= 4);

    if t <= 64 {
        let mut h = Blake2b::new(t);
        h.update_u32_le(t as u32);
        h.update(a);
        h.update(b);
        h.finalize_into(out);
        return;
    }

    // r = ceil(T / 32) - 2
    let r = t.div_ceil(32) - 2;
    let mut v = [0u8; 64];

    let mut h = Blake2b::new(64);
    h.update_u32_le(t as u32);
    h.update(a);
    h.update(b);
    h.finalize_into(&mut v);
    out[..32].copy_from_slice(&v[..32]);

    for i in 1..r {
        let mut h_next = Blake2b::new(64);
        h_next.update(&v);
        h_next.finalize_into(&mut v);
        out[i * 32..(i + 1) * 32].copy_from_slice(&v[..32]);
    }

    let rem = t - 32 * r;
    let mut h_last = Blake2b::new(rem);
    h_last.update(&v);
    h_last.finalize_into(&mut out[32 * r..t]);

    zeroize_slice(&mut v);
}
