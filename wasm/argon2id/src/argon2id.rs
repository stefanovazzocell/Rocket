//! Zero-dependency `#![no_std]` RFC 9106 Argon2id (`version = 0x13`).

use core::ptr;

use crate::blake2b::{h_prime, zeroize_slice, zeroize_u64_slice, Blake2b};

pub const ARGON2_VERSION: u32 = 0x13;
pub const ARGON2ID_TYPE: u32 = 2;
pub const SYNC_POINTS: usize = 4;

/// A 1024-byte Argon2 memory block (128 `u64` words).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Block(pub [u64; 128]);

impl Block {
    pub const ZERO: Self = Self([0u64; 128]);

    #[inline]
    pub fn zeroize(&mut self) {
        for w in self.0.iter_mut() {
            unsafe {
                ptr::write_volatile(w, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    #[inline]
    fn xor_from(&mut self, other: &Block) {
        for (dst, src) in self.0.iter_mut().zip(other.0.iter()) {
            *dst ^= *src;
        }
    }

    #[inline]
    fn from_le_bytes(bytes: &[u8; 1024]) -> Self {
        let mut out = Self::ZERO;
        for (i, chunk) in bytes.chunks_exact(8).enumerate() {
            out.0[i] = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
        }
        out
    }

    #[inline]
    fn to_le_bytes(&self, out: &mut [u8; 1024]) {
        for (i, word) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Error {
    InvalidParams,
    InsufficientBlocks,
}

#[inline(always)]
fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    #[inline(always)]
    fn f(x: u64, y: u64) -> u64 {
        let xy = (x as u32 as u64).wrapping_mul(y as u32 as u64);
        x.wrapping_add(y).wrapping_add(xy << 1)
    }

    *a = f(*a, *b);
    *d = (*d ^ *a).rotate_right(32);
    *c = f(*c, *d);
    *b = (*b ^ *c).rotate_right(24);
    *a = f(*a, *b);
    *d = (*d ^ *a).rotate_right(16);
    *c = f(*c, *d);
    *b = (*b ^ *c).rotate_right(63);
}

#[inline(always)]
fn permute_p(v: &mut [u64; 16]) {
    let [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15] = v;
    gb(v0, v4, v8, v12);
    gb(v1, v5, v9, v13);
    gb(v2, v6, v10, v14);
    gb(v3, v7, v11, v15);

    gb(v0, v5, v10, v15);
    gb(v1, v6, v11, v12);
    gb(v2, v7, v8, v13);
    gb(v3, v4, v9, v14);
}

struct CompressScratch {
    r: [u64; 128],
    z: [u64; 128],
    v: [u64; 16],
}

impl CompressScratch {
    const ZERO: Self = Self {
        r: [0u64; 128],
        z: [0u64; 128],
        v: [0u64; 16],
    };

    #[inline]
    fn zeroize(&mut self) {
        zeroize_u64_slice(&mut self.r);
        zeroize_u64_slice(&mut self.z);
        zeroize_u64_slice(&mut self.v);
    }
}

/// Argon2 compression function `G(x, y)`.
///
/// When `xor_dst` is true (pass `r > 0`), the result is XORed into `dst`;
/// otherwise `dst` is overwritten.
fn compress_g(dst: &mut Block, x: &Block, y: &Block, xor_dst: bool, scratch: &mut CompressScratch) {
    for i in 0..128 {
        scratch.r[i] = x.0[i] ^ y.0[i];
    }
    scratch.z = scratch.r;

    // Row-wise permutation P.
    for row in 0..8 {
        let base = row * 16;
        scratch.v.copy_from_slice(&scratch.z[base..base + 16]);
        permute_p(&mut scratch.v);
        scratch.z[base..base + 16].copy_from_slice(&scratch.v);
    }

    // Column-wise permutation P.
    for col in 0..8 {
        let base = col * 2;
        for row in 0..8 {
            scratch.v[row * 2] = scratch.z[row * 16 + base];
            scratch.v[row * 2 + 1] = scratch.z[row * 16 + base + 1];
        }
        permute_p(&mut scratch.v);
        for row in 0..8 {
            scratch.z[row * 16 + base] = scratch.v[row * 2];
            scratch.z[row * 16 + base + 1] = scratch.v[row * 2 + 1];
        }
    }

    if xor_dst {
        for i in 0..128 {
            dst.0[i] ^= scratch.z[i] ^ scratch.r[i];
        }
    } else {
        for i in 0..128 {
            dst.0[i] = scratch.z[i] ^ scratch.r[i];
        }
    }
}

/// Computes `m' = 4 * p * floor(m / (4 * p))`, returning `None` if parameters are invalid.
pub fn aligned_block_count(m_cost: u32, parallelism: u32) -> Option<usize> {
    if parallelism == 0 || parallelism > 0x00FF_FFFF {
        return None;
    }
    if m_cost < 8 * parallelism {
        return None;
    }
    let p = parallelism as usize;
    let m = m_cost as usize;
    let q = (m / (SYNC_POINTS * p)) * SYNC_POINTS;
    p.checked_mul(q)
}

#[inline]
fn next_addresses(
    addr_block: &mut Block,
    input_block: &mut Block,
    tmp: &mut Block,
    scratch: &mut CompressScratch,
) {
    input_block.0[6] = input_block.0[6].wrapping_add(1);
    compress_g(tmp, &Block::ZERO, input_block, false, scratch);
    compress_g(addr_block, &Block::ZERO, tmp, false, scratch);
}

#[inline]
fn index_alpha(
    pass: usize,
    slice: usize,
    index: usize,
    lane_length: usize,
    segment_length: usize,
    same_lane: bool,
    pseudo_rand: u32,
) -> usize {
    let reference_area_size = if pass == 0 {
        if slice == 0 {
            index - 1
        } else if same_lane {
            slice * segment_length + index - 1
        } else {
            slice * segment_length - usize::from(index == 0)
        }
    } else if same_lane {
        lane_length - segment_length + index - 1
    } else {
        lane_length - segment_length - usize::from(index == 0)
    };

    let pr = pseudo_rand as u64;
    let rel_pos = (pr * pr) >> 32;
    let rel_pos =
        (reference_area_size as u64) - 1 - (((reference_area_size as u64) * rel_pos) >> 32);

    let start_pos = if pass == 0 || slice == SYNC_POINTS - 1 {
        0
    } else {
        (slice + 1) * segment_length
    };

    (start_pos + rel_pos as usize) % lane_length
}

/// Computes RFC 9106 Argon2id (`version = 0x13`) using caller-provided `blocks` scratch memory.
///
/// `blocks.len()` must be at least `aligned_block_count(m_cost, parallelism)`.
/// All internal and scratch buffers are zeroized before returning.
pub fn argon2id_hash_blocks(
    pwd: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    t_cost: u32,
    m_cost: u32,
    parallelism: u32,
    blocks: &mut [Block],
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    if t_cost == 0 || out.len() < 4 || out.len() > u32::MAX as usize {
        return Err(Argon2Error::InvalidParams);
    }
    if pwd.len() > u32::MAX as usize
        || salt.len() > u32::MAX as usize
        || secret.len() > u32::MAX as usize
        || ad.len() > u32::MAX as usize
    {
        return Err(Argon2Error::InvalidParams);
    }

    let m_prime = aligned_block_count(m_cost, parallelism).ok_or(Argon2Error::InvalidParams)?;
    if blocks.len() < m_prime {
        return Err(Argon2Error::InsufficientBlocks);
    }
    let blocks = &mut blocks[..m_prime];

    let p = parallelism as usize;
    let q = m_prime / p;
    let segment_length = q / SYNC_POINTS;

    // Step 1: H_0 = BLAKE2b-64(p || T || m || t || v || y || |P| || P || |S| || S || |K| || K || |X| || X)
    let mut h0 = [0u8; 64];
    {
        let mut h = Blake2b::new(64);
        h.update_u32_le(parallelism);
        h.update_u32_le(out.len() as u32);
        h.update_u32_le(m_cost);
        h.update_u32_le(t_cost);
        h.update_u32_le(ARGON2_VERSION);
        h.update_u32_le(ARGON2ID_TYPE);
        h.update_u32_le(pwd.len() as u32);
        h.update(pwd);
        h.update_u32_le(salt.len() as u32);
        h.update(salt);
        h.update_u32_le(secret.len() as u32);
        h.update(secret);
        h.update_u32_le(ad.len() as u32);
        h.update(ad);
        h.finalize_into(&mut h0);
    }

    // Step 2: Initialize B[i][0] and B[i][1] for each lane i.
    let mut block_bytes = [0u8; 1024];
    let mut suffix = [0u8; 8];
    for lane in 0..p {
        suffix[4..8].copy_from_slice(&(lane as u32).to_le_bytes());

        suffix[0..4].copy_from_slice(&0u32.to_le_bytes());
        h_prime(&h0, &suffix, &mut block_bytes);
        blocks[lane * q] = Block::from_le_bytes(&block_bytes);

        suffix[0..4].copy_from_slice(&1u32.to_le_bytes());
        h_prime(&h0, &suffix, &mut block_bytes);
        blocks[lane * q + 1] = Block::from_le_bytes(&block_bytes);
    }
    zeroize_slice(&mut h0);
    zeroize_slice(&mut suffix);

    // Step 3: Fill segments across t_cost passes.
    let mut addr_block = Block::ZERO;
    let mut input_block = Block::ZERO;
    let mut tmp_block = Block::ZERO;
    let mut prev_blk = Block::ZERO;
    let mut ref_blk = Block::ZERO;
    let mut scratch = CompressScratch::ZERO;

    for pass in 0..(t_cost as usize) {
        let xor_dst = pass > 0;
        for slice in 0..SYNC_POINTS {
            let data_independent = pass == 0 && slice < 2;
            let starting_index = if pass == 0 && slice == 0 { 2 } else { 0 };

            for lane in 0..p {
                if data_independent {
                    input_block = Block::ZERO;
                    input_block.0[0] = pass as u64;
                    input_block.0[1] = lane as u64;
                    input_block.0[2] = slice as u64;
                    input_block.0[3] = m_prime as u64;
                    input_block.0[4] = t_cost as u64;
                    input_block.0[5] = ARGON2ID_TYPE as u64;
                    next_addresses(
                        &mut addr_block,
                        &mut input_block,
                        &mut tmp_block,
                        &mut scratch,
                    );
                }

                let mut curr_offset = lane * q + slice * segment_length + starting_index;
                let mut prev_offset = if slice == 0 && starting_index == 0 {
                    lane * q + q - 1
                } else {
                    curr_offset - 1
                };

                for index in starting_index..segment_length {
                    if data_independent && index > 0 && index % 128 == 0 {
                        next_addresses(
                            &mut addr_block,
                            &mut input_block,
                            &mut tmp_block,
                            &mut scratch,
                        );
                    }

                    let pseudo_rand = if data_independent {
                        addr_block.0[index % 128]
                    } else {
                        blocks[prev_offset].0[0]
                    };

                    let j1 = pseudo_rand as u32;
                    let j2 = (pseudo_rand >> 32) as u32;

                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (j2 as usize) % p
                    };

                    let ref_index =
                        index_alpha(pass, slice, index, q, segment_length, ref_lane == lane, j1);
                    let ref_offset = ref_lane * q + ref_index;

                    // Reuse hoisted scratch blocks so `blocks[curr_offset]` can be mutably borrowed.
                    prev_blk = blocks[prev_offset];
                    ref_blk = blocks[ref_offset];
                    compress_g(
                        &mut blocks[curr_offset],
                        &prev_blk,
                        &ref_blk,
                        xor_dst,
                        &mut scratch,
                    );

                    prev_offset = curr_offset;
                    curr_offset += 1;
                }
            }
        }
    }

    addr_block.zeroize();
    input_block.zeroize();
    tmp_block.zeroize();
    prev_blk.zeroize();
    ref_blk.zeroize();
    scratch.zeroize();

    // Step 4: Finalize by XORing the last block of each lane and hashing with H'.
    let mut final_block = blocks[q - 1];
    for lane in 1..p {
        final_block.xor_from(&blocks[lane * q + q - 1]);
    }
    final_block.to_le_bytes(&mut block_bytes);
    final_block.zeroize();

    h_prime(&block_bytes, &[], out);
    zeroize_slice(&mut block_bytes);

    for b in blocks.iter_mut() {
        b.zeroize();
    }

    Ok(())
}
