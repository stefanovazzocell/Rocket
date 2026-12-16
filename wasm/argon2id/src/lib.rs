#![cfg_attr(not(test), no_std)]

pub mod argon2id;
pub mod blake2b;

use core::mem::size_of;
use core::ptr;
use core::slice;

use argon2id::{aligned_block_count, argon2id_hash_blocks, Block};
use blake2b::zeroize_slice;

#[cfg(all(not(test), target_arch = "wasm32"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(all(not(test), not(target_arch = "wasm32")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "wasm32")]
const WASM_PAGE_SIZE: usize = 65536;

#[inline]
fn valid_range(ptr: usize, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if ptr == 0 || len > isize::MAX as usize {
        return false;
    }
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    #[cfg(target_arch = "wasm32")]
    {
        let Some(mem_bytes) = core::arch::wasm32::memory_size(0).checked_mul(WASM_PAGE_SIZE) else {
            return false;
        };
        end <= mem_bytes
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = end;
        true
    }
}

#[inline]
fn ranges_overlap(a_ptr: usize, a_len: usize, b_ptr: usize, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let Some(a_end) = a_ptr.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_ptr.checked_add(b_len) else {
        return true;
    };
    a_ptr < b_end && b_ptr < a_end
}

#[no_mangle]
pub extern "C" fn argon2id_version() -> u32 {
    6
}

/// Zeroizes `len` bytes starting at `ptr` using volatile writes.
///
/// # Safety
/// `ptr` must be null or point to a valid writable allocation of at least `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn zeroize(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || !valid_range(ptr as usize, len) {
        return;
    }
    let slice = unsafe { slice::from_raw_parts_mut(ptr, len) };
    zeroize_slice(slice);
}

#[cfg(target_arch = "wasm32")]
mod wasm_alloc {
    use core::arch::wasm32::memory_grow;
    use core::ptr;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const PAGE_SIZE: usize = 65536;
    const ALIGN: usize = 16;

    static HEAP_BASE: AtomicUsize = AtomicUsize::new(0);
    static HEAP_TOP: AtomicUsize = AtomicUsize::new(0);
    static HEAP_END: AtomicUsize = AtomicUsize::new(0);

    #[inline]
    fn align_up(n: usize) -> Option<usize> {
        n.checked_add(ALIGN - 1).map(|v| v & !(ALIGN - 1))
    }

    pub unsafe fn alloc(len: usize) -> *mut u8 {
        if len > isize::MAX as usize {
            return ptr::null_mut();
        }
        let size = match align_up(len.max(1)) {
            Some(s) if s <= isize::MAX as usize => s,
            _ => return ptr::null_mut(),
        };

        let mut top = HEAP_TOP.load(Ordering::Relaxed);
        let mut end = HEAP_END.load(Ordering::Relaxed);

        if end == 0 {
            let pages = size.div_ceil(PAGE_SIZE);
            if pages.checked_mul(PAGE_SIZE).is_none() {
                return ptr::null_mut();
            }
            let prev_pages = memory_grow(0, pages);
            if prev_pages == usize::MAX {
                return ptr::null_mut();
            }
            let Some(new_top) = prev_pages.checked_mul(PAGE_SIZE) else {
                return ptr::null_mut();
            };
            let Some(new_end) = prev_pages
                .checked_add(pages)
                .and_then(|p| p.checked_mul(PAGE_SIZE))
            else {
                return ptr::null_mut();
            };
            top = new_top;
            end = new_end;
            HEAP_BASE.store(top, Ordering::Relaxed);
            HEAP_TOP.store(top, Ordering::Relaxed);
            HEAP_END.store(end, Ordering::Relaxed);
        }

        let Some(new_top) = top.checked_add(size) else {
            return ptr::null_mut();
        };

        if new_top > end {
            let extra_pages = (new_top - end).div_ceil(PAGE_SIZE);
            let Some(extra_bytes) = extra_pages.checked_mul(PAGE_SIZE) else {
                return ptr::null_mut();
            };
            if end.checked_add(extra_bytes).is_none() {
                return ptr::null_mut();
            }
            let prev_pages = memory_grow(0, extra_pages);
            if prev_pages == usize::MAX {
                return ptr::null_mut();
            }
            let Some(new_end) = prev_pages
                .checked_add(extra_pages)
                .and_then(|p| p.checked_mul(PAGE_SIZE))
            else {
                return ptr::null_mut();
            };
            end = new_end;
            HEAP_END.store(end, Ordering::Relaxed);
            if new_top > end {
                return ptr::null_mut();
            }
        }

        HEAP_TOP.store(new_top, Ordering::Relaxed);
        top as *mut u8
    }

    pub fn in_allocated_heap(ptr: *mut u8, len: usize) -> bool {
        let addr = ptr as usize;
        let base = HEAP_BASE.load(Ordering::Relaxed);
        let top = HEAP_TOP.load(Ordering::Relaxed);
        if base == 0 || addr < base {
            return false;
        }
        matches!(addr.checked_add(len), Some(end) if end <= top)
    }

    pub unsafe fn dealloc(ptr: *mut u8, len: usize) {
        if ptr.is_null() {
            return;
        }
        let size = match align_up(len.max(1)) {
            Some(s) => s,
            None => return,
        };
        let addr = ptr as usize;
        let base = HEAP_BASE.load(Ordering::Relaxed);
        let top = HEAP_TOP.load(Ordering::Relaxed);
        if base != 0 && addr >= base && addr.checked_add(size) == Some(top) {
            HEAP_TOP.store(addr, Ordering::Relaxed);
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), test))]
mod host_alloc {
    extern crate alloc as std_alloc;
    use core::ptr;
    use std_alloc::alloc::{alloc as global_alloc, dealloc as global_dealloc, Layout};

    const ALIGN: usize = 16;

    pub unsafe fn alloc(len: usize) -> *mut u8 {
        let size = len.max(1);
        let Ok(layout) = Layout::from_size_align(size, ALIGN) else {
            return ptr::null_mut();
        };
        unsafe { global_alloc(layout) }
    }

    pub unsafe fn dealloc(ptr: *mut u8, len: usize) {
        if ptr.is_null() {
            return;
        }
        let size = len.max(1);
        if let Ok(layout) = Layout::from_size_align(size, ALIGN) {
            unsafe { global_dealloc(ptr, layout) };
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), not(test)))]
mod stub_alloc {
    use core::ptr;

    pub unsafe fn alloc(_len: usize) -> *mut u8 {
        ptr::null_mut()
    }

    pub unsafe fn dealloc(_ptr: *mut u8, _len: usize) {}
}

/// Allocates `len` 16-byte-aligned bytes in WASM linear memory.
///
/// # Safety
/// Must be called from a single-threaded WASM host context; callers must free or zeroize
/// the returned buffer via `dealloc` with the same `len`.
#[no_mangle]
pub unsafe extern "C" fn alloc(len: usize) -> *mut u8 {
    #[cfg(target_arch = "wasm32")]
    {
        unsafe { wasm_alloc::alloc(len) }
    }
    #[cfg(all(not(target_arch = "wasm32"), test))]
    {
        unsafe { host_alloc::alloc(len) }
    }
    #[cfg(all(not(target_arch = "wasm32"), not(test)))]
    {
        unsafe { stub_alloc::alloc(len) }
    }
}

/// Zeroizes and frees `len` bytes at `ptr` previously returned by `alloc`.
///
/// # Safety
/// `ptr` must be null or a pointer previously returned by `alloc(len)` that is no longer aliased.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || !valid_range(ptr as usize, len) {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    {
        if !wasm_alloc::in_allocated_heap(ptr, len) {
            return;
        }
    }
    unsafe { zeroize(ptr, len) };
    #[cfg(target_arch = "wasm32")]
    {
        unsafe { wasm_alloc::dealloc(ptr, len) };
    }
    #[cfg(all(not(target_arch = "wasm32"), test))]
    {
        unsafe { host_alloc::dealloc(ptr, len) };
    }
    #[cfg(all(not(target_arch = "wasm32"), not(test)))]
    {
        unsafe { stub_alloc::dealloc(ptr, len) };
    }
}

/// Computes RFC 9106 Argon2id (`version = 0x13`).
///
/// Returns `0` on success:
/// - `-1`: null, out-of-bounds, or overlapping pointer range
/// - `-2`: invalid Argon2id parameters (`t_cost < 1`, `parallelism < 1`, `m_cost < 8 * parallelism`, `out_len < 4`)
/// - `-3`: memory allocation failure
///
/// # Safety
/// `pwd_ptr`, `salt_ptr`, and `out_ptr` must be valid, non-overlapping pointers for
/// `pwd_len`, `salt_len`, and `out_len` bytes respectively.
#[no_mangle]
pub unsafe extern "C" fn argon2id_hash(
    pwd_ptr: *const u8,
    pwd_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    t_cost: u32,
    m_cost: u32,
    parallelism: u32,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    if (pwd_len > 0 && pwd_ptr.is_null())
        || (salt_len > 0 && salt_ptr.is_null())
        || out_ptr.is_null()
    {
        return -1;
    }
    if t_cost == 0
        || out_len < 4
        || out_len > u32::MAX as usize
        || out_len > isize::MAX as usize
        || pwd_len > u32::MAX as usize
        || pwd_len > isize::MAX as usize
        || salt_len > u32::MAX as usize
        || salt_len > isize::MAX as usize
    {
        return -2;
    }
    if !valid_range(pwd_ptr as usize, pwd_len)
        || !valid_range(salt_ptr as usize, salt_len)
        || !valid_range(out_ptr as usize, out_len)
    {
        return -1;
    }
    if ranges_overlap(out_ptr as usize, out_len, pwd_ptr as usize, pwd_len)
        || ranges_overlap(out_ptr as usize, out_len, salt_ptr as usize, salt_len)
    {
        return -1;
    }
    let Some(m_prime) = aligned_block_count(m_cost, parallelism) else {
        return -2;
    };
    let Some(byte_len) = m_prime.checked_mul(size_of::<Block>()) else {
        return -2;
    };
    if byte_len > isize::MAX as usize {
        return -2;
    }

    let blocks_ptr = unsafe { alloc(byte_len) } as *mut Block;
    if blocks_ptr.is_null() {
        return -3;
    }
    let blocks_addr = blocks_ptr as usize;
    if !valid_range(blocks_addr, byte_len)
        || ranges_overlap(blocks_addr, byte_len, pwd_ptr as usize, pwd_len)
        || ranges_overlap(blocks_addr, byte_len, salt_ptr as usize, salt_len)
        || ranges_overlap(blocks_addr, byte_len, out_ptr as usize, out_len)
    {
        unsafe { dealloc(blocks_ptr as *mut u8, byte_len) };
        return -1;
    }
    unsafe { ptr::write_bytes(blocks_ptr, 0, m_prime) };

    let pwd = if pwd_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(pwd_ptr, pwd_len) }
    };
    let salt = if salt_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(salt_ptr, salt_len) }
    };
    let out = unsafe { slice::from_raw_parts_mut(out_ptr, out_len) };
    let blocks = unsafe { slice::from_raw_parts_mut(blocks_ptr, m_prime) };

    let res = argon2id_hash_blocks(
        pwd,
        salt,
        &[],
        &[],
        t_cost,
        m_cost,
        parallelism,
        blocks,
        out,
    );

    unsafe { dealloc(blocks_ptr as *mut u8, byte_len) };

    match res {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake2b::Blake2b;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write;
            let _ = write!(&mut s, "{:02x}", b);
        }
        s
    }

    #[test]
    fn blake2b_512_rfc7693_abc() {
        let mut out = [0u8; 64];
        let mut h = Blake2b::new(64);
        h.update(b"abc");
        h.finalize_into(&mut out);
        assert_eq!(
            hex(&out),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn argon2id_rfc9106_section_5_3_vector() {
        let pwd = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let mut out = [0u8; 32];
        let mut blocks = vec![Block::ZERO; 32];

        argon2id_hash_blocks(&pwd, &salt, &secret, &ad, 3, 32, 4, &mut blocks, &mut out)
            .expect("RFC 9106 §5.3 should succeed");

        assert_eq!(
            hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
        // Ensure scratch blocks were zeroized.
        assert!(blocks.iter().all(|b| b.0 == [0u64; 128]));
    }

    #[test]
    fn argon2id_address_block_rollover_kat() {
        // m=1024, p=1, t=1 -> segment_length=256 > 128, exercising next_addresses() rollover.
        // Cross-checked against OpenSSL `openssl kdf -keylen 32 ... ARGON2ID`.
        let pwd = b"rocket-rollover-test";
        let salt = b"0123456789abcdef";
        let mut out = [0u8; 32];
        let rc = unsafe {
            argon2id_hash(
                pwd.as_ptr(),
                pwd.len(),
                salt.as_ptr(),
                salt.len(),
                1,
                1024,
                1,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            hex(&out),
            "5717f69133ce411ad5929194d32262b5acc5c00a95198581887dbde0ccf2db90"
        );
    }

    #[test]
    fn argon2id_p1_edge_cases_and_c_abi() {
        // Empty password, minimal p=1, m=8, t=1, out_len=32.
        let salt = b"0123456789abcdef";
        let mut out1 = [0u8; 32];
        let mut out2 = [0u8; 32];

        let rc = unsafe {
            argon2id_hash(
                ptr::null(),
                0,
                salt.as_ptr(),
                salt.len(),
                1,
                8,
                1,
                out1.as_mut_ptr(),
                out1.len(),
            )
        };
        assert_eq!(rc, 0);

        let mut blocks = vec![Block::ZERO; 8];
        argon2id_hash_blocks(&[], salt, &[], &[], 1, 8, 1, &mut blocks, &mut out2).unwrap();
        assert_eq!(out1, out2);

        // Unaligned m_cost (e.g. m=10 with p=1 -> m'=8).
        let mut out_unaligned = [0u8; 32];
        let rc = unsafe {
            argon2id_hash(
                b"test-share-id".as_ptr(),
                13,
                salt.as_ptr(),
                salt.len(),
                3,
                10,
                1,
                out_unaligned.as_mut_ptr(),
                out_unaligned.len(),
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(out_unaligned, [0u8; 32]);

        // Variable output lengths (4 bytes, 64 bytes, 100 bytes).
        for len in [4usize, 64, 100] {
            let mut var_out = vec![0u8; len];
            let rc = unsafe {
                argon2id_hash(
                    b"ABCD-EFGH-JKLM-NPQR".as_ptr(),
                    19,
                    salt.as_ptr(),
                    salt.len(),
                    2,
                    16,
                    1,
                    var_out.as_mut_ptr(),
                    var_out.len(),
                )
            };
            assert_eq!(rc, 0);
        }
    }

    #[test]
    fn argon2id_invalid_params_rejected() {
        let salt = [0u8; 16];
        let mut out = [0u8; 32];

        // t_cost == 0
        assert_eq!(
            unsafe {
                argon2id_hash(
                    b"pw".as_ptr(),
                    2,
                    salt.as_ptr(),
                    salt.len(),
                    0,
                    8,
                    1,
                    out.as_mut_ptr(),
                    32,
                )
            },
            -2
        );
        // parallelism == 0
        assert_eq!(
            unsafe {
                argon2id_hash(
                    b"pw".as_ptr(),
                    2,
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    8,
                    0,
                    out.as_mut_ptr(),
                    32,
                )
            },
            -2
        );
        // m_cost < 8 * p
        assert_eq!(
            unsafe {
                argon2id_hash(
                    b"pw".as_ptr(),
                    2,
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    7,
                    1,
                    out.as_mut_ptr(),
                    32,
                )
            },
            -2
        );
        // out_len < 4
        assert_eq!(
            unsafe {
                argon2id_hash(
                    b"pw".as_ptr(),
                    2,
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    8,
                    1,
                    out.as_mut_ptr(),
                    3,
                )
            },
            -2
        );
        // null output pointer
        assert_eq!(
            unsafe {
                argon2id_hash(
                    b"pw".as_ptr(),
                    2,
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    8,
                    1,
                    ptr::null_mut(),
                    32,
                )
            },
            -1
        );
    }

    #[test]
    fn alloc_dealloc_zeroize_roundtrip() {
        unsafe {
            let ptr = alloc(64);
            assert!(!ptr.is_null());
            let s = slice::from_raw_parts_mut(ptr, 64);
            s.fill(0xAA);
            zeroize(ptr, 64);
            assert!(s.iter().all(|&b| b == 0));
            dealloc(ptr, 64);
        }
    }

    #[test]
    fn argon2id_rejects_overlapping_buffers_and_oversized_lens() {
        let mut buf = [0x42u8; 64];
        let salt = [0x11u8; 16];
        // out overlaps pwd -> -1
        assert_eq!(
            unsafe {
                argon2id_hash(
                    buf.as_ptr(),
                    32,
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    8,
                    1,
                    buf.as_mut_ptr(),
                    32,
                )
            },
            -1
        );
        // out overlaps salt -> -1
        assert_eq!(
            unsafe {
                argon2id_hash(
                    b"password".as_ptr(),
                    8,
                    buf.as_ptr(),
                    16,
                    1,
                    8,
                    1,
                    buf.as_mut_ptr().add(8),
                    32,
                )
            },
            -1
        );
        // out_len > isize::MAX -> -2
        let mut out = [0u8; 32];
        assert_eq!(
            unsafe {
                argon2id_hash(
                    b"pw".as_ptr(),
                    2,
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    8,
                    1,
                    out.as_mut_ptr(),
                    (isize::MAX as usize).wrapping_add(1),
                )
            },
            -2
        );
        // zeroize with oversized len is a safe no-op
        unsafe {
            zeroize(out.as_mut_ptr(), (isize::MAX as usize).wrapping_add(1));
        }
    }

    #[test]
    fn argon2id_page_crossing_m_cost_and_out_of_heap_dealloc() {
        // m_cost=68 (68 KiB > 1 WASM 64 KiB page) and m_cost=100 cross page boundaries.
        let pwd = b"page-cross-password";
        let salt = b"0123456789abcdef";
        for m_cost in [68u32, 100u32] {
            let mut out1 = [0u8; 32];
            let mut out2 = [0u8; 32];
            let rc1 = unsafe {
                argon2id_hash(
                    pwd.as_ptr(),
                    pwd.len(),
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    m_cost,
                    1,
                    out1.as_mut_ptr(),
                    out1.len(),
                )
            };
            assert_eq!(rc1, 0, "m_cost={m_cost} first call failed");
            let rc2 = unsafe {
                argon2id_hash(
                    pwd.as_ptr(),
                    pwd.len(),
                    salt.as_ptr(),
                    salt.len(),
                    1,
                    m_cost,
                    1,
                    out2.as_mut_ptr(),
                    out2.len(),
                )
            };
            assert_eq!(rc2, 0, "m_cost={m_cost} second call failed");
            assert_eq!(out1, out2);
        }

        // Null / oversized dealloc is a safe no-op.
        unsafe {
            dealloc(ptr::null_mut(), 64);
            let mut stack_buf = [0x5Au8; 16];
            dealloc(
                stack_buf.as_mut_ptr(),
                (isize::MAX as usize).wrapping_add(1),
            );
            assert_eq!(stack_buf, [0x5Au8; 16]);
        }
    }

    #[test]
    fn argon2id_rocket_p1_params_benchmark() {
        // Rocket §2.1 production parameters: m=65536 KiB (64 MiB), t=3, p=1, keyLen=32.
        let pwd = b"ABCD-EFGH-JKLM-NPQR";
        let salt = [0x42u8; 16];
        let mut out = [0u8; 32];
        let start = std::time::Instant::now();
        let rc = unsafe {
            argon2id_hash(
                pwd.as_ptr(),
                pwd.len(),
                salt.as_ptr(),
                salt.len(),
                3,
                65536,
                1,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        let elapsed = start.elapsed();
        assert_eq!(rc, 0);
        assert_ne!(out, [0u8; 32]);
        eprintln!(
            "Rocket 64 MiB Argon2id (t=3, p=1) native debug/release elapsed: {:?}",
            elapsed
        );
    }
}
