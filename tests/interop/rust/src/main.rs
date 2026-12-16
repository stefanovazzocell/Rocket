#[path = "../../../../wasm/argon2id/src/blake2b.rs"]
pub mod blake2b;

#[path = "../../../../wasm/argon2id/src/argon2id.rs"]
pub mod argon2id;

use std::io::{self, BufRead, Write};

use argon2id::{aligned_block_count, argon2id_hash_blocks, Block};
use blake2b::Blake2b;

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s == "-" || s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        return Err(format!("odd hex length: {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex char at {}", i))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex char at {}", i + 1))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_lock = stdout.lock();

    for (line_no, line_res) in stdin.lock().lines().enumerate() {
        let line = line_res.expect("read stdin line");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match parts.as_slice() {
            ["BLAKE2B", out_len_s, msg_hex] => {
                let out_len: usize = out_len_s.parse().expect("out_len");
                let msg = decode_hex(msg_hex).expect("msg hex");
                let mut out = vec![0u8; out_len];
                let mut h = Blake2b::new(out_len);
                h.update(&msg);
                h.finalize_into(&mut out);
                writeln!(out_lock, "{}", encode_hex(&out)).expect("write stdout");
            }
            ["ARGON2ID", t_s, m_s, p_s, out_len_s, pwd_hex, salt_hex, sec_hex, ad_hex] => {
                let t_cost: u32 = t_s.parse().expect("t_cost");
                let m_cost: u32 = m_s.parse().expect("m_cost");
                let parallelism: u32 = p_s.parse().expect("parallelism");
                let out_len: usize = out_len_s.parse().expect("out_len");
                let pwd = decode_hex(pwd_hex).expect("pwd hex");
                let salt = decode_hex(salt_hex).expect("salt hex");
                let secret = decode_hex(sec_hex).expect("secret hex");
                let ad = decode_hex(ad_hex).expect("ad hex");

                let m_prime = aligned_block_count(m_cost, parallelism)
                    .expect("aligned_block_count failed");
                let mut blocks = vec![Block::ZERO; m_prime];
                let mut out = vec![0u8; out_len];
                argon2id_hash_blocks(
                    &pwd,
                    &salt,
                    &secret,
                    &ad,
                    t_cost,
                    m_cost,
                    parallelism,
                    &mut blocks,
                    &mut out,
                )
                .expect("argon2id_hash_blocks failed");
                writeln!(out_lock, "{}", encode_hex(&out)).expect("write stdout");
            }
            _ => {
                panic!("line {}: invalid command: {}", line_no + 1, trimmed);
            }
        }
    }
}
