//! Cryptographic & checksum helpers, hex codecs, CSPRNG tokens, and timing-safe comparison.
//!
//! MD5 (RFC 1321), SHA-1 (FIPS 180-4), and CRC32 (IEEE 802.3) are implemented in pure `std`
//! to keep the dependency footprint minimal and offline builds reproducible.

use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Full digest summary returned for a binary image buffer.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BinaryHashes {
    pub size: usize,
    pub sha256: String,
    pub sha512: String,
    pub sha1: String,
    pub md5: String,
    pub crc32: String,
    pub crc32_u32: u32,
}

/// Computes SHA-256, SHA-512, SHA-1, MD5, and IEEE CRC32 for `data`.
pub fn compute_all_hashes(data: &[u8]) -> BinaryHashes {
    let crc = crc32(data);
    BinaryHashes {
        size: data.len(),
        sha256: sha256_hex(data),
        sha512: sha512_hex(data),
        sha1: sha1_hex(data),
        md5: md5_hex(data),
        crc32: format!("{crc:08x}"),
        crc32_u32: crc,
    }
}

/// Lowercase SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    hex_encode(out.as_ref())
}

/// Lowercase SHA-512 hex digest.
pub fn sha512_hex(data: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(data);
    let out = h.finalize();
    hex_encode(out.as_ref())
}

/// Lowercase SHA-1 hex digest (FIPS 180-4). Used strictly for binary fingerprinting.
pub fn sha1_hex(data: &[u8]) -> String {
    hex_encode(&sha1_bytes(data))
}

/// Raw 20-byte SHA-1 digest (FIPS 180-4).
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut chunks = data.chunks_exact(64);
    for block in chunks.by_ref() {
        sha1_compress(block, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    for block in tail[..total_tail].chunks_exact(64) {
        sha1_compress(block, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[inline]
fn sha1_compress(block: &[u8], h0: &mut u32, h1: &mut u32, h2: &mut u32, h3: &mut u32, h4: &mut u32) {
    let mut w = [0u32; 80];
    for (i, slot) in w[..16].iter_mut().enumerate() {
        let j = i * 4;
        *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let (mut a, mut b, mut c, mut d, mut e) = (*h0, *h1, *h2, *h3, *h4);
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
            _ => (b ^ c ^ d, 0xCA62_C1D6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    *h0 = h0.wrapping_add(a);
    *h1 = h1.wrapping_add(b);
    *h2 = h2.wrapping_add(c);
    *h3 = h3.wrapping_add(d);
    *h4 = h4.wrapping_add(e);
}

/// Lowercase MD5 hex digest (RFC 1321). Used strictly for binary fingerprinting.
pub fn md5_hex(data: &[u8]) -> String {
    hex_encode(&md5_bytes(data))
}

/// Raw 16-byte MD5 digest (RFC 1321).
pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let compress = |block: &[u8], a0: &mut u32, b0: &mut u32, c0: &mut u32, d0: &mut u32| {
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            let j = i * 4;
            *slot = u32::from_le_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (*a0, *b0, *c0, *d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        *a0 = a0.wrapping_add(a);
        *b0 = b0.wrapping_add(b);
        *c0 = c0.wrapping_add(c);
        *d0 = d0.wrapping_add(d);
    };

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xEFCD_AB89;
    let mut c0: u32 = 0x98BA_DCFE;
    let mut d0: u32 = 0x1032_5476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut chunks = data.chunks_exact(64);
    for block in chunks.by_ref() {
        compress(block, &mut a0, &mut b0, &mut c0, &mut d0);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_le_bytes());
    for block in tail[..total_tail].chunks_exact(64) {
        compress(block, &mut a0, &mut b0, &mut c0, &mut d0);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = build_crc32_table();

/// IEEE 802.3 CRC-32 checksum.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Lowercase 8-char IEEE CRC-32 hex string.
pub fn crc32_hex(data: &[u8]) -> String {
    format!("{:08x}", crc32(data))
}

/// Encodes `bytes` to lowercase hexadecimal without separators.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize]);
        out.push(HEX_LOWER[(b & 0x0F) as usize]);
    }
    // SAFETY: HEX_LOWER consists strictly of ASCII characters.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Encodes `bytes` as uppercase space-separated hex bytes (e.g. `"48 89 5C 24"`).
pub fn hex_encode_spaced(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len() * 3 - 1);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

/// Decodes hexadecimal input, accepting optional whitespace, `,`, `:`, `-`, and `0x`/`\x` prefixes.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut nibbles = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' || b == b':' || b == b'-' || b == b'_' {
            i += 1;
            continue;
        }
        if (b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X'))
            || (b == b'\\' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X'))
        {
            if !nibbles.len().is_multiple_of(2) {
                return Err(format!("unexpected hex prefix after odd nibble at offset {i}"));
            }
            i += 2;
            continue;
        }
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => {
                return Err(format!(
                    "invalid hex character '{}' at byte offset {i}",
                    b as char
                ));
            }
        };
        nibbles.push(nib);
        i += 1;
    }

    if !nibbles.len().is_multiple_of(2) {
        return Err(format!(
            "hex input has odd number of nibbles ({})",
            nibbles.len()
        ));
    }

    let mut out = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.chunks_exact(2) {
        out.push((pair[0] << 4) | pair[1]);
    }
    Ok(out)
}

/// Generates `num_bytes` from OS CSPRNG and encodes them as lowercase hex (`2 * num_bytes` chars).
pub fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| format!("OS CSPRNG error: {e}"))?;
    Ok(hex_encode(&buf))
}

/// Constant-time byte-slice equality (does not short-circuit on mismatching bytes).
#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= std::hint::black_box(ba ^ bb);
    }
    std::hint::black_box(diff) == 0
}

/// Formats a virtual address in canonical lowercase hex (`0x140001000`).
pub fn format_va(va: u64) -> String {
    format!("0x{va:x}")
}

/// Formats a virtual address padded to 16 hex digits (64-bit) or 8 hex digits (32-bit).
pub fn format_va_padded(va: u64, is_64bit: bool) -> String {
    if is_64bit {
        format!("0x{va:016x}")
    } else {
        format!("0x{va:08x}")
    }
}

/// Current UNIX timestamp in whole seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        // Boundary requiring 128-byte padded tail (>55 bytes mod 64)
        let boundary = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        assert_eq!(md5_hex(boundary), "d174ab98d277d9f5a5611c2c9f419d9f");
    }

    #[test]
    fn sha1_fips180_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn sha2_and_crc32_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha512_hex(b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_hex(b"123456789"), "cbf43926");
    }

    #[test]
    fn hex_codec_and_ct_eq() {
        assert_eq!(
            hex_decode("0x48 89,5c:24-08 \\x90").unwrap(),
            vec![0x48, 0x89, 0x5C, 0x24, 0x08, 0x90]
        );
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        assert!(constant_time_eq(b"secret123", b"secret123"));
        assert!(!constant_time_eq(b"secret123", b"secret124"));
        assert!(!constant_time_eq(b"secret", b"secret123"));
        assert_eq!(random_hex(16).unwrap().len(), 32);
    }
}
