//! Shared deterministic 128-bit FNV-1a hasher used across snapshots,
//! sanitized seeds, assay IDs, and bounded ESR state digests.

use std::io;

use cupeler_types::ObjectKey;
use serde_json::Value;

const FNV64_OFFSET_1: u64 = 0xcbf2_9ce4_8422_2325;
const FNV64_OFFSET_2: u64 = 0x8422_2325_cbf2_9ce4;
const FNV64_PRIME: u64 = 0x0100_0000_01b3;

/// Deterministic, non-cryptographic 128-bit dual-lane FNV hasher implementing
/// [`io::Write`] so JSON values can be hashed directly without intermediate
/// byte-vector allocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeterministicHasher {
    h1: u64,
    h2: u64,
}

impl Default for DeterministicHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicHasher {
    /// Creates a new [`DeterministicHasher`] initialized to the standard dual FNV-64 offsets.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            h1: FNV64_OFFSET_1,
            h2: FNV64_OFFSET_2,
        }
    }

    /// Feeds raw bytes without appending a field delimiter.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.h1 ^= u64::from(b);
            self.h1 = self.h1.wrapping_mul(FNV64_PRIME);
            self.h2 = self.h2.wrapping_mul(FNV64_PRIME) ^ u64::from(b);
        }
    }

    /// Appends a single `0xff` field separator byte.
    pub fn write_separator(&mut self) {
        self.h1 ^= 0xff;
        self.h1 = self.h1.wrapping_mul(FNV64_PRIME);
        self.h2 = self.h2.wrapping_mul(FNV64_PRIME) ^ 0xff;
    }

    /// Feeds `bytes` followed by a `0xff` field delimiter.
    pub fn write_delimited(&mut self, bytes: &[u8]) {
        self.write_bytes(bytes);
        self.write_separator();
    }

    /// Feeds a string slice followed by a delimiter.
    pub fn write_str(&mut self, s: &str) {
        self.write_delimited(s.as_bytes());
    }

    /// Feeds a little-endian `u64` followed by a delimiter.
    pub fn write_u64(&mut self, v: u64) {
        self.write_delimited(&v.to_le_bytes());
    }

    /// Feeds a little-endian `i64` followed by a delimiter.
    pub fn write_i64(&mut self, v: i64) {
        self.write_delimited(&v.to_le_bytes());
    }

    /// Feeds a little-endian `usize` (widened to `u64`) followed by a delimiter.
    pub fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }

    /// Feeds a single byte tag followed by a delimiter.
    pub fn write_u8(&mut self, v: u8) {
        self.write_delimited(&[v]);
    }

    /// Feeds a little-endian `i32` followed by a delimiter.
    pub fn write_i32(&mut self, v: i32) {
        self.write_delimited(&v.to_le_bytes());
    }

    /// Feeds a single boolean tag byte followed by a delimiter.
    pub fn write_bool(&mut self, v: bool) {
        self.write_delimited(&[u8::from(v)]);
    }

    /// Feeds all components of an [`ObjectKey`] with delimiters.
    pub fn write_object_key(&mut self, key: &ObjectKey) {
        self.write_str(&key.gvr.group);
        self.write_str(&key.gvr.version);
        self.write_str(&key.gvr.resource);
        self.write_str(key.namespace.as_deref().unwrap_or(""));
        self.write_str(&key.name);
    }

    /// Streams canonical compact JSON for `val` directly into the hasher
    /// without allocating an intermediate `Vec<u8>`, followed by a delimiter.
    pub fn write_json(&mut self, val: &Value) {
        let _ = serde_json::to_writer(&mut *self, val);
        self.write_separator();
    }

    /// Returns the 128-bit digest as a `u128` without string formatting.
    #[must_use]
    pub const fn finish_u128(&self) -> u128 {
        ((self.h1 as u128) << 64) | (self.h2 as u128)
    }

    /// Returns the 32-character lowercase hexadecimal 128-bit digest.
    #[must_use]
    pub fn finish_hex(&self) -> String {
        format!("{:016x}{:016x}", self.h1, self.h2)
    }

    /// Returns the 16-character lowercase hexadecimal primary 64-bit digest.
    #[must_use]
    pub fn finish_hex64(&self) -> String {
        format!("{:016x}", self.h1)
    }
}

impl io::Write for DeterministicHasher {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_bytes(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn hasher_is_deterministic_and_separates_boundaries() {
        let mut a = DeterministicHasher::new();
        a.write_str("ab");
        a.write_str("c");

        let mut b = DeterministicHasher::new();
        b.write_str("a");
        b.write_str("bc");

        assert_ne!(a.finish_hex(), b.finish_hex());
        assert_ne!(a.finish_u128(), b.finish_u128());
        assert_eq!(a.finish_hex().len(), 32);
        assert_eq!(a.finish_hex64().len(), 16);

        let mut c = DeterministicHasher::default();
        c.write_all(b"hello").expect("write");
        c.flush().expect("flush");
        let mut d = DeterministicHasher::new();
        d.write_bytes(b"hello");
        assert_eq!(c.finish_hex(), d.finish_hex());
        assert_eq!(c.finish_u128(), d.finish_u128());
        c.write_u8(1);
        c.write_i32(-7);
        assert_ne!(c.finish_u128(), d.finish_u128());
    }
}
