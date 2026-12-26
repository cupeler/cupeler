//! Deterministic 128-bit dual-lane FNV-1a hasher (`std`-only).
//!
//! Provides stable, platform-independent hashing without `RandomState`
//! nondeterminism for bounded ESR state-space maps, memoization tables, and
//! canonical fingerprints.

use std::hash::{BuildHasher, Hasher};
use std::io;

const FNV64_OFFSET_1: u64 = 0xcbf2_9ce4_8422_2325;
const FNV64_OFFSET_2: u64 = 0x8422_2325_cbf2_9ce4;
const FNV64_PRIME: u64 = 0x0100_0000_01b3;

/// Deterministic, non-cryptographic 128-bit dual-lane FNV hasher implementing
/// both [`io::Write`] and [`Hasher`].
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
    /// Creates a new [`DeterministicHasher`] initialized to the standard dual
    /// FNV-64 offsets.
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

    /// Feeds a single byte tag followed by a delimiter.
    pub fn write_u8(&mut self, v: u8) {
        self.write_delimited(&[v]);
    }

    /// Feeds a little-endian `i32` followed by a delimiter.
    pub fn write_i32(&mut self, v: i32) {
        self.write_delimited(&v.to_le_bytes());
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

    /// Feeds a single boolean tag byte followed by a delimiter.
    pub fn write_bool(&mut self, v: bool) {
        self.write_delimited(&[u8::from(v)]);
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

impl Hasher for DeterministicHasher {
    fn finish(&self) -> u64 {
        self.h1 ^ self.h2.rotate_left(1)
    }

    fn write(&mut self, bytes: &[u8]) {
        self.write_bytes(bytes);
    }
}

/// [`BuildHasher`] producing [`DeterministicHasher`] instances for
/// deterministic [`std::collections::HashMap`] and [`std::collections::HashSet`]
/// iteration and probing.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeterministicBuildHasher;

impl BuildHasher for DeterministicBuildHasher {
    type Hasher = DeterministicHasher;

    fn build_hasher(&self) -> Self::Hasher {
        DeterministicHasher::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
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
    }

    #[test]
    fn primitive_writers_distinguish_values() {
        let base = DeterministicHasher::new();

        let mut with_u8 = base.clone();
        with_u8.write_u8(1);
        assert_ne!(with_u8, base);

        let mut with_i32 = base.clone();
        with_i32.write_i32(-7);
        assert_ne!(with_i32, with_u8);

        let mut with_u64 = base.clone();
        with_u64.write_u64(42);
        assert_ne!(with_u64, base);

        let mut with_i64 = base.clone();
        with_i64.write_i64(-42);
        assert_ne!(with_i64, with_u64);

        let mut with_usize = base.clone();
        with_usize.write_usize(42);
        assert_eq!(with_usize.finish_u128(), with_u64.finish_u128());

        let mut with_false = base.clone();
        with_false.write_bool(false);
        let mut with_true = base;
        with_true.write_bool(true);
        assert_ne!(with_false.finish_u128(), with_true.finish_u128());
    }

    #[test]
    fn std_hasher_and_build_hasher_work_deterministically() {
        let sample = ("cupel", 7u64, true);
        let h1 = DeterministicBuildHasher.hash_one(sample);
        let h2 = DeterministicBuildHasher.hash_one(sample);
        assert_eq!(h1, h2);
        assert_ne!(
            h1,
            DeterministicBuildHasher.hash_one(("cupel", 7u64, false))
        );

        let mut raw = DeterministicHasher::new();
        raw.write_bytes(b"payload");
        let mut trait_h = DeterministicHasher::new();
        Hasher::write(&mut trait_h, b"payload");
        assert_eq!(raw.finish_u128(), trait_h.finish_u128());
        assert_eq!(
            trait_h.finish(),
            (trait_h.finish_u128() >> 64) as u64 ^ (trait_h.finish_u128() as u64).rotate_left(1)
        );

        let mut map: HashMap<String, usize, DeterministicBuildHasher> =
            HashMap::with_hasher(DeterministicBuildHasher);
        map.insert("alpha".to_string(), 1);
        map.insert("beta".to_string(), 2);
        assert_eq!(map.get("alpha"), Some(&1));
        assert_eq!(map.get("beta"), Some(&2));
    }

    #[test]
    fn finish_hex_matches_finish_u128_lanes() {
        let mut h = DeterministicHasher::new();
        h.write_delimited(b"domain");
        h.write_separator();
        let u = h.finish_u128();
        assert_eq!(h.finish_hex(), format!("{u:032x}"));
        assert_eq!(h.finish_hex64(), format!("{:016x}", u >> 64));
    }
}
