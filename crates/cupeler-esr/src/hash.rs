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

/// Platform-independent `Hasher` implementation: all stable typed integer
/// methods encode values in little-endian byte order, and `usize`/`isize` are
/// canonicalized as little-endian 64-bit (`u64`/`i64`, supporting up to 64-bit
/// targets) so digests do not depend on host endianness or pointer width.
/// (`Hasher::write_str` is unstable under `hasher_prefixfree_extras`; stable
/// `str::hash` delegates to `write` and `write_u8(0xff)`, matching
/// [`DeterministicHasher::write_delimited`].)
impl Hasher for DeterministicHasher {
    fn finish(&self) -> u64 {
        self.h1 ^ self.h2.rotate_left(1)
    }

    fn write(&mut self, bytes: &[u8]) {
        self.write_bytes(bytes);
    }

    fn write_u8(&mut self, i: u8) {
        self.write_bytes(&[i]);
    }

    fn write_u16(&mut self, i: u16) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_u32(&mut self, i: u32) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_u64(&mut self, i: u64) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_u128(&mut self, i: u128) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_usize(&mut self, i: usize) {
        self.write_bytes(&(i as u64).to_le_bytes());
    }

    fn write_i8(&mut self, i: i8) {
        self.write_bytes(&[i as u8]);
    }

    fn write_i16(&mut self, i: i16) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_i32(&mut self, i: i32) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_i64(&mut self, i: i64) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_i128(&mut self, i: i128) {
        self.write_bytes(&i.to_le_bytes());
    }

    fn write_isize(&mut self, i: isize) {
        self.write_bytes(&(i as i64).to_le_bytes());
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

    #[test]
    fn typed_hasher_overrides_use_canonical_little_endian_and_fixed_width() {
        let mut typed = DeterministicHasher::new();
        Hasher::write_u8(&mut typed, 0x11);
        Hasher::write_u16(&mut typed, 0x2233);
        Hasher::write_u32(&mut typed, 0x4455_6677);
        Hasher::write_u64(&mut typed, 0x0102_0304_0506_0708);
        Hasher::write_u128(&mut typed, 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
        Hasher::write_usize(&mut typed, 0x1234_5678);
        Hasher::write_i8(&mut typed, -2);
        Hasher::write_i16(&mut typed, -300);
        Hasher::write_i32(&mut typed, -70_000);
        Hasher::write_i64(&mut typed, -9_000_000_000);
        Hasher::write_i128(&mut typed, -123_456_789_012_345_678_901);
        Hasher::write_isize(&mut typed, -42);

        let mut manual = DeterministicHasher::new();
        manual.write_bytes(&[0x11]);
        manual.write_bytes(&[0x33, 0x22]);
        manual.write_bytes(&[0x77, 0x66, 0x55, 0x44]);
        manual.write_bytes(&[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        manual.write_bytes(&[
            0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03,
            0x02, 0x01,
        ]);
        manual.write_bytes(&[0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00]);
        manual.write_bytes(&[0xfe]);
        manual.write_bytes(&[0xd4, 0xfe]);
        manual.write_bytes(&[0x90, 0xee, 0xfe, 0xff]);
        manual.write_bytes(&(-9_000_000_000i64).to_le_bytes());
        manual.write_bytes(&(-123_456_789_012_345_678_901i128).to_le_bytes());
        manual.write_bytes(&[0xd6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);

        assert_eq!(typed.finish_u128(), manual.finish_u128());
        assert_eq!(typed.finish(), manual.finish());

        let mut h_usize = DeterministicHasher::new();
        Hasher::write_usize(&mut h_usize, 0x1234_5678);
        let mut h_u64 = DeterministicHasher::new();
        Hasher::write_u64(&mut h_u64, 0x1234_5678);
        assert_eq!(h_usize.finish_u128(), h_u64.finish_u128());

        let mut h_isize = DeterministicHasher::new();
        Hasher::write_isize(&mut h_isize, -42);
        let mut h_i64 = DeterministicHasher::new();
        Hasher::write_i64(&mut h_i64, -42);
        assert_eq!(h_isize.finish_u128(), h_i64.finish_u128());

        let mut h_str_trait = DeterministicHasher::new();
        std::hash::Hash::hash("cupel", &mut h_str_trait);
        let mut h_str_inherent = DeterministicHasher::new();
        h_str_inherent.write_str("cupel");
        assert_eq!(h_str_trait.finish_u128(), h_str_inherent.finish_u128());
    }

    #[test]
    fn derived_hash_composite_matches_canonical_le_golden() {
        use std::hash::Hash;

        #[derive(Hash)]
        struct Composite<'a> {
            a: u8,
            b: u16,
            c: u32,
            d: u64,
            e: u128,
            f: usize,
            g: i8,
            h: i16,
            i: i32,
            j: i64,
            k: i128,
            l: isize,
            m: bool,
            n: &'a str,
            o: &'a [u8],
        }

        let sample = Composite {
            a: 0x01,
            b: 0x0203,
            c: 0x0405_0607,
            d: 0x0809_0a0b_0c0d_0e0f,
            e: 0x1011_1213_1415_1617_1819_1a1b_1c1d_1e1f,
            f: 0x2021_2223,
            g: -5,
            h: -300,
            i: -70_000,
            j: -9_000_000_000,
            k: -123_456_789_012_345_678_901,
            l: -42,
            m: true,
            n: "cupel",
            o: &[0xde, 0xad, 0xbe, 0xef],
        };

        let mut derived = DeterministicHasher::new();
        sample.hash(&mut derived);

        let mut manual = DeterministicHasher::new();
        manual.write_bytes(&[0x01]);
        manual.write_bytes(&0x0203u16.to_le_bytes());
        manual.write_bytes(&0x0405_0607u32.to_le_bytes());
        manual.write_bytes(&0x0809_0a0b_0c0d_0e0fu64.to_le_bytes());
        manual.write_bytes(&0x1011_1213_1415_1617_1819_1a1b_1c1d_1e1fu128.to_le_bytes());
        manual.write_bytes(&0x2021_2223u64.to_le_bytes());
        manual.write_bytes(&[(-5i8) as u8]);
        manual.write_bytes(&(-300i16).to_le_bytes());
        manual.write_bytes(&(-70_000i32).to_le_bytes());
        manual.write_bytes(&(-9_000_000_000i64).to_le_bytes());
        manual.write_bytes(&(-123_456_789_012_345_678_901i128).to_le_bytes());
        manual.write_bytes(&(-42i64).to_le_bytes());
        manual.write_bytes(&[1u8]);
        manual.write_delimited(b"cupel");
        // std::hash::Hash for &[u8] writes length prefix (usize -> u64 LE) then bytes.
        manual.write_bytes(&4u64.to_le_bytes());
        manual.write_bytes(&[0xde, 0xad, 0xbe, 0xef]);

        assert_eq!(derived.finish_u128(), manual.finish_u128());
        let h_one = DeterministicBuildHasher.hash_one(&sample);
        assert_eq!(h_one, manual.finish());
        assert_eq!(derived.finish_hex(), manual.finish_hex());
        assert_eq!(h_one, 997_995_913_261_147_841);
        assert_eq!(derived.finish_hex(), "1c39f13d4ddd6ae688f03361ca72c613");
    }
}
