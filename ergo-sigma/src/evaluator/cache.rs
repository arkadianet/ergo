//! Maps keyed by the evaluator's own storage addresses.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

pub(super) type AddressMap<K, V> = HashMap<K, V, BuildHasherDefault<WordHasher>>;

/// Mix a few words (a storage address and its slot or view). Only for internal
/// identities, never for script bytes, variable ids or other input keys.
#[derive(Default)]
pub(super) struct WordHasher(u64);

impl Hasher for WordHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.write_u64(u64::from(*b));
        }
    }
    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }
    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(29);
    }
}
