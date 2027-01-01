//! Local storage shared by the state and the optional index.
//!
//! Files are published by their owner's transaction or manifest. A seal
//! protects exact bytes, independently of how an owner finds a record.
//! See `docs/storage-format.md` in the repository.

use std::io;

pub mod block;
pub mod fs;
pub mod index;
#[cfg(any(test, feature = "power-cuts"))]
pub mod power;
pub mod seal;
pub mod wire;

/// Fixed data-page size for both file families.
pub const PAGE: usize = 4096;

/// BLAKE2b with a 32-byte output. Used for file and record identities.
pub fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut state = hasher();
    state.update(bytes);
    finish(state)
}

fn hasher() -> blake2b_simd::State {
    blake2b_simd::Params::new().hash_length(32).to_state()
}

fn finish(state: blake2b_simd::State) -> [u8; 32] {
    state
        .finalize()
        .as_bytes()
        .try_into()
        .expect("32-byte BLAKE2b")
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
