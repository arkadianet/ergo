use blake2b_simd::{many, Params, State};
use k256::U256;
use num_bigint::BigUint;

use super::common::{biguint_to_32bytes, blake2b256, calc_n, fill_indexes, AUTOLYKOS_K, M_BYTES};

/// Compute the numeric Autolykos v2 PoW hit for a header. Uses the same
/// computation as [`check_pow_v2`] and `SGlobal.powHit`, with 32 indices
/// and the height as four big-endian bytes.
pub fn hit_for_v2(msg: &[u8; 32], nonce: &[u8; 8], height: u32, n: u32) -> BigUint {
    hit_for_v2_pow(AUTOLYKOS_K, msg, nonce, &height.to_be_bytes(), n)
}

/// General Autolykos v2 PoW hit, matching Scala v6.0.2
/// `Autolykos2PowValidation.hitForVersion2ForMessage(k, msg, nonce, h, N)`
/// — the computation behind `SGlobal.powHit`. `k` is the index count
/// (callers enforce Scala's `2 <= k <= 32`); `msg`, `nonce`, `h` are
/// arbitrary byte strings; `n` is the table size N.
///
/// 1. prei8 = last 8 bytes of Blake2b256(msg ++ nonce), unsigned big-endian
/// 2. i = prei8 mod N, as 4-byte big-endian
/// 3. f = Blake2b256(i ++ h ++ M).drop(1) — 31 bytes
/// 4. seed = f ++ msg ++ nonce
/// 5. indexes = genIndexes(k, seed, N)
/// 6. for each index j: elem_j = BigUint(Blake2b256(j_bytes ++ h ++ M).drop(1))
/// 7. f2 = sum of all elem_j
/// 8. hit = BigUint(Blake2b256(f2 as 32-byte big-endian))
pub fn hit_for_v2_pow(k: usize, msg: &[u8], nonce: &[u8], h: &[u8], n: u32) -> BigUint {
    // Reverse the owned digest in place. BigUint::from_bytes_be makes
    // a temporary Vec for this reversal before constructing the result.
    let mut hit = hit_bytes(k, msg, nonce, h, n);
    hit.reverse();
    BigUint::from_bytes_le(&hit)
}

/// Only callers that need the numeric hit pay for an owned BigUint.
/// The header check compares the fixed-width digest directly.
fn hit_bytes(k: usize, msg: &[u8], nonce: &[u8], h: &[u8], n: u32) -> [u8; 32] {
    let mut params = Params::new();
    params.hash_length(32);

    let hash = params.to_state().update(msg).update(nonce).finalize();
    let prei8 = u64::from_be_bytes(hash.as_bytes()[24..].try_into().unwrap());
    let i = (prei8 % u64::from(n)) as u32;

    let f = params
        .to_state()
        .update(&i.to_be_bytes())
        .update(h)
        .update(&M_BYTES)
        .finalize();
    let seed_hash = params
        .to_state()
        .update(&f.as_bytes()[1..])
        .update(msg)
        .update(nonce)
        .finalize();
    let mut indexes = [0; AUTOLYKOS_K];
    let indexes = &mut indexes[..k];
    fill_indexes(seed_hash.as_bytes().try_into().unwrap(), n, indexes);

    // Each element drops the most significant byte. Even 32 maximal
    // elements sum to less than 2^253, so all carries fit in a U256.
    let mut sum = U256::ZERO;
    // Process one SIMD batch at a time. Only the active states get the
    // common 8 KiB suffix, including on a short last batch for powHit.
    for batch in indexes.chunks(many::MAX_DEGREE) {
        let mut states: [State; many::MAX_DEGREE] = std::array::from_fn(|_| params.to_state());
        let states = &mut states[..batch.len()];
        for (state, index) in states.iter_mut().zip(batch) {
            state.update(&index.to_be_bytes()).update(h);
        }
        many::update_many(states.iter_mut().map(|state| (state, &M_BYTES)));
        for state in states {
            let hash = state.finalize();
            let mut element = [0; 32];
            element[1..].copy_from_slice(&hash.as_bytes()[1..]);
            sum += U256::from_be_slice(&element);
        }
    }
    blake2b256(sum.to_be_bytes().as_ref())
}

/// Full v2 PoW check: compute hit and compare against target.
/// `msg` = Blake2b256(header_bytes_without_pow).
/// `target` = q / decode_compact_bits(nBits).
pub fn check_pow_v2(
    msg: &[u8; 32],
    nonce: &[u8; 8],
    height: u32,
    version: u8,
    target: &BigUint,
) -> bool {
    // Compare unsigned values of equal width in big-endian order. The
    // public API also accepts targets wider than any possible digest.
    target.bits() > 256
        || check_pow_v2_bytes(msg, nonce, height, version, biguint_to_32bytes(target))
}

pub(crate) fn check_pow_v2_bytes(
    msg: &[u8; 32],
    nonce: &[u8; 8],
    height: u32,
    version: u8,
    target: [u8; 32],
) -> bool {
    let n = calc_n(version, height);
    hit_bytes(AUTOLYKOS_K, msg, nonce, &height.to_be_bytes(), n) < target
}

#[cfg(test)]
mod tests {
    use super::*;

    // Compare the batched path to a literal, single-hash-at-a-time
    // implementation of the Scala steps, including the BigUint sum.
    fn reference_hit(k: usize, msg: &[u8], nonce: &[u8], h: &[u8], n: u32) -> BigUint {
        let hash = blake2b256(&[msg, nonce].concat());
        let i = u32::try_from(BigUint::from_bytes_be(&hash[24..]) % n).unwrap();
        let element = |index: u32| blake2b256(&[&index.to_be_bytes()[..], h, &M_BYTES].concat());
        let seed = [&element(i)[1..], msg, nonce].concat();
        let hash = blake2b256(&seed);
        let extended = [&hash[..], &hash[..3]].concat();
        let mut sum = BigUint::ZERO;
        for window in extended.windows(4).take(k) {
            let index = u32::try_from(BigUint::from_bytes_be(window) % n).unwrap();
            sum += BigUint::from_bytes_be(&element(index)[1..]);
        }
        let bytes = sum.to_bytes_be();
        let mut padded = [0; 32];
        padded[32 - bytes.len()..].copy_from_slice(&bytes);
        BigUint::from_bytes_be(&blake2b256(&padded))
    }

    #[test]
    fn pow_hit_matches_unbatched_steps_for_every_k() {
        // Include partial batches, repeated indices, high-bit windows,
        // variable-length arguments and Blake2b block boundaries.
        for k in 2..=AUTOLYKOS_K {
            let n = [1, 257, 70_464_240, u32::MAX][k % 4];
            let msg = vec![0xfd; k * 7];
            let nonce = vec![0xff; k % 9];
            let h = vec![0xa5; [0, 4, 123, 124, 125, 257][k % 6]];
            assert_eq!(
                hit_for_v2_pow(k, &msg, &nonce, &h, n),
                reference_hit(k, &msg, &nonce, &h, n),
                "k={k}"
            );
        }
    }

    // ----- oracle parity -----

    /// Sigma 6.0 `SGlobal.powHit` known-answer vector from
    /// sigmastate-interpreter v6.0.2 `BasicOpsTests.scala` ("powHit
    /// evaluation", asserted through both `SigmaDsl.powHit` and a
    /// `MethodCall`). The 7-byte `msg` exercises the arbitrary-length
    /// generalization that the 32-byte-msg mainnet corpus cannot.
    #[test]
    fn hit_for_v2_pow_matches_sigmastate_v6_0_2_kat() {
        let msg = [0x0a, 0x10, 0x1b, 0x8c, 0x6a, 0x4f, 0x2e];
        let nonce = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2c];
        let h = [0x00, 0x00, 0x00, 0x00];
        let expected: BigUint =
            "326674862673836209462483453386286740270338859283019276168539876024851191344"
                .parse()
                .unwrap();
        assert_eq!(hit_for_v2_pow(32, &msg, &nonce, &h, 1_048_576), expected);
    }

    /// Real-mainnet-header hit (Ergo Scala node `AutolykosPowSchemeSpec`,
    /// height 614400) driven through the general `hit_for_v2_pow` with
    /// `h = Ints.toByteArray(614400)`. Confirms the production shape
    /// (32-byte msg, k=32) independently of the corpus.
    #[test]
    fn hit_for_v2_pow_matches_ergo_node_mainnet_614400() {
        let msg = hex::decode("548c3e602a8f36f8f2738f5f643b02425038044d98543a51cabaa9785e7e864f")
            .unwrap();
        let nonce = hex::decode("0000000000003105").unwrap();
        let h = 614_400u32.to_be_bytes();
        let expected = BigUint::from_bytes_be(
            &hex::decode("0002fcb113fe65e5754959872dfdbffea0489bf830beb4961ddc0e9e66a1412a")
                .unwrap(),
        );
        assert_eq!(hit_for_v2_pow(32, &msg, &nonce, &h, 70_464_240), expected);
        let msg = msg.try_into().unwrap();
        let nonce = nonce.try_into().unwrap();
        let check = |target: &BigUint| check_pow_v2(&msg, &nonce, 614_400, 2, target);
        assert!(!check(&BigUint::ZERO));
        assert!(!check(&(&expected - 1u32)));
        assert!(!check(&expected));
        assert!(check(&(&expected + 1u32)));
        assert!(check(&(BigUint::from(1u32) << 256)));
    }
}
