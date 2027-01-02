//! P2P extension (1, 1). After the ID and version are a big-endian u32 length and
//! one independent checksummed Zstd frame of the original code-33 payload.
//! Framing, including its checksum over the envelope, is unchanged.

use std::io::{self, Cursor};
use std::sync::Mutex;

use crate::message::{MAX_MODIFIERS, MAX_MODIFIER_MESSAGE_SIZE};
use crate::types::ModifierTypeId;
use ergo_primitives::reader::VlqReader;
use zstd::bulk::{Compressor, Decompressor};
use zstd::zstd_safe::{self, FrameHeaderStatus, FrameType};

/// The same pair identifies the handshake offer and the message payload.
pub const V1: [u8; 2] = [1, 1];
const PREFIX: usize = V1.len() + 4;
/// Leave small replies, including ordinary tip extensions, alone.
pub const MIN_DECODED: usize = 4096;
/// Only the normal reply size, never the extra reserve for proofs.
pub const MAX_DECODED: usize = MAX_MODIFIER_MESSAGE_SIZE;
/// A compressed payload, including the prefix, must save at least one byte.
pub const MAX_ENCODED: usize = MAX_DECODED - 1;

/// Bound both the blocking jobs and the contexts retained between them.
pub const WORKERS_PER_DIRECTION: usize = 2;

// Tokio may run successive blocking jobs on different OS threads. Keep one
// reusable context per worker slot, independent of the blocking pool's size.
// The worker owns its context exclusively during the one-shot bulk call.
struct ContextPool<T> {
    idle: Mutex<[Option<T>; WORKERS_PER_DIRECTION]>,
    create: fn() -> io::Result<T>,
}

impl<T> ContextPool<T> {
    const fn new(create: fn() -> io::Result<T>) -> Self {
        Self {
            idle: Mutex::new([const { None }; WORKERS_PER_DIRECTION]),
            create,
        }
    }

    fn run<R>(&self, job: impl FnOnce(&mut T) -> io::Result<R>) -> io::Result<R> {
        let idle = || self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let cached = idle().iter_mut().find_map(Option::take);
        let mut context = match cached {
            Some(context) => context,
            None => (self.create)()?,
        };
        // No lock during allocation or codec work. Each bulk operation
        // starts an independent frame, including after an earlier error.
        let result = job(&mut context);
        if let Some(slot) = idle().iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(context);
        }
        result
    }
}

static COMPRESSORS: ContextPool<Compressor<'static>> = ContextPool::new(|| {
    let mut compressor = Compressor::new(1)?;
    compressor.include_checksum(true)?;
    Ok(compressor)
});
static DECOMPRESSORS: ContextPool<Decompressor<'static>> = ContextPool::new(Decompressor::new);

pub(crate) fn encoded_size_ok(len: usize) -> bool {
    (PREFIX + 1..=MAX_ENCODED).contains(&len)
}

/// Leave single-section replies on the normal tip propagation path. Only
/// inspect the type and count. The regular parser still handles all entries.
pub fn eligible(payload: &[u8]) -> bool {
    (MIN_DECODED..=MAX_DECODED).contains(&payload.len())
        && matches!(
            ModifierTypeId::from_byte(payload[0]),
            Some(ModifierTypeId::BlockTransactions | ModifierTypeId::Extension)
        )
        && VlqReader::new(&payload[1..])
            .get_u32_exact()
            .is_ok_and(|n| (2..=MAX_MODIFIERS).contains(&(n as usize)))
}

// Limit the work bought by a short input. Even a tiny packet can cover a
// small reply, but larger replies need proportionally more wire bytes.
fn fits(encoded: usize, decoded: usize) -> bool {
    (MIN_DECODED..=MAX_DECODED).contains(&decoded)
        && encoded < decoded
        && decoded <= (64 * 1024).max(encoded * 128)
}

/// Attempt level 1 with no dictionary. Output pressure, a codec error or
/// an out-of-policy ratio all mean we can send the original reply as-is.
pub fn encode(payload: &[u8]) -> Option<Vec<u8>> {
    if !eligible(payload) {
        return None;
    }
    let mut envelope = Vec::with_capacity(payload.len() - 1);
    envelope.extend_from_slice(&V1);
    envelope.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let mut dest = Cursor::new(envelope);
    dest.set_position(PREFIX as u64);
    COMPRESSORS
        .run(|compressor| compressor.compress_to_buffer(payload, &mut dest))
        .ok()?;
    let envelope = dest.into_inner();
    fits(envelope.len(), payload.len()).then_some(envelope)
}

/// A checked length for admission, before allocating or scheduling a decode.
/// Inspect only the fixed prefix and Zstd header on the I/O task.
pub(crate) fn decoded_len(payload: &[u8]) -> Option<usize> {
    if !encoded_size_ok(payload.len()) || !payload.starts_with(&V1) {
        return None;
    }
    let len = u32::from_be_bytes(payload[V1.len()..PREFIX].try_into().ok()?) as usize;
    if !fits(payload.len(), len) {
        return None;
    }
    checked_frame_header(&payload[PREFIX..], len, MAX_DECODED)?;
    Some(len)
}

/// Shared wire requirements for block sections and header pages. Inspect
/// only the bounded Zstd prefix before admitting any decompression work.
pub(crate) fn checked_frame_header(frame: &[u8], len: usize, max_window: usize) -> Option<()> {
    let FrameHeaderStatus::Complete(header) = zstd_safe::get_frame_header(frame).ok()? else {
        return None;
    };
    (header.frameType == FrameType::ZSTD_frame
        && header.dictID == 0
        && header.checksumFlag == 1
        && header.frameContentSize == len as u64
        && header.windowSize <= max_window as u64)
        .then_some(())
}

/// Called on a bounded worker after charging both input and output.
pub(crate) fn decode(payload: &[u8]) -> Option<Vec<u8>> {
    let len = decoded_len(payload)?;
    let output = decompress_single(payload.get(PREFIX..)?, len)?;
    eligible(&output).then_some(output)
}

/// The caller checks the header and bounds `len` before allocating.
pub(crate) fn decompress_single(compressed: &[u8], len: usize) -> Option<Vec<u8>> {
    if zstd_safe::find_frame_compressed_size(compressed) != Ok(compressed.len()) {
        return None;
    }
    let mut output = Vec::with_capacity(len);
    DECOMPRESSORS
        .run(|decoder| decoder.decompress_to_buffer(compressed, &mut output))
        .ok()?;
    (output.len() == len).then_some(output)
}

/// Header pages use a separate prefix and bound their destination by the
/// savings relative to a plain page. Share the level-1, checksummed pool.
pub(crate) fn compress_frame(payload: &[u8], max_encoded: usize) -> Option<Vec<u8>> {
    let mut frame = Vec::with_capacity(max_encoded);
    COMPRESSORS
        .run(|c| c.compress_to_buffer(payload, &mut frame))
        .ok()?;
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{deserialize_modifiers, serialize_modifiers};
    use crate::types::ModifiersData;

    fn reply(kind: u8) -> Vec<u8> {
        serialize_modifiers(&ModifiersData {
            type_id: kind,
            modifiers: vec![([1; 32], vec![0xA5; 4096]), ([2; 32], vec![0xBB; 2048])],
        })
        .unwrap()
    }

    // Bypass local send policy to exercise the independent receive checks.
    fn envelope(raw: &[u8], checksum: bool) -> Vec<u8> {
        let mut c = zstd::bulk::Compressor::new(1).unwrap();
        c.include_checksum(checksum).unwrap();
        let mut buf = vec![1, 1];
        buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        buf.extend(c.compress(raw).unwrap());
        buf
    }

    #[test]
    fn contexts_follow_worker_slots_across_threads() {
        let pool = ContextPool::new(|| Ok(0));
        let use_both = || {
            pool.run(|first| {
                assert!(pool.idle.try_lock().is_ok());
                pool.run(|second| {
                    *first += 1;
                    *second += 1;
                    Ok((*first, *second))
                })
            })
            .unwrap()
        };
        assert_eq!(use_both(), (1, 1));
        let again = std::thread::scope(|s| s.spawn(use_both).join().unwrap());
        assert_eq!(again, (2, 2));
    }

    #[test]
    fn reused_contexts_keep_frames_independent_after_codec_errors() {
        // Private pools guarantee the very same contexts handle each job,
        // even while other tests are using the production workers.
        let encoders = ContextPool::new(COMPRESSORS.create);
        let decoders = ContextPool::new(DECOMPRESSORS.create);
        for kind in [102, 108, 102] {
            let raw = reply(kind);
            // Incompressible replies can exhaust the bounded destination.
            assert!(encoders
                .run(|c| c.compress_to_buffer(&raw, &mut [0u8; 1][..]))
                .is_err());
            let frame = encoders.run(|c| c.compress(&raw)).unwrap();
            assert_eq!(frame, &envelope(&raw, true)[PREFIX..]);

            let mut corrupt = frame.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            assert!(decoders.run(|d| d.decompress(&corrupt, raw.len())).is_err());
            let decoded = decoders.run(|d| d.decompress(&frame, raw.len())).unwrap();
            assert_eq!(decoded, raw);
        }
    }

    #[test]
    fn draft_mainnet_bulk_vector_decodes_to_the_exact_standard_payload() {
        use crate::framing::{deserialize_frame, MAINNET_MAGIC};
        // Produced independently with libzstd. Other encoders may choose
        // different block boundaries and still decode to the same bytes.
        let wire = hex::decode(concat!(
            "01000204780000002bc73cfe50",
            "01010000184628b52ffd644617bd0000506602018020a5028010bb041000fcffd35cfefba319024116980c"
        ))
        .unwrap();
        let (frame, used) = deserialize_frame(&MAINNET_MAGIC, &wire).unwrap().unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(frame.code, crate::message::CODE_P2P_EXTENSION);
        assert_eq!(decode(&frame.payload), Some(reply(102)));
    }

    #[test]
    fn envelope_contains_exact_code_33_payload() {
        for kind in [102, 108] {
            let raw = reply(kind);
            let packed = encode(&raw).unwrap();
            assert_eq!(&packed[..2], &[1, 1]);
            assert_eq!(&packed[2..6], &(raw.len() as u32).to_be_bytes());
            assert_eq!(&packed[6..10], &[0x28, 0xb5, 0x2f, 0xfd]);
            assert!(packed.len() < raw.len());
            let restored = decode(&packed).unwrap();
            assert_eq!(restored, raw);
            let parsed = deserialize_modifiers(&restored).unwrap();
            assert_eq!(parsed.type_id, kind);
            assert_eq!(
                parsed.modifiers,
                deserialize_modifiers(&raw).unwrap().modifiers
            );
        }
        for kind in [2, 101, 104] {
            let raw = reply(kind);
            assert!(encode(&raw).is_none());
            assert!(decode(&envelope(&raw, true)).is_none());
        }
    }

    #[test]
    fn sizes_and_expansion_are_bounded_on_both_ends() {
        for count in [0, 1, 401] {
            let mut raw = reply(102);
            let mut w = ergo_primitives::writer::VlqWriter::new();
            w.put_u32(count);
            raw.splice(1..2, w.result());
            assert!(encode(&raw).is_none());
            assert!(decode(&envelope(&raw, true)).is_none());
        }
        for len in [0, MIN_DECODED - 1, MAX_DECODED + 1] {
            let raw = vec![102; len];
            assert!(encode(&raw).is_none());
            assert!(decode(&envelope(&raw, true)).is_none());
        }
        assert!(encode(&vec![108; MIN_DECODED]).is_some());
        assert!(!fits(4096, 4096));
        assert!(fits(4095, 4096));
        assert!(!fits(512, 65537));
        // Highly repetitive data beyond the expansion limit goes plain.
        let mut raw = vec![102; MAX_DECODED];
        assert!(encode(&raw).is_none());
        assert!(decode(&envelope(&raw, true)).is_none());
        // Give the full-size reply some entropy, then test a full buffer
        // of incompressible bytes. Keep the type prefix.
        let mut rng = 20270102u32;
        let mut noise = || {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            rng as u8
        };
        for byte in &mut raw[2..32768] {
            *byte = noise();
        }
        assert_eq!(decode(&encode(&raw).unwrap()).unwrap(), raw);
        for byte in &mut raw[32768..] {
            *byte = noise();
        }
        assert!(encode(&raw).is_none());
    }

    #[test]
    fn rejects_invalid_lengths_truncation_corruption_and_multiple_frames() {
        let raw = reply(102);
        let packed = encode(&raw).unwrap();
        for i in 0..packed.len() {
            assert!(decode(&packed[..i]).is_none(), "cut at {i}");
        }
        for len in [
            0,
            1,
            4095,
            raw.len() as u32 - 1,
            raw.len() as u32 + 1,
            MAX_DECODED as u32 + 1,
            u32::MAX,
        ] {
            let mut bad = packed.clone();
            bad[2..6].copy_from_slice(&len.to_be_bytes());
            assert!(decoded_len(&bad).is_none(), "length {len}");
        }
        for i in [0, 1, PREFIX, packed.len() - 1] {
            let mut bad = packed.clone();
            bad[i] ^= 0x40;
            assert!(decode(&bad).is_none(), "corruption at {i}");
        }
        assert!(decoded_len(&envelope(&raw, false)).is_none());
        for suffix in [
            &[1u8][..],
            &packed[PREFIX..],
            &[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0],
        ] {
            let mut bad = packed.clone();
            bad.extend_from_slice(suffix);
            assert!(decode(&bad).is_none());
        }
    }

    #[test]
    fn rejects_large_window_dictionary_unknown_size_and_skippable_headers() {
        let mut frame = vec![1, 1, 0, 0, 0x10, 0];
        for header in [
            // Regular magic, checksum, 4 KiB content, 4 MiB window.
            &[0x28, 0xb5, 0x2f, 0xfd, 0x44, 0x60, 0x00, 0x0f][..],
            // Single segment, dictionary ID 1, 4 KiB content.
            &[0x28, 0xb5, 0x2f, 0xfd, 0x65, 1, 0, 0x0f],
            &[0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x10],
            &[0x50, 0x2a, 0x4d, 0x18, 0, 0x10, 0, 0],
        ] {
            assert!(matches!(
                zstd_safe::get_frame_header(header),
                Ok(FrameHeaderStatus::Complete(_))
            ));
            frame.truncate(PREFIX);
            frame.extend_from_slice(header);
            assert!(decoded_len(&frame).is_none());
        }
    }
}
