use super::*;

const STORE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
use crate::{hash, seal::Seal, PAGE};
use std::io::{Result, Write};
use tempfile::tempfile;

const BODY: &[u8] = include_bytes!("../../../test-vectors/storage-v1/body.blk");
const PROOF: &[u8] = include_bytes!("../../../test-vectors/storage-v1/proof.blk");

fn dictionary() -> Dictionary {
    Dictionary::new(b"Ergo file test. ".repeat(8).into_boxed_slice()).unwrap()
}

fn decoder_bytes(bytes: &[u8]) -> Result<std::fs::File> {
    let mut file = tempfile()?;
    file.write_all(bytes)?;
    Ok(file)
}

#[test]
fn independent_mainnet_examples_cross_a_frame_inside_a_box() -> Result<()> {
    let file = decoder_bytes(BODY)?;
    let dict = Dictionary::load(&file, STORE, Stream::Body, 1, dictionary().hash())?;
    assert_eq!(dict.prefix(STORE, Stream::Body, 1)?, BODY[..PAGE]);
    Seal::new(2, hash(BODY))?.verify(&file)?;
    let proof_file = decoder_bytes(PROOF)?;
    dict.verify_copy(&proof_file, STORE, Stream::Proof, 2)?;
    assert_eq!(dict.prefix(STORE, Stream::Proof, 2)?, PROOF[..PAGE]);
    let mut reader = Decoder::new(&dict)?;
    let first = reader.decode(Stream::Body, &BODY[4096..4328])?;
    let second = reader.decode(Stream::Body, &BODY[4328..4732])?;
    let third = reader.decode(Stream::Body, &BODY[4732..5311])?;
    let proof = reader.decode(Stream::Proof, &PROOF[4096..4229])?;
    assert!(PROOF[4229..].iter().all(|b| *b == 0));
    assert_eq!(first.parts()[0].length, 139);
    let section = first.parts()[0].section;
    assert_eq!(section.length, 374);
    let mut tx = Assembly::whole(section, 374)?;
    let mut candidate = Assembly::new(section, 71..311, 374)?;
    for frame in [&first, &second] {
        assert!(tx.add(frame)?);
        assert!(candidate.add(frame)?);
    }
    assert!(!tx.add(&third)?);
    let tx = tx.finish()?;
    let mut standalone = candidate.finish()?;
    assert_eq!(standalone, &tx[71..311]);
    standalone.extend_from_slice(&hash(&tx[33..]));
    standalone.push(0);
    let (_, next) = third.pieces().next().unwrap();
    assert_eq!(hash(&standalone), &next[34..66]);
    let (p, data) = proof.pieces().next().unwrap();
    assert_eq!((p.section.height, p.section.kind), (2, 104));
    assert_eq!(&data[..32], &next[..32]);
    assert_eq!(&data[32..], b"\x07example");
    Ok(())
}

#[test]
fn dictionary_always_checks_the_copy_in_the_open_file() -> Result<()> {
    let dict = dictionary();
    let file = decoder_bytes(BODY)?;
    for (stream, n) in [(Stream::Proof, 1), (Stream::Body, 0), (Stream::Body, 2)] {
        assert!(dict.verify_copy(&file, STORE, stream, n).is_err());
    }
    assert!(Dictionary::load(&file, STORE, Stream::Body, 1, [0; 32]).is_err());
    assert!(Dictionary::load(&file, [9; 16], Stream::Body, 1, dict.hash()).is_err());
    assert!(dict.verify_copy(&file, [9; 16], Stream::Body, 1).is_err());
    for i in (0..80).chain([80, 207, 208, PAGE - 1]) {
        let mut copy = BODY[..PAGE].to_vec();
        copy[i] ^= 1;
        let damaged = decoder_bytes(&copy)?;
        assert!(
            dict.verify_copy(&damaged, STORE, Stream::Body, 1).is_err(),
            "{i}"
        );
        assert!(
            Dictionary::load(&damaged, STORE, Stream::Body, 1, dict.hash()).is_err(),
            "{i}"
        );
    }
    for n in [1, PAGE - 80, PAGE - 79, MAX_DICTIONARY] {
        let d = Dictionary::new(vec![1; n].into_boxed_slice())?;
        let prefix = d.prefix(STORE, Stream::Proof, u64::MAX)?;
        assert_eq!(prefix.len(), (80 + n).next_multiple_of(PAGE));
        d.verify_copy(&decoder_bytes(&prefix)?, STORE, Stream::Proof, u64::MAX)?;
    }
    assert!(Dictionary::new(Box::default()).is_err());
    assert!(Dictionary::new(vec![2; MAX_DICTIONARY + 1].into_boxed_slice()).is_err());
    assert!(dict.prefix(STORE, Stream::Proof, 0).is_err());
    Ok(())
}

fn pack(dict: &Dictionary, target: usize, data: &[u8]) -> Result<Vec<Packed>> {
    let mut encoder = Encoder::new(dict, Stream::Body, target)?;
    let mut frames = Vec::new();
    let mut emit = |packed| {
        frames.push(packed);
        Ok(())
    };
    encoder.push([11; 32], 102, 7, data, &mut emit)?;
    encoder.flush(&mut emit)?;
    Ok(frames)
}

#[test]
fn target_is_a_writer_choice_and_the_reader_accepts_any_bounded_length() -> Result<()> {
    let dict = dictionary();
    let mut decoder = Decoder::new(&dict)?;
    for target in [
        1,
        2,
        53,
        512,
        4095,
        4096,
        8193,
        BODY_TARGET,
        PROOF_TARGET,
        MAX_RAW - 1,
        MAX_RAW,
    ] {
        let data = b"Ergo file test. ".repeat((target + 5).div_ceil(16));
        let frames = pack(&dict, target, &data)?;
        let mut all = Assembly::whole(frames[0].parts[0].section, 2 * MAX_RAW as u32)?;
        for packed in frames {
            assert_eq!(packed.hash, hash(&packed.bytes));
            assert_eq!(
                Frame::encoded_len(packed.stream, &packed.bytes[..HEADER])?,
                packed.bytes.len()
            );
            assert_eq!((packed.first, packed.last), (7, 7));
            let decoded = decoder.decode(packed.stream, &packed.bytes)?;
            assert_eq!(decoded.parts(), packed.parts);
            assert!(all.add(&decoded)?);
        }
        assert_eq!(all.finish()?, data);
    }
    for n in [0, MAX_RAW + 1, usize::MAX] {
        assert!(Encoder::new(&dict, Stream::Body, n).is_err());
    }
    Ok(())
}

#[test]
fn empty_legacy_sections_and_the_maximum_part_count_are_bounded() -> Result<()> {
    let dict = dictionary();
    let mut encoder = Encoder::new(&dict, Stream::Body, MAX_RAW)?;
    let mut frames = Vec::new();
    let mut emit = |f| {
        frames.push(f);
        Ok(())
    };
    assert!(encoder.push([0; 32], 104, 1, b"x", &mut emit).is_err());
    for i in 0..=MAX_PARTS {
        encoder.push(hash(&i.to_le_bytes()), 108, i as u32, b"a", &mut emit)?;
    }
    encoder.push([4; 32], 0, 0, &[], &mut emit)?;
    encoder.flush(&mut emit)?;
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].parts.len(), MAX_PARTS);
    assert_eq!(frames[2].bytes.len(), MIN_FRAME);
    let mut reader = Decoder::new(&dict)?;
    for f in frames {
        let decoded = reader.decode(f.stream, &f.bytes)?;
        assert_eq!(decoded.parts(), f.parts);
        if f.last == 0 {
            let mut empty = Assembly::whole(f.parts[0].section, 0)?;
            assert!(empty.add(&decoded)?);
            assert!(empty.add(&decoded).is_err());
        }
    }
    Ok(())
}

#[test]
fn duplicate_ids_at_the_end_of_small_and_large_frames_are_rejected() -> Result<()> {
    let dict = dictionary();
    let mut reader = Decoder::new(&dict)?;
    for n in [2, 8, 9, MAX_PARTS] {
        let mut encoder = Encoder::new(&dict, Stream::Body, MAX_RAW)?;
        let mut packed = None;
        let mut emit = |f| {
            assert!(packed.replace(f).is_none());
            Ok(())
        };
        for i in 0..n {
            encoder.push(hash(&i.to_le_bytes()), 108, i as u32, b"a", &mut emit)?;
        }
        encoder.flush(&mut emit)?;
        let mut bytes = packed.unwrap().bytes;
        let frame = reader.decode(Stream::Body, &bytes)?;
        assert_eq!(frame.parts().len(), n);
        let last = 32 + (n - 1) * 52;
        bytes.copy_within(32..64, last);
        update_check(&mut bytes);
        assert!(reader.decode(Stream::Body, &bytes).is_err(), "{n} parts");
    }
    Ok(())
}

#[test]
fn ranges_require_identity_order_and_complete_coverage() -> Result<()> {
    let dict = dictionary();
    let mut reader = Decoder::new(&dict)?;
    let first = reader.decode(Stream::Body, &BODY[4096..4328])?;
    let second = reader.decode(Stream::Body, &BODY[4328..4732])?;
    let s = first.parts()[0].section;
    assert!(Assembly::whole(s, 373).is_err());
    assert!(Assembly::new(s, 0..375, 500).is_err());
    let mut all = Assembly::whole(s, 374)?;
    assert!(all.add(&second).is_err());
    assert!(all.add(&first)?);
    assert!(all.add(&first).is_err());
    assert!(all.finish().is_err());
    let mut other = Assembly::whole(Section { height: 2, ..s }, 374)?;
    assert!(other.add(&first).is_err());
    let mut tail = Assembly::new(s, 139..374, 374)?;
    tail.add(&second)?;
    assert_eq!(tail.finish()?, second.pieces().next().unwrap().1);

    let mut indexed = Assembly::new(s, 139..374, 374)?;
    assert!(indexed.add_at(&second, usize::MAX).is_err());
    assert!(indexed.add_at(&second, 1).is_err());
    indexed.add_at(&second, 0)?;
    assert!(indexed.add_at(&second, 0).is_err());
    assert_eq!(indexed.finish()?, second.pieces().next().unwrap().1);
    let (part, bytes) = second.pieces().nth(1).unwrap();
    let mut later = Assembly::new(
        part.section,
        part.offset..part.offset + part.length,
        1 << 20,
    )?;
    later.add_at(&second, 1)?;
    assert_eq!(later.finish()?, bytes);
    let mut wrong = Assembly::whole(Section { id: [77; 32], ..s }, 374)?;
    assert!(!wrong.add(&first)?);
    assert!(wrong.finish().is_err());
    Ok(())
}

fn update_check(frame: &mut [u8]) {
    let mut h = crc32fast::Hasher::new();
    h.update(&frame[..28]);
    h.update(&frame[32..]);
    frame[28..32].copy_from_slice(&h.finalize().to_le_bytes());
}

#[test]
fn byte_flips_torn_writes_and_contradictions_fail_closed() -> Result<()> {
    let dict = dictionary();
    let mut decoder = Decoder::new(&dict)?;
    for source in [&BODY[4096..4328], &BODY[4328..4732]] {
        for at in 0..source.len() {
            let mut f = source.to_vec();
            f[at] ^= 1;
            assert!(decoder.decode(Stream::Body, &f).is_err(), "flip at {at}");
            assert!(
                decoder.decode(Stream::Body, &source[..at]).is_err(),
                "cut at {at}"
            );
        }
        assert!(decoder.decode(Stream::Proof, source).is_err());
        for at in [0, 4, 5, 6, 8, 12, 16, 20, 24, 64, 65, 68, 72, 76, 80] {
            let mut f = source.to_vec();
            // A large original length at 76 is legal for a single part.
            // A zero original length cannot contain a nonempty part.
            f[at..at + 4].fill(if at == 76 { 0 } else { 255 });
            update_check(&mut f);
            assert!(
                decoder.decode(Stream::Body, &f).is_err(),
                "bad field at {at}"
            );
        }
    }
    let mut huge = BODY[4096..4328].to_vec();
    huge[76..80].fill(255);
    update_check(&mut huge);
    let frame = decoder.decode(Stream::Body, &huge)?;
    assert!(Assembly::whole(frame.parts()[0].section, 1 << 20).is_err());
    Ok(())
}

#[test]
fn one_standard_zstd_frame_only_even_with_a_valid_outer_crc() -> Result<()> {
    let dict = dictionary();
    let mut decoder = Decoder::new(&dict)?;
    let data = &BODY[4096..4328];
    let original = &data[84..];
    let mut wrong_size = original.to_vec();
    wrong_size[5] -= 1;
    let mut large_window = original.to_vec();
    large_window.splice(4..6, [0, 0x58]);
    // This literal frame needs no matches. A raw-content dictionary
    // has no ID, so it cannot satisfy a declared nonzero ID.
    let mut wrong_dictionary = original.to_vec();
    wrong_dictionary[4] |= 1;
    wrong_dictionary.insert(5, 17);
    for stored in [
        wrong_dictionary,
        original[..6].to_vec(),
        original[..original.len() - 1].to_vec(),
        [original, &[0]].concat(),
        original.repeat(2),
        wrong_size,
        large_window,
        vec![0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0],
    ] {
        let mut bytes = data[..84].to_vec();
        bytes[12..16].copy_from_slice(&(stored.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&stored);
        update_check(&mut bytes);
        assert!(decoder.decode(Stream::Body, &bytes).is_err());
    }
    // A frame without a declared size is legal if its output is exact.
    let mut bytes = data.to_vec();
    bytes[88..90].copy_from_slice(&[0, 0]);
    update_check(&mut bytes);
    let decoded = decoder.decode(Stream::Body, &bytes)?;
    let length = decoded.parts()[0].length;
    for wrong in [length - 1, length + 1] {
        // The outer frame and part table agree with each other. Only
        // decoding the compressed payload reveals the length mismatch.
        bytes[8..12].copy_from_slice(&wrong.to_le_bytes());
        bytes[80..84].copy_from_slice(&wrong.to_le_bytes());
        update_check(&mut bytes);
        assert!(decoder.decode(Stream::Body, &bytes).is_err());
    }
    // A short output or insufficient capacity must leave the reader usable.
    decoder.decode(Stream::Body, data)?;
    Ok(())
}

#[test]
fn independent_catalog_pins_both_streams_and_their_exact_frame_hashes() -> Result<()> {
    use catalog::*;
    let data: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../test-vectors/storage-v1/catalog.json"
    ))?;
    let binary = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let meta = binary(&data["state_meta"]["block_files"]);
    let mut store = Store::decode(&meta)?;
    assert_eq!(store.encode()?.as_slice(), meta);
    assert_eq!(store.dictionary, dictionary().hash());
    assert_eq!(store.allocate()?, 3);
    assert_eq!(Store::decode(&store.encode()?)?.next, 4);
    store.next = u64::MAX;
    assert!(store.allocate().is_err());
    for (k, v) in data["block_frames_v1"].as_object().unwrap() {
        let key = hex::decode(k).unwrap();
        let val = binary(v);
        let applied = Applied::decode(&key, &val)?;
        let (a, b) = applied.encode()?;
        assert_eq!(a.as_slice(), key);
        assert_eq!(b.as_slice(), val);
        assert!(a > Applied::seek(applied.stream, applied.last));
        assert!(a < Applied::seek(applied.stream, applied.last + 1));
        let f = applied.at;
        let info = binary(&data["block_files_v1"][f.number.to_string()]);
        let file = FileInfo::decode(&info)?;
        assert_eq!(file.encode()?.as_slice(), info);
        f.check_file(applied.stream, file, PAGE as u32)?;
        let source = if file.stream == Stream::Body {
            BODY
        } else {
            PROOF
        };
        let bytes = &source[f.offset as usize..(f.offset + f.length) as usize];
        assert_eq!(hash(bytes), f.hash);
        if let Some(seal) = file.seal {
            assert_eq!(seal.hash(), hash(source));
        } else {
            assert_eq!(f.offset + f.length, file.end);
            let layout = binary(&data["block_active_v1"][hex::encode(&key[5..])]);
            let prefix = layout.strip_prefix(f.hash.as_slice()).unwrap();
            assert!(bytes.starts_with(prefix));
            let plan = RecoveryPlan::parse(applied.stream, prefix)?;
            assert_eq!(plan.encoded_len(), bytes.len());
            let frame = Decoder::new(&dictionary())?.decode(applied.stream, bytes)?;
            assert_eq!(plan.parts(), frame.parts());
        }
        for end in 0..key.len() {
            assert!(Applied::decode(&key[..end], &val).is_err());
        }
        for end in 0..val.len() {
            assert!(Applied::decode(&key, &val[..end]).is_err());
        }
    }
    for (id, val) in data["block_by_id_v1"].as_object().unwrap() {
        let key = hex::decode(id).unwrap().try_into().unwrap();
        let entry = ById::decode(key, &binary(val))?;
        if key == [0xff; 32] {
            assert_eq!(entry, ById::Deleted);
        } else {
            let ById::Present { section, frames } = &entry else {
                panic!("expected split section");
            };
            let dict = dictionary();
            let mut decoder = Decoder::new(&dict)?;
            assert_eq!(frames.len(), 2);
            let mut request = Assembly::whole(*section, 374)?;
            for f in frames {
                let bytes = &BODY[f.offset as usize..(f.offset + f.length) as usize];
                assert_eq!(hash(bytes), f.hash);
                assert!(request.add(&decoder.decode(Stream::Body, bytes)?)?);
            }
            assert_eq!(request.finish()?.len(), 374);
        }
        assert_eq!(entry.encode()?, binary(val));
    }
    Ok(())
}

#[test]
fn bad_catalog_rows_cannot_drive_allocation_or_read_past_a_pinned_end() -> Result<()> {
    use catalog::*;
    let part = Location {
        number: 9,
        offset: 4096,
        length: 150,
        hash: [92; 32],
    };
    let file = FileInfo {
        stream: Stream::Body,
        end: 4246,
        seal: None,
    };
    part.check_file(Stream::Body, file, 4096)?;
    assert!(part.check_file(Stream::Proof, file, 4096).is_err());
    assert!(part.check_file(Stream::Body, file, 8192).is_err());
    for length in [0, 151, u32::MAX] {
        assert!(Location { length, ..part }
            .check_file(Stream::Body, file, 4096)
            .is_err());
    }
    let mut meta = file.encode()?;
    meta[1] = 1;
    assert!(FileInfo::decode(&meta).is_err());
    meta[1] = 0;
    meta[7] = 1;
    assert!(FileInfo::decode(&meta).is_err());
    let section = Section {
        id: [88; 32],
        height: 3,
        kind: 108,
        length: 25,
    };
    let entry = ById::Present {
        section,
        frames: vec![part, Location { number: 10, ..part }],
    };
    let raw = entry.encode()?;
    assert_eq!(ById::decode(section.id, &raw)?, entry);
    for end in 0..raw.len() {
        assert!(ById::decode(section.id, &raw[..end]).is_err());
    }
    for bad in [
        &[0, 0][..],
        &[2],
        &[1, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 15],
    ] {
        assert!(ById::decode(section.id, bad).is_err());
    }
    assert!(ById::Present {
        section,
        frames: vec![part, part]
    }
    .encode()
    .is_err());
    Ok(())
}

#[test]
fn decoder_needs_the_embedded_dictionary_and_validates_every_copy() -> Result<()> {
    let data = include_bytes!("../../../test-vectors/storage-v1/two-lanes.blk");
    let file = decoder_bytes(data)?;
    let dict = Dictionary::load(&file, STORE, Stream::Body, 3, dictionary().hash())?;
    Seal::new(65, hash(data))?.verify(&file)?;
    let mut decoder = Decoder::new(&dict)?;
    let start = 4096 + Frame::encoded_len(Stream::Body, &data[4096..])?;
    assert_eq!(start, 262228);
    let frame = &data[start..start + 100];
    let parsed = decoder.decode(Stream::Body, frame)?;
    assert_eq!(parsed.pieces().next().unwrap().1, &data[80..208]);
    let wrong = Dictionary::new(vec![0; 128].into_boxed_slice())?;
    assert!(Decoder::new(&wrong)?.decode(Stream::Body, frame).is_err());
    assert!(wrong.verify_copy(&file, STORE, Stream::Body, 3).is_err());
    Ok(())
}

#[test]
fn one_reference_per_section_in_a_frame() -> Result<()> {
    let dict = dictionary();
    let mut encoder = Encoder::new(&dict, Stream::Body, MAX_RAW)?;
    for _ in 0..2 {
        encoder.push([1; 32], 108, 1, b"abc", &mut |_| Ok(()))?;
    }
    assert!(encoder.flush(&mut |_| Ok(())).is_err());
    let mut duplicate = BODY[4328..4732].to_vec();
    duplicate.copy_within(32..64, 84);
    update_check(&mut duplicate);
    assert!(Decoder::new(&dict)?
        .decode(Stream::Body, &duplicate)
        .is_err());
    Ok(())
}

#[test]
fn recovery_reproduces_each_original_frame_and_requires_the_catalog_hash() -> Result<()> {
    let dict = dictionary();
    let bytes = (0..240_001).map(|n| (n % 197) as u8).collect::<Vec<_>>();
    for size in [31, 32_768, 65_537, MAX_RAW] {
        for packed in pack(&dict, size, &bytes)? {
            let prefix = packed.recovery_prefix()?;
            let plan = || RecoveryPlan::parse(Stream::Body, prefix);
            let original = plan()?;
            assert_eq!(original.parts(), packed.parts);
            assert_eq!(original.encoded_len(), packed.bytes.len());
            let p = packed.parts[0];
            let raw = bytes[p.offset as usize..][..p.length as usize].to_vec();
            assert_eq!(original.raw_size(), raw.len());
            assert!(plan()?.rebuild(&dict, raw.clone(), [0; 32]).is_err());
            assert_eq!(original.rebuild(&dict, raw, packed.hash)?, packed.bytes);
            assert!(RecoveryPlan::parse(Stream::Body, &prefix[..prefix.len() - 1]).is_err());
            assert!(RecoveryPlan::parse(Stream::Proof, prefix).is_err());
        }
    }
    Ok(())
}
