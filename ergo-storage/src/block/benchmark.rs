//! Opt-in mainnet measurements. See docs/storage-format-compression.md.
//! Run extraction, each write/read trial and the archive replay in separate
//! processes so the corpus and the trainer don't count towards writer RSS.

use super::*;
use crate::{fs::read_exact_at, seal::Seal, PAGE};
use catalog::{FileInfo, Location};
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use std::collections::BTreeMap;
use std::env::var;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

const STARTS: &[u32] = &[
    100_000, 300_000, 500_000, 650_000, 750_000, 805_000, 900_000, 1_060_000, 1_320_000, 1_510_000,
    1_700_000, 1_800_000, 1_900_000, 1_943_000,
];
const COUNT: u32 = 2048;
const TRAIN: u32 = 256;

fn scratch() -> PathBuf {
    std::env::var_os("ERGO_BLOCK_BENCH")
        .expect("set ERGO_BLOCK_BENCH")
        .into()
}

fn stream() -> Stream {
    if var("PROOFS").is_ok() {
        Stream::Proof
    } else {
        Stream::Body
    }
}

fn starts(stream: Stream) -> &'static [u32] {
    match stream {
        Stream::Body => STARTS,
        Stream::Proof => &STARTS[11..],
    }
}

fn kinds(stream: Stream) -> &'static [u8] {
    match stream {
        Stream::Body => &[102, 108],
        Stream::Proof => &[104],
    }
}

fn dictionary() -> Result<Dictionary> {
    let path = var("DICT").unwrap_or_else(|_| "../ergo-state/src/block_files/mainnet.dict".into());
    let bytes = fs::read(path)?;
    let mut dict = Dictionary::new(bytes.clone().into())?;
    // The prepared dictionary determines the level, not the context.
    if let Ok(level) = var("LEVEL") {
        dict.compress = zstd::dict::EncoderDictionary::try_copy(&bytes, level.parse().unwrap())?;
    }
    Ok(dict)
}

// Read physical frames only. The highest numbered file in each stream may
// still be active. No catalog, writer lock or recovery on the source.
fn visit(stream: Stream, mut f: impl FnMut(&Frame, usize) -> Result<()>) -> Result<()> {
    let root = PathBuf::from(std::env::var_os("ERGO_BLOCK_SOURCE").expect("set ERGO_BLOCK_SOURCE"));
    let mut numbers = Vec::new();
    for entry in fs::read_dir(&root)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if let Some(n) = name
            .get(2..18)
            .and_then(|s| u64::from_str_radix(s, 16).ok())
        {
            if name == stream.name(n) {
                numbers.push(n);
            }
        }
    }
    numbers.sort_unstable();
    numbers.pop();
    assert!(!numbers.is_empty());
    for n in numbers {
        let file = File::open(root.join(stream.name(n)))?;
        let size = file.metadata()?.len();
        // Invert the seal length. Rounding up the final parity lane adds
        // less than one data page, so integer division recovers N exactly.
        let pages = size * 64 / ((PAGE as u64 + 4) * 64 + PAGE as u64);
        assert!(pages <= u64::from(MAX_FILE_DATA) / PAGE as u64);
        Seal::new(pages as u32, [0; 32])?.check_len(&file)?;
        let mut data = vec![0; pages as usize * PAGE];
        read_exact_at(&file, &mut data, 0)?;
        let store = data[56..72].try_into().unwrap();
        let hash = data[24..56].try_into().unwrap();
        let dict = Dictionary::load(&file, store, stream, n, hash)?;
        let mut decoder = Decoder::new(&dict)?;
        let mut pos = dict.first_frame() as usize;
        while pos < data.len() {
            if data[pos] == 0 {
                assert_ne!(pos % PAGE, 0);
                pos = pos.next_multiple_of(PAGE);
                continue;
            }
            let len = Frame::encoded_len(stream, &data[pos..])?;
            f(&decoder.decode(stream, &data[pos..pos + len])?, len)?;
            pos += len;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires a local mainnet block directory and empty scratch directory"]
fn extract() -> Result<()> {
    let stream = stream();
    let training = if stream == Stream::Body { TRAIN } else { 0 };
    let mut sections = BTreeMap::new();
    visit(stream, |frame, _| {
        for (part, bytes) in frame.pieces() {
            let s = part.section;
            if starts(stream).iter().any(|&h| {
                (h..h + COUNT).contains(&s.height)
                    || (h - 10_000..h - 10_000 + training).contains(&s.height)
            }) {
                let (section, data) = sections
                    .entry((s.height, s.kind))
                    .or_insert_with(|| (s, Vec::new()));
                assert_eq!(*section, s);
                assert_eq!(data.len(), part.offset as usize);
                data.extend_from_slice(bytes);
            }
        }
        Ok(())
    })?;
    let mut out = BufWriter::new(File::create_new(scratch().join(format!("{stream:?}")))?);
    let mut train = Vec::new();
    for &start in starts(stream) {
        for h in (start - 10_000..start - 10_000 + training).chain(start..start + COUNT) {
            for &k in kinds(stream) {
                let (s, bytes) = &sections[&(h, k)];
                assert_eq!(s.length as usize, bytes.len());
                if h < start {
                    train.extend_from_slice(bytes);
                } else {
                    out.write_all(&s.id)?;
                    out.write_all(&[k])?;
                    out.write_all(&h.to_le_bytes())?;
                    out.write_all(&s.length.to_le_bytes())?;
                    out.write_all(bytes)?;
                }
            }
        }
    }
    if stream == Stream::Body {
        assert_eq!(
            hex::encode(crate::hash(&train)),
            "d9bdcfb8b440f5c26586c5b5150d0528f051445d55da19e4315cb06057ac184e"
        );
        File::create_new(scratch().join("Body.train"))?.write_all(&train)?;
    }
    out.flush()
}

// Isolate the dictionary effect over the entire archive with the original
// frame boundaries and literal fallback. Only the stored payload changes.
#[test]
#[ignore = "requires a local mainnet block directory"]
fn replay() -> Result<()> {
    let dict = dictionary()?;
    let mut encoder = zstd::bulk::Compressor::with_prepared_dictionary(&dict.compress)?;
    let mut decoder = zstd::bulk::Decompressor::with_prepared_dictionary(&dict.decompress)?;
    decoder.window_log_max(20)?;
    let mut plain = Vec::new();
    let (mut frames, mut before, mut after) = (0, 0u64, 0u64);
    visit(stream(), |frame, len| {
        plain.clear();
        for (_, bytes) in frame.pieces() {
            plain.extend_from_slice(bytes);
        }
        let packed = encoder.compress(&plain)?;
        if packed.len() < plain.len() {
            assert_eq!(decoder.decompress(&packed, plain.len())?, plain);
        }
        frames += 1;
        before += len as u64;
        after += (HEADER + 52 * frame.parts().len() + packed.len().min(plain.len())) as u64;
        Ok(())
    })?;
    println!("frames={frames} before={before} after={after}");
    Ok(())
}

// Compare packing policies over a contiguous history. The converted archive
// also contains recent and side sections outside the ordered height walk.
#[test]
#[ignore = "requires the ordered mainnet archive through height 1,947,408"]
fn repack() -> Result<()> {
    const LAST: u32 = 1_947_408;
    let dict = dictionary()?;
    let adaptive = var("ADAPTIVE").is_ok();
    let target = if adaptive {
        BODY_TARGET
    } else {
        var("KIB").map_or(BODY_TARGET, |s| s.parse::<usize>().unwrap() * 1024)
    };
    let new_batch = || Encoder::new(&dict, Stream::Body, target);
    let mut encoder = new_batch()?;
    let mut frames = 0;
    let mut size = 0u64;
    let mut emit = |frame: Packed| {
        frames += 1;
        size += frame.bytes.len() as u64;
        Ok(())
    };
    let mut large = 0;
    let mut data = Vec::new();
    let mut expected = (1, 102);
    let mut current = None;
    visit(Stream::Body, |frame, _| {
        for (part, bytes) in frame.pieces() {
            let s = part.section;
            if s.height > LAST || expected.0 > LAST {
                continue;
            }
            assert_eq!((s.height, s.kind), expected);
            assert_eq!(current.get_or_insert(s), &s);
            assert_eq!(part.offset as usize, data.len());
            data.extend_from_slice(bytes);
            if data.len() != s.length as usize {
                continue;
            }
            if s.kind == 102 {
                if data.len() > BODY_TARGET {
                    large += 1;
                }
                if adaptive {
                    encoder.begin_batched_body(data.len(), &mut emit)?;
                }
                expected.1 = 108;
            } else {
                expected = (s.height + 1, 102);
            }
            encoder.push(s.id, s.kind, s.height, &data, &mut emit)?;
            if s.kind == 108 && (s.height.is_multiple_of(16) || s.height == LAST) {
                encoder.flush(&mut emit)?;
                encoder = new_batch()?;
            }
            data.clear();
            current = None;
        }
        Ok(())
    })?;
    assert_eq!(expected, (LAST + 1, 102));
    println!("heights={LAST} large={large} frames={frames} frame_bytes={size}");
    Ok(())
}

fn counter(path: &str, key: &str) -> u64 {
    let stats = fs::read_to_string(path).unwrap();
    let value = stats
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap();
    value.split_whitespace().next().unwrap().parse().unwrap()
}

#[derive(Default)]
struct Archive {
    files: Vec<(Arc<BlockFile>, FileInfo)>,
    frames: Vec<(u32, u32, Location)>,
}

impl Archive {
    fn seal(&mut self, file: ActiveFile) -> Result<()> {
        self.files.push((file.reader(), file.seal()?));
        Ok(())
    }

    // Coalesce the transaction and extension requests at one height.
    fn read(&self, dict: &Dictionary, stream: Stream, height: u32, slice: bool) -> Result<()> {
        let mut decoder = Decoder::new(dict)?;
        let mut sections = BTreeMap::new();
        let i = self.frames.partition_point(|&(_, last, _)| last < height);
        for &(first, _, at) in &self.frames[i..] {
            if first > height {
                break;
            }
            let (file, info) = &self.files[at.number as usize - 1];
            let wanted = |p: &Part| {
                let mid = p.section.length / 2;
                p.section.height == height
                    && (!slice
                        || p.section.kind == 102
                            && p.offset < mid + 128
                            && p.offset + p.length > mid)
            };
            if let ReadFrame::Decoded(frame) =
                file.read_if(*info, at, &mut decoder, |parts| parts.iter().any(wanted))?
            {
                for (slot, part) in frame.parts().iter().enumerate().filter(|(_, p)| wanted(p)) {
                    let s = part.section;
                    let mid = s.length / 2;
                    let range = if slice {
                        mid..(mid + 128).min(s.length)
                    } else {
                        0..s.length
                    };
                    sections
                        .entry(s.kind)
                        .or_insert_with(|| Assembly::new(s, range, 64 << 20).unwrap())
                        .add_at(&frame, slot)?;
                }
            }
        }
        assert_eq!(sections.len(), if slice { 1 } else { kinds(stream).len() });
        for s in sections.into_values() {
            std::hint::black_box(s.finish()?);
        }
        Ok(())
    }

    fn latency(
        &self,
        dict: &Dictionary,
        stream: Stream,
        heights: &[u32],
        name: &str,
    ) -> Result<()> {
        if heights.is_empty() {
            return Ok(());
        }
        let mut heights = heights.to_vec();
        heights.shuffle(&mut StdRng::seed_from_u64(41));
        let slice = name != "full";
        let queries = heights
            .iter()
            .cycle()
            .take(if name == "large_slice" { 2048 } else { 8192 });
        for &h in queries.clone() {
            self.read(dict, stream, h, slice)?;
        }
        let io = || counter("/proc/thread-self/io", "read_bytes:");
        let before = io();
        let mut times = Vec::new();
        for &h in queries {
            let t = Instant::now();
            self.read(dict, stream, h, slice)?;
            times.push(t.elapsed().as_nanos());
        }
        let physical = io() - before;
        times.sort_unstable();
        println!(
            "{name} p50_ns={} p95_ns={} physical={physical}",
            times[times.len() / 2],
            times[times.len() * 95 / 100]
        );
        Ok(())
    }
}

#[test]
#[ignore = "requires extracted samples, one configuration per process"]
fn measure() -> Result<()> {
    let stream = stream();
    let batch = var("BATCH").map_or(16, |s| s.parse::<u32>().unwrap());
    let adaptive = stream == Stream::Body && var("ADAPTIVE").is_ok();
    let default = if adaptive {
        LARGE_TX_TARGET
    } else {
        stream.target()
    };
    let target = var("KIB").map_or(default, |s| s.parse::<usize>().unwrap() * 1024);
    let dict = dictionary()?;
    let mut source = BufReader::new(File::open(scratch().join(format!("{stream:?}")))?);
    let temp = tempfile::tempdir_in(scratch())?;
    let create = |n| ActiveFile::create(temp.path(), [1; 16], n, stream, &dict);
    let mut archive = Archive::default();
    let mut heights = vec![];
    let mut large = vec![];
    let mut data = vec![];
    let mut raw = 0usize;
    let mut active = create(1)?;
    let cpu = || counter("/proc/thread-self/schedstat", "");
    let t = cpu();
    for &start in starts(stream) {
        let mut emit = |p: Packed| {
            let at = match active.append(&p)? {
                Some(at) => at,
                None => {
                    let next = create(archive.files.len() as u64 + 2)?;
                    archive.seal(std::mem::replace(&mut active, next))?;
                    active.append(&p)?.unwrap()
                }
            };
            archive.frames.push((p.first, p.last, at));
            Ok(())
        };
        for lower in (start..start + COUNT).step_by(batch as usize) {
            let end = (lower + batch).min(start + COUNT);
            let initial = if adaptive { BODY_TARGET } else { target };
            let mut encoder = Encoder::new(&dict, stream, initial)?;
            for h in lower..end {
                heights.push(h);
                for &kind in kinds(stream) {
                    let mut entry = [0; 41];
                    source.read_exact(&mut entry)?;
                    let id = entry[..32].try_into().unwrap();
                    assert_eq!(kind, entry[32]);
                    assert_eq!(h, u32::from_le_bytes(entry[33..37].try_into().unwrap()));
                    let n = u32::from_le_bytes(entry[37..].try_into().unwrap()) as usize;
                    assert!(n <= 64 << 20);
                    data.resize(n, 0);
                    source.read_exact(&mut data)?;
                    raw += n;
                    if kind == 102 && n > BODY_TARGET {
                        large.push(h);
                    }
                    if adaptive && kind == 102 && end - lower > 1 {
                        encoder.begin_body_with_cap(n, target, &mut emit)?;
                    }
                    encoder.push(id, kind, h, &data, &mut emit)?;
                    if stream == Stream::Proof {
                        encoder.flush(&mut emit)?;
                    }
                }
            }
            encoder.flush(&mut emit)?;
        }
    }
    archive.seal(active)?;
    let elapsed = cpu() - t;
    let rss = counter("/proc/self/status", "VmHWM:");
    let disk: u64 = archive
        .files
        .iter()
        .map(|(f, _)| fs::metadata(f.path()).unwrap().len())
        .sum();
    println!(
        "write {stream:?} batch={batch} adaptive={adaptive} kib={} raw={raw} disk={disk} cpu_ms={} rss_kib={rss}",
        target / 1024,
        elapsed / 1_000_000
    );
    if stream == Stream::Body {
        archive.latency(&dict, stream, &heights, "slice")?;
    }
    archive.latency(&dict, stream, &heights, "full")?;
    archive.latency(&dict, stream, &large, "large_slice")
}
