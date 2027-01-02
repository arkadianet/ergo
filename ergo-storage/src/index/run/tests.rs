use super::*;
use crate::{fs, hash, seal::Seal, PAGE};
use std::io::Write;
use tempfile::{tempdir, tempfile};

const SIMPLE: &[u8] = include_bytes!("../../../../test-vectors/storage-v1/run.idx");
const BRANCHES: &[u8] = include_bytes!("../../../../test-vectors/storage-v1/branches.idx");
const TOKENS: &[u8] = include_bytes!("../../../../test-vectors/storage-v1/tokens.idx");

fn example(bytes: &[u8], pages: u32, first: u32) -> Result<Run> {
    let mut file = tempfile()?;
    file.write_all(bytes)?;
    let d = Descriptor {
        kind: Kind::Run,
        first,
        last: first + 1,
        seal: Seal::new(pages, hash(bytes))?,
    };
    Run::open(Reader::from_file(file, d)?)
}

fn span() -> Span {
    Span {
        first: 1,
        last: 512,
        head: [3; 32],
        first_tx: 0,
        first_box: 0,
        tx_count: 550,
        box_count: 1100,
    }
}

#[test]
fn independent_examples_match_every_byte_and_every_lookup() -> Result<()> {
    for (bytes, pages, first) in [(SIMPLE, 2, 1), (BRANCHES, 6, 3), (TOKENS, 2, 1)] {
        let run = example(bytes, pages, first)?;
        let mut all = vec![];
        run.inspect(|row| {
            all.push(row);
            Ok(())
        })?;
        assert_eq!(run.records_from(&[])?.collect::<Result<Vec<_>>>()?, all);
        let mut keys = vec![vec![], vec![0xff]];
        for row in &all {
            keys.push(row.key.clone());
            keys.push(row.key.clone());
            let mut after = row.key.clone();
            after.push(0);
            keys.push(after);
        }
        keys.sort_unstable();
        let mut rows = vec![];
        run.visit_sorted(&keys, |k, v| {
            rows.push(Record {
                key: k.clone(),
                value: v.map(<[u8]>::to_vec),
            });
            Ok(())
        })?;
        let expected = keys
            .iter()
            .filter_map(|k| all.iter().find(|r| &r.key == k).cloned())
            .collect::<Vec<_>>();
        assert_eq!(rows, expected);
        keys.reverse();
        assert!(run.visit_sorted(&keys, |_, _| Ok(())).is_err());
        let n = all.len() as u64;
        for range in [0..n, 0..0, n..n, n / 3..n - n / 4, 1..n] {
            let mut expected = all[range.start as usize..range.end as usize].to_vec();
            assert_eq!(
                run.ranks(range.clone(), false)?
                    .collect::<Result<Vec<_>>>()?,
                expected
            );
            expected.reverse();
            assert_eq!(
                run.ranks(range, true)?.collect::<Result<Vec<_>>>()?,
                expected
            );
        }
        assert!(run.ranks(0..n + 1, false).is_err());
        assert!(run.ranks(n..0, true).is_err());
        let tmp = tempdir()?;
        let path = tmp.path().join("file");
        let mut writer = RunWriter::create(&path, run.header().span)?;
        for (i, r) in all.iter().enumerate() {
            writer.push(&r.key, r.value.as_deref())?;
            assert_eq!(run.get(&r.key)?.as_ref(), Some(r));
            assert_eq!(run.at(i as u64)?.as_ref(), Some(r));
            assert_eq!(run.before(&r.key)?, i as u64);
            let mut after = r.key.clone();
            after.push(0);
            assert_eq!(run.before(&after)?, i as u64 + 1);
            assert_eq!(
                run.records_from(&r.key)?.collect::<Result<Vec<_>>>()?,
                &all[i..]
            );
        }
        assert!(run.get(&[0xff])?.is_none());
        assert!(run.at(all.len() as u64)?.is_none());
        assert_eq!(writer.finish()?.seal.hash(), hash(bytes));
        assert_eq!(std::fs::read(path)?, bytes);
    }
    let large = example(BRANCHES, 6, 3)?;
    assert!(large.at(0)?.unwrap().value.is_none());
    assert_eq!(large.at(2)?.unwrap().value.unwrap().len(), 4240);
    Ok(())
}

#[test]
fn bounds_check_the_other_leaf_when_crossing_a_separator() -> Result<()> {
    let mut bytes = BRANCHES.to_vec();
    bytes[4 * PAGE + 12] ^= 1; // damaged second leaf
    let run = example(&bytes, 6, 3)?;
    assert_eq!(run.bounds(&[], &[])?, 0..0);
    assert!(run.bounds(&[], &[0xff]).is_err());
    assert!(run.between(&[], &[0xff], false).is_err());
    Ok(())
}

#[test]
fn ranked_checks_order_across_leaves_in_both_directions() -> Result<()> {
    // Make the last key on leaf 1 equal the first on leaf 4.
    // Both leaves and the branch are still individually ordered.
    let mut bytes = BRANCHES.to_vec();
    let page = &mut bytes[PAGE..2 * PAGE];
    assert_eq!(&page[2227..2230], &[32, 1, 2]);
    page[2229] = 3;
    let check = crc32fast::hash(&page[..PAGE - 4]);
    page[PAGE - 4..].copy_from_slice(&check.to_le_bytes());
    let run = example(&bytes, 6, 3)?;
    for desc in [false, true] {
        let mut rows = run.ranks(2..4, desc)?;
        rows.next().unwrap()?;
        assert!(rows.next().unwrap().is_err());
        assert!(rows.next().is_none());
    }
    Ok(())
}

#[test]
fn empty_present_and_removed_are_distinct() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("empty");
    let empty = RunWriter::create(&path, span())?.finish()?;
    let run = Run::open(Reader::from_file(std::fs::File::open(path)?, empty)?)?;
    run.inspect(|_| unreachable!())?;
    assert_eq!(run.before(&[1])?, 0);
    assert_eq!(run.bounds(&[], &[0xff])?, 0..0);
    assert!(run.between(&[], &[0xff], true)?.is_empty());
    run.visit_sorted(&[[1]], |_, _| unreachable!())?;
    assert!(run.at(0)?.is_none());
    assert!(run.get(&[1])?.is_none());
    assert!(run.point_reader().get(&[1])?.is_none());
    assert!(run.records_from(&[])?.next().is_none());
    let path = dir.path().join("test");
    let mut w = RunWriter::create(&path, span())?;
    assert!(w.push(&[], None).is_err());
    assert!(w.push(&[0; MAX_KEY + 1], None).is_err());
    w.push(&[1], Some(&[]))?;
    assert!(w.push(&[1], None).is_err());
    w.push(&[1, 0], None)?;
    let d = w.finish()?;
    let run = Run::open(Reader::from_file(std::fs::File::open(path)?, d)?)?;
    assert_eq!(run.get(&[1])?.unwrap().value, Some(vec![]));
    assert!(run.get(&[1, 0])?.unwrap().value.is_none());
    assert!(run.get(&[1, 1])?.is_none());
    Ok(())
}

#[test]
fn multilevel_ranks_and_boundaries_match_an_ordered_map() -> Result<()> {
    use std::collections::BTreeMap;
    let dir = tempdir()?;
    let path = dir.path().join("large");
    let mut w = RunWriter::create(&path, span())?;
    let mut map = BTreeMap::new();
    for i in 0u64..6000 {
        let mut key = vec![0x26; 65];
        key[57..].copy_from_slice(&(2 * i).to_be_bytes());
        let value = match i % 151 {
            0 => None,
            1 => Some(vec![]),
            2 => Some(vec![1; INLINE]),
            3 => Some(vec![2; INLINE + 1]),
            4 => Some(vec![3; PAYLOAD]),
            5 => Some(vec![4; PAYLOAD + 1]),
            _ => Some(vec![i as u8; 96]),
        };
        w.push(&key, value.as_deref())?;
        map.insert(key, value);
    }
    let desc = w.finish()?;
    let run = Run::open(Reader::from_file(std::fs::File::open(path)?, desc)?)?;
    let mut expected = map.iter();
    run.inspect(|r| {
        assert_eq!(expected.next(), Some((&r.key, &r.value)));
        Ok(())
    })?;
    assert!(expected.next().is_none());
    assert_eq!(run.records_from(&[])?.count(), map.len());
    assert_eq!(run.bounds(&[], &[0xff])?, 0..map.len() as u64);
    let keys = map.keys().collect::<Vec<_>>();
    let mut expected = map.iter();
    run.visit_sorted(&keys, |key, value| {
        let (k, v) = expected.next().unwrap();
        assert_eq!((*key, value), (k, v.as_deref()));
        Ok(())
    })?;
    assert!(expected.next().is_none());
    assert_eq!(run.bounds(&[], &[])?, 0..0);
    assert_eq!(run.bounds(&[0xfe], &[0xff])?, 6000..6000);
    assert!(run.bounds(&[2], &[1]).is_err());
    assert!(run.between(&[2], &[1], false).is_err());
    // Match rank iteration across a missing key, removals, inline
    // values, overflow pages and multiple leaves, in both directions.
    for desc in [true, false] {
        for (a, b) in [(1, 1), (0, 2), (3, 6), (150, 156), (155, 5766)] {
            let mut rows = run.between(keys[a], keys[b], desc)?;
            assert_eq!(rows.is_empty(), a == b);
            assert_eq!(
                rows.by_ref().collect::<Result<Vec<_>>>()?,
                run.ranks(a as u64..b as u64, desc)?
                    .collect::<Result<Vec<_>>>()?
            );
            assert!(rows.is_empty());
        }
    }
    // Touch every separator, including the first key of a right subtree.
    let mut previous = &[][..];
    for (rank, key) in map.keys().enumerate() {
        let rank = rank as u64;
        assert_eq!(run.bounds(previous, key)?, rank.saturating_sub(1)..rank);
        assert_eq!(run.bounds(key, key)?, rank..rank);
        previous = key;
    }
    for desc in [false, true] {
        let mut expected: Vec<_> = map.iter().skip(155).take(5611).collect();
        if desc {
            expected.reverse();
        }
        let got = run.ranks(155..5766, desc)?.collect::<Result<Vec<_>>>()?;
        assert_eq!(got.len(), expected.len());
        for (row, (k, v)) in got.iter().zip(expected) {
            assert_eq!((&row.key, &row.value), (k, v));
        }
    }
    for (rank, (k, v)) in map.iter().enumerate().step_by(17) {
        assert_eq!(run.before(k)?, rank as u64);
        assert_eq!(run.get(k)?.unwrap().value, *v);
        assert_eq!(run.at(rank as u64)?.unwrap().key, *k);
        let mut after = k.clone();
        *after.last_mut().unwrap() += 1;
        assert_eq!(run.before(&after)?, rank as u64 + 1);
        assert_eq!(run.bounds(k, &after)?, rank as u64..rank as u64 + 1);
        let mut one = run.between(k, &after, rank % 2 == 0)?;
        let row = one.next().unwrap()?;
        assert_eq!((&row.key, &row.value), (k, v));
        assert!(one.next().is_none());
        assert!(run.get(&after)?.is_none());
        let wanted = map
            .range(after.clone()..)
            .take(71)
            .map(|(k, v)| Record {
                key: k.clone(),
                value: v.clone(),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            run.records_from(&after)?
                .take(71)
                .collect::<Result<Vec<_>>>()?,
            wanted
        );
    }
    Ok(())
}

#[test]
fn point_reads_match_ordinary_lookups_across_root_boundaries() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("point-reader");
    let mut writer = RunWriter::create(&path, span())?;
    // A multilevel tree with both live and deleted records, holes,
    // overflow values and more root children than the hint budget.
    let key = |i: u32| {
        let mut k = [0x55; MAX_KEY];
        k[..4].copy_from_slice(&(2 * i).to_be_bytes());
        k
    };
    for i in 1..=1300 {
        let value = vec![
            i as u8;
            match i % 19 {
                0 => 0,
                1 => INLINE + 1,
                _ => 2200,
            }
        ];
        writer.push(&key(i), (i % 11 != 0).then_some(value.as_slice()))?;
    }
    let d = writer.finish()?;
    let run = Run::open(Reader::from_file(std::fs::File::open(&path)?, d)?)?;
    let mut batch = run.point_reader();
    for i in (0..=1301).map(|i| i * 173 % 1302) {
        let k = key(i);
        let mut gap = k;
        gap[3] |= 1;
        for query in [k.as_slice(), &k[..3], &gap, &k, &[], &[0xff; MAX_KEY]] {
            assert_eq!(batch.get(query)?, run.get(query)?);
        }
    }
    Ok(())
}

#[test]
fn point_reads_recheck_leaves_and_do_not_cross_batches() -> Result<()> {
    let mut f = tempfile()?;
    f.write_all(BRANCHES)?;
    let d = Descriptor {
        kind: Kind::Run,
        first: 3,
        last: 4,
        seal: Seal::new(6, hash(BRANCHES))?,
    };
    let run = Run::open(Reader::from_file(f.try_clone()?, d)?)?;
    let key = run.at(0)?.unwrap().key;
    let mut first = run.point_reader();
    assert_eq!(first.get(&key)?, run.get(&key)?);
    use std::io::{Seek, SeekFrom};
    let mut set_damage = |page: u32, damaged: bool| -> Result<()> {
        let at = page as usize * PAGE + 12;
        f.seek(SeekFrom::Start(at as u64))?;
        f.write_all(&[BRANCHES[at] ^ u8::from(damaged)])
    };
    set_damage(run.header().root, true)?;
    assert!(run.point_reader().get(&key).is_err());
    set_damage(run.header().root, false)?;
    assert_eq!(run.point_reader().get(&key)?, run.get(&key)?);
    // Even with a valid saved route, an unreadable leaf must fail.
    set_damage(1, true)?;
    assert!(first.get(&key).is_err());
    Ok(())
}

#[test]
fn a_match_does_not_hide_a_bad_suffix_in_the_same_leaf() -> Result<()> {
    let first = example(SIMPLE, 2, 1)?.at(0)?.unwrap();
    let mut bytes = SIMPLE.to_vec();
    // This example starts with a ten-byte key and an empty value. Give
    // the second key a prefix longer than the entire first key.
    let second = PAGE + 12 + 2 + 2 + first.key.len() + 1;
    assert_eq!(bytes[second], 1);
    bytes[second] = (first.key.len() + 1) as u8;
    let end = 2 * PAGE - 4;
    let crc = crc32fast::hash(&bytes[PAGE..end]);
    bytes[end..end + 4].copy_from_slice(&crc.to_le_bytes());
    let run = example(&bytes, 2, 1)?;
    assert!(run.get(&first.key).is_err());
    assert!(run.visit_sorted(&[first.key], |_, _| Ok(())).is_err());
    assert!(run.at(0).is_err());
    assert!(run.before(&[]).is_err());
    assert!(run.bounds(&[], &[]).is_err());
    assert!(run.between(&[], &[0xff], true).is_err());
    Ok(())
}

#[test]
fn invalid_tree_structure_is_rejected_even_with_fresh_checksums() -> Result<()> {
    // These offsets cover a removed key, shared prefix, overflow chain,
    // child references, subtree counts, and root separator.
    let dir = tempdir()?;
    for (i, (page, at)) in [
        (0, 76),
        (0, 80),
        (1, 0),
        (1, 2),
        (1, 3),
        (1, 4),
        (2, 0),
        (3, 0),
        (4, 0),
        (5, 0),
        (5, 3),
        (5, 36),
        (5, 40),
        (5, 82),
        (5, 86),
    ]
    .into_iter()
    .enumerate()
    {
        let mut bytes = BRANCHES[..6 * PAGE].to_vec();
        let start = page * PAGE;
        if page == 2 || page == 3 {
            bytes[start + 8] = LEAF;
        } else {
            bytes[start + 12 + at] ^= 1;
        }
        let check = crc32fast::hash(&bytes[start..start + PAGE - 4]);
        bytes[start + PAGE - 4..start + PAGE].copy_from_slice(&check.to_le_bytes());
        let path = dir.path().join(i.to_string());
        let file = fs::create_new(&path)?;
        fs::write_all_at(&file, &path, &bytes, 0)?;
        let seal = Seal::append(&file, &path, 6)?;
        let d = Descriptor {
            kind: Kind::Run,
            first: 3,
            last: 4,
            seal,
        };
        let check = Reader::from_file(file, d)
            .and_then(Run::open)
            .and_then(|r| r.inspect(|_| Ok(())));
        assert!(check.is_err(), "page {page} offset {at}");
    }
    Ok(())
}

#[test]
fn lengths_outside_the_one_byte_key_limit_are_rejected() -> Result<()> {
    // Prefix, suffix and branch separator respectively. Keep the checksum
    // valid so the key parser sees the damaged lengths.
    for (page, offset) in [(1, 2), (1, 3), (5, 2)] {
        for bad in [(MAX_KEY + 1) as u8, 0x80, 0xff] {
            let mut bytes = BRANCHES.to_vec();
            let start = page * PAGE;
            bytes[start + 12 + offset] = bad;
            let end = start + PAGE - 4;
            let crc = crc32fast::hash(&bytes[start..end]);
            bytes[end..end + 4].copy_from_slice(&crc.to_le_bytes());
            let run = example(&bytes, 6, 3)?;
            assert!(run.get(&[]).is_err());
            assert!(run.at(0).is_err());
        }
    }
    Ok(())
}
