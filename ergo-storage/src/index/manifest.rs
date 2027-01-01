//! The external root of trust for a generation. The checksum covers the
//! exact ordered descriptors, counters and applied header ID.

use super::{Descriptor, Header, Kind, GROUP};
use crate::{hash, invalid, seal::Seal, wire::Cursor};
use std::io::Result;

pub const MAX_MANIFEST: usize = 64 * 1024 * 1024;
const FIXED: usize = 108;
const ENTRY: usize = 48;
const MAGIC: &[u8; 8] = b"ERGOIDX1";

#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub struct Anchor {
    pub height: u32,
    pub head: [u8; 32],
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Manifest {
    pub generation: u64,
    pub anchor: Anchor,
    pub next_tx: u64,
    pub next_box: u64,
    pub files: Vec<Descriptor>,
}

impl Manifest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_for(GROUP)
    }

    fn encode_for(&self, group: u32) -> Result<Vec<u8>> {
        self.validate_for(group)?;
        let mut v = Vec::with_capacity(FIXED + self.files.len() * ENTRY);
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&[1, 0, 0, 0]);
        v.extend_from_slice(&self.generation.to_le_bytes());
        v.extend_from_slice(&self.anchor.height.to_le_bytes());
        v.extend_from_slice(&self.anchor.head);
        v.extend_from_slice(&self.next_tx.to_le_bytes());
        v.extend_from_slice(&self.next_box.to_le_bytes());
        v.extend_from_slice(&(self.files.len() as u32).to_le_bytes());
        for d in &self.files {
            v.extend_from_slice(&[d.kind as u8, 0, 0, 0]);
            v.extend_from_slice(&d.first.to_le_bytes());
            v.extend_from_slice(&d.last.to_le_bytes());
            v.extend_from_slice(&d.seal.pages().to_le_bytes());
            v.extend_from_slice(&d.seal.hash());
        }
        v.extend_from_slice(&hash(&v));
        Ok(v)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::decode_for(bytes, GROUP)
    }

    fn decode_for(bytes: &[u8], group: u32) -> Result<Self> {
        if !(FIXED..=MAX_MANIFEST).contains(&bytes.len()) {
            return Err(invalid("invalid index manifest length"));
        }
        let (data, digest) = bytes.split_at(bytes.len() - 32);
        let mut c = Cursor::new(data);
        c.expect(MAGIC)?;
        c.expect(&[1, 0, 0, 0])?;
        let generation = c.u64()?;
        let anchor = Anchor {
            height: c.u32()?,
            head: c.array()?,
        };
        let next_tx = c.u64()?;
        let next_box = c.u64()?;
        let n = c.u32()? as usize;
        if n.checked_mul(ENTRY) != Some(c.left()) || hash(data) != digest {
            return Err(invalid("invalid index manifest count or digest"));
        }
        let mut files = Vec::new();
        files.try_reserve_exact(n).map_err(std::io::Error::other)?;
        for _ in 0..n {
            let kind = Kind::try_from(c.u8()?)?;
            c.expect(&[0; 3])?;
            files.push(Descriptor {
                kind,
                first: c.u32()?,
                last: c.u32()?,
                seal: Seal::new(c.u32()?, c.array()?)?,
            });
        }
        c.end()?;
        let m = Self {
            generation,
            anchor,
            next_tx,
            next_box,
            files,
        };
        m.validate_for(group)?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_for(GROUP)
    }

    fn validate_for(&self, group: u32) -> Result<()> {
        if self.generation == 0 || self.files.len() > (MAX_MANIFEST - FIXED) / ENTRY {
            return Err(invalid("invalid index generation or descriptor count"));
        }
        if self.anchor.height == 0
            && (self.anchor.head != [0; 32] || self.next_tx != 0 || self.next_box != 0)
        {
            return Err(invalid("nonempty counters for empty index"));
        }
        let mut files = self.files.iter().peekable();
        for kind in [Kind::Directory, Kind::Run] {
            let mut last = 0u32;
            while let Some(d) = files.next_if(|f| f.kind == kind) {
                d.check(group)?;
                if last.checked_add(1) != Some(d.first) {
                    return Err(invalid("gap, overlap or unordered index files"));
                }
                last = d.last;
            }
            if last != self.anchor.height {
                return Err(invalid("index files do not cover the sealed height"));
            }
        }
        if files.next().is_some() {
            return Err(invalid("index file kinds out of order"));
        }
        Ok(())
    }

    /// Check eligibility against the durable applied view. An unapplied
    /// best header or a light commit cannot move this boundary.
    pub fn check_anchor(
        &self,
        durable: Anchor,
        keep: u32,
        mut applied: impl FnMut(u32) -> Result<Option<[u8; 32]>>,
    ) -> Result<()> {
        if self.anchor.height == 0 {
            return Ok(());
        }
        if self.anchor.height > durable.height.saturating_sub(keep)
            || applied(durable.height)? != Some(durable.head)
            || applied(self.anchor.height)? != Some(self.anchor.head)
        {
            return Err(invalid(
                "index would exceed the durable applied chain or its rollback limit",
            ));
        }
        Ok(())
    }

    pub fn directories(&self) -> &[Descriptor] {
        &self.files[..self.files.partition_point(|d| d.kind == Kind::Directory)]
    }

    pub fn runs(&self) -> &[Descriptor] {
        &self.files[self.directories().len()..]
    }

    /// Validate numbering across the two file families using constant
    /// memory. Each descriptor is opened once, in increasing height order.
    pub fn check_headers(&self, mut open: impl FnMut(Descriptor) -> Result<Header>) -> Result<()> {
        self.validate()?;
        let mut dirs = self.directories().iter();
        let (mut next_tx, mut next_box) = (0, 0);
        for run in self.runs() {
            let r = open(*run)?;
            if r.kind != Kind::Run
                || r.span.first != run.first
                || r.span.last != run.last
                || r.span.first_tx != next_tx
                || r.span.first_box != next_box
            {
                return Err(invalid("run number or height discontinuity"));
            }
            for d in dirs.by_ref() {
                let h = open(*d)?;
                if h.kind != Kind::Directory
                    || h.span.first != d.first
                    || h.span.last != d.last
                    || h.span.first_tx != next_tx
                    || h.span.first_box != next_box
                {
                    return Err(invalid("directory number or height discontinuity"));
                }
                next_tx = h.span.next_tx()?;
                next_box = h.span.next_box()?;
                if d.last == run.last {
                    if r.span.next_tx()? != next_tx
                        || r.span.next_box()? != next_box
                        || r.span.head != h.span.head
                    {
                        return Err(invalid("run and directory counters or headers differ"));
                    }
                    break;
                }
            }
            if run.last == self.anchor.height && r.span.head != self.anchor.head {
                return Err(invalid("file header does not match manifest anchor"));
            }
        }
        if dirs.next().is_some() || next_tx != self.next_tx || next_box != self.next_box {
            return Err(invalid("manifest number discontinuity"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_height_example_is_exact_and_is_not_a_production_seal() -> Result<()> {
        let b = include_bytes!("../../../test-vectors/storage-v1/manifest.bin");
        let m = Manifest::decode_for(b, 2)?;
        assert_eq!(m.encode_for(2)?, b);
        assert!(Manifest::decode(b).is_err());
        for i in 0..b.len() {
            let mut damaged = *b;
            damaged[i] ^= 1;
            assert!(Manifest::decode_for(&damaged, 2).is_err());
            assert!(Manifest::decode_for(&b[..i], 2).is_err());
        }
        for at in [8, 10, 12, 20, 72, 76, 78, 80, 84, 88, 124, 128, 132, 136] {
            let mut bad = *b;
            bad[at..at + 4].fill(255);
            if at == 12 || at == 88 || at == 136 {
                bad[at..at + 4].fill(0);
            }
            let n = bad.len() - 32;
            let digest = hash(&bad[..n]);
            bad[n..].copy_from_slice(&digest);
            assert!(Manifest::decode_for(&bad, 2).is_err(), "at {at}");
        }
        Ok(())
    }

    #[test]
    fn coverage_counts_and_both_applied_ids_are_required() -> Result<()> {
        let anchor = Anchor {
            height: 1024,
            head: [2; 32],
        };
        let f = |kind, first, last| Descriptor {
            kind,
            first,
            last,
            seal: Seal::new(3, [3; 32]).unwrap(),
        };
        let m = Manifest {
            generation: 3,
            anchor,
            next_tx: 80,
            next_box: 160,
            files: vec![
                f(Kind::Directory, 1, 512),
                f(Kind::Directory, 513, 1024),
                f(Kind::Run, 1, 1024),
            ],
        };
        assert_eq!(Manifest::decode(&m.encode()?)?, m);
        let header = |d: Descriptor| {
            let first_tx = u64::from(d.first - 1) / 512 * 40;
            let tx_count = u64::from(d.last - d.first + 1) / 512 * 40;
            let span = super::super::Span {
                first: d.first,
                last: d.last,
                head: [(d.last / 512) as u8; 32],
                first_tx,
                tx_count,
                first_box: first_tx * 2,
                box_count: tx_count * 2,
            };
            Header {
                kind: d.kind,
                span,
                root: 0,
                records: 0,
            }
        };
        m.check_headers(|d| Ok(header(d)))?;
        for i in 0..3 {
            let mut bad = m.clone();
            bad.files.remove(i);
            assert!(bad.validate().is_err());
            assert!(m
                .check_headers(|d| {
                    let mut h = header(d);
                    if d == m.files[i] {
                        h.span.first_box += 1;
                    }
                    Ok(h)
                })
                .is_err());
        }
        let durable = Anchor {
            height: 1224,
            head: [7; 32],
        };
        let applied = |n| Ok(Some(if n == 1224 { durable.head } else { anchor.head }));
        m.check_anchor(durable, 200, applied)?;
        assert!(m.check_anchor(durable, 201, applied).is_err());
        assert!(m
            .check_anchor(
                Anchor {
                    head: [9; 32],
                    ..durable
                },
                200,
                applied
            )
            .is_err());
        assert!(m
            .check_anchor(durable, 200, |_| Ok(Some(durable.head)))
            .is_err());
        Ok(())
    }
}
