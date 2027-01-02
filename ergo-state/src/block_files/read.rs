use super::*;
use crate::store::SECTION_HEIGHT_INDEX;
use ergo_storage::block::{Assembly, Decoder, Part, ReadFrame};
use std::ops::Range;

#[derive(Debug, PartialEq)]
pub(crate) enum Lookup {
    /// The caller may consult the legacy rows.
    Legacy,
    /// A tombstone deliberately masks every other source.
    Deleted,
    Stored(Section, Vec<u8>),
}

#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub id: Id,
    /// A block reader supplies the height and kind of the pinned header.
    pub expected: Option<(u32, u8)>,
    pub range: Option<Range<u32>>,
}

impl Request {
    pub fn whole(id: Id) -> Self {
        Self {
            id,
            expected: None,
            range: None,
        }
    }
}

#[derive(Default)]
enum Answer {
    #[default]
    Legacy,
    Deleted,
    Covered(Section, u32, Option<Assembly>),
}

impl Answer {
    fn cover(&mut self, slot: usize, frame: &ReadFrame, q: &Request) -> Result<()> {
        let part = &frame.parts()[slot];
        let end = part.offset + part.length;
        let assembly = match self {
            Self::Legacy if part.offset == 0 && part.section.length <= 64 << 20 => {
                *self = Self::Covered(part.section, end, None);
                let Self::Covered(_, _, a) = self else {
                    unreachable!()
                };
                a
            }
            Self::Covered(section, prior, a)
                if *section == part.section && *prior == part.offset && part.length != 0 =>
            {
                *prior = end;
                a
            }
            _ => return Err(bad("inconsistent section coverage")),
        };
        if let ReadFrame::Decoded(f) = frame {
            if assembly.is_none() {
                let wanted = q.range.clone().unwrap_or(0..part.section.length);
                *assembly = Some(decode(Assembly::new(part.section, wanted, 64 << 20))?);
            }
            decode(assembly.as_mut().expect("created above").add_at(f, slot))?;
        }
        Ok(())
    }

    fn presence(self) -> Result<Option<bool>> {
        match self {
            Self::Deleted => Ok(Some(false)),
            Self::Legacy => Ok(None),
            Self::Covered(s, end, None) if end == s.length => Ok(Some(true)),
            _ => Err(bad("incomplete section coverage")),
        }
    }

    fn finish(self) -> Result<Lookup> {
        match self {
            Self::Deleted => Ok(Lookup::Deleted),
            Self::Legacy => Ok(Lookup::Legacy),
            Self::Covered(section, end, Some(assembly)) if end == section.length => {
                Ok(Lookup::Stored(section, decode(assembly.finish())?))
            }
            Self::Covered(..) => Err(bad("incomplete section assembly")),
        }
    }
}

enum Mode {
    Presence,
    Data { verify: bool },
}

enum Source {
    Id(Section),
    // The frame map already owns the physical location.
    Height {
        stream: Stream,
        first: u32,
        last: u32,
        height: u32,
    },
}

// A frame may have many short sections. Rule out unrelated IDs by
// the first four bytes and check the full ID on a prefix match.
fn locate(parts: &[Part], id: &Id) -> Option<usize> {
    parts.iter().position(|p| {
        let key = &p.section.id;
        key[..4] == id[..4] && key == id
    })
}

// Open each table at most once per group of requests. Keep a missing
// table distinct from a failed open, including on a write transaction.
fn table_once<T>(
    slot: &mut Option<Option<T>>,
    open: impl FnOnce() -> Result<Option<T>>,
) -> Result<Option<&T>> {
    let table = match slot {
        Some(table) => table,
        None => slot.insert(open()?),
    };
    Ok(table.as_ref())
}

impl BlockFiles {
    pub(crate) fn read(&self, tx: &impl Tables, id: &Id) -> Result<Lookup> {
        let mut result = self.read_many(tx, &[Request::whole(*id)], false)?;
        Ok(result.pop().expect("one lookup"))
    }

    /// Resolve all locations through one view. Coalesce physical reads,
    /// including a frame shared by an applied and a displaced section.
    pub(crate) fn read_many(
        &self,
        tx: &impl Tables,
        queries: &[Request],
        verify: bool,
    ) -> Result<Vec<Lookup>> {
        self.resolve(tx, queries, Mode::Data { verify })?
            .into_iter()
            .map(Answer::finish)
            .collect()
    }

    /// None delegates to the legacy rows. A tombstone never does.
    pub(crate) fn presence(&self, tx: &impl Tables, ids: &[Id]) -> Result<Vec<Option<bool>>> {
        let requests: Vec<_> = ids.iter().copied().map(Request::whole).collect();
        self.resolve(tx, &requests, Mode::Presence)?
            .into_iter()
            .map(Answer::presence)
            .collect()
    }

    fn resolve(&self, tx: &impl Tables, queries: &[Request], mode: Mode) -> Result<Vec<Answer>> {
        let mut answers: Vec<_> = queries.iter().map(|_| Answer::default()).collect();
        let mut frames: BTreeMap<Location, Vec<(Range<usize>, Source)>> = BTreeMap::new();
        let mut rows = BTreeMap::new();
        let mut ids = None;
        let mut heights = None;
        let mut applied = None;
        let mut tag = crate::store::sections::tag_reader(tx);
        let removed = prune::intervals(tx)?;
        let hidden = |height| removed.iter().any(|r| r.contains(&height));
        // A transaction page often needs many pieces of one section.
        // Resolve its catalogue entry once in this snapshot. Each piece
        // still checks its own range, assembly and complete coverage.
        let mut start = 0;
        for group in queries.chunk_by(|a, b| a.id == b.id && a.expected == b.expected) {
            let slots = start..start + group.len();
            start = slots.end;
            let q = &group[0];
            let by_id = table_once(&mut ids, || tx.table(catalog::BY_ID))?;
            match catalog::by_id_in(by_id, &q.id)? {
                Some(ById::Deleted) => answers[slots].fill_with(|| Answer::Deleted),
                Some(ById::Present {
                    section,
                    frames: refs,
                }) => {
                    if hidden(section.height) {
                        answers[slots].fill_with(|| Answer::Deleted);
                        continue;
                    }
                    for at in refs {
                        frames
                            .entry(at)
                            .or_default()
                            .push((slots.clone(), Source::Id(section)));
                    }
                }
                None => {
                    let Some(heights) =
                        table_once(&mut heights, || tx.table(SECTION_HEIGHT_INDEX))?
                    else {
                        continue;
                    };
                    let Some(h) = heights.get(q.id.as_slice())? else {
                        continue;
                    };
                    let height = h.value();
                    if height == 0 {
                        continue;
                    }
                    if hidden(height) {
                        answers[slots].fill_with(|| Answer::Deleted);
                        continue;
                    }
                    if q.expected.is_some_and(|(expected, _)| expected != height) {
                        return Err(bad("requested section belongs to another height"));
                    }
                    let known = match q.expected {
                        Some((_, kind)) => Some(kind),
                        None => tag(&q.id)?,
                    };
                    for stream in [Stream::Body, Stream::Proof] {
                        if let Some(kind @ (102 | 104 | 108)) = known {
                            if decode(Stream::for_kind(kind))? != stream {
                                continue;
                            }
                        }
                        let entries = match rows.entry((stream, height)) {
                            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                            std::collections::btree_map::Entry::Vacant(e) => {
                                let catalog =
                                    table_once(&mut applied, || tx.table(catalog::FRAMES))?;
                                e.insert(catalog::at_height_in(catalog, stream, height)?)
                            }
                        };
                        for row in entries {
                            frames.entry(row.at).or_default().push((
                                slots.clone(),
                                Source::Height {
                                    stream: row.stream,
                                    first: row.first,
                                    last: row.last,
                                    height,
                                },
                            ));
                        }
                    }
                }
            }
        }
        drop((ids, heights, applied, tag, rows));
        if !frames.is_empty() {
            let mut decoder = match mode {
                Mode::Presence => None,
                Mode::Data { verify } => Some((
                    Decoder::new(&self.dictionary).at(&self.dir, "initialize decoder")?,
                    verify,
                )),
            };
            let mut file = None;
            for (at, targets) in frames {
                // This may be a pinned, old view or a call by the
                // writer itself. Only enqueue a hint here. Maintenance
                // must recheck a current reference before any repair.
                let damage = |info: FileInfo, e: &std::io::Error| {
                    let (slots, source) = &targets[0];
                    let height = match source {
                        Source::Id(s) => s.height,
                        Source::Height { height, .. } => *height,
                    };
                    self.note_damage(at, info, height, queries[slots.start].id, e);
                };
                if file.as_ref().is_none_or(|(num, _, _)| *num != at.number) {
                    let info = catalog::info(tx, at.number)?;
                    let reader = self.reader(at.number).inspect_err(|e| {
                        if let StateError::BlockFilesIo { error, .. } = e {
                            damage(info, error);
                        }
                    })?;
                    file = Some((at.number, reader, info));
                }
                let (_, reader, info) = file.as_ref().unwrap();
                let damage = |e: &std::io::Error| damage(*info, e);
                let frame = match &mut decoder {
                    Some((decoder, true)) => reader
                        .read(*info, at, decoder, true)
                        .map(ReadFrame::Decoded),
                    Some((decoder, false)) => reader.read_if(*info, at, decoder, |parts| {
                        targets.iter().any(|(slots, _)| {
                            let group = &queries[slots.clone()];
                            if group[0].range.is_none() {
                                return true;
                            }
                            // One checked part per section ID. All ranges in
                            // this group ask for that same part, if present.
                            let part = locate(parts, &group[0].id).map(|i| &parts[i]);
                            group.iter().any(|q| {
                                // Empty ranges still require proof of existence.
                                q.range.as_ref().is_none_or(|r| {
                                    r.is_empty()
                                        || part.is_some_and(|p| {
                                            p.offset < r.end && r.start < p.offset + p.length
                                        })
                                })
                            })
                        })
                    }),
                    None => reader.read_parts(*info, at).map(ReadFrame::Parts),
                }
                .inspect_err(damage)
                .at(reader.path(), "read frame")?;
                let parts = frame.parts();
                let low = parts.iter().map(|p| p.section.height).min().unwrap();
                let high = parts.iter().map(|p| p.section.height).max().unwrap();
                for (slots, source) in targets {
                    let q = &queries[slots.start];
                    let found = locate(parts, &q.id);
                    let section = match source {
                        Source::Id(s) => {
                            if found.is_none_or(|slot| parts[slot].section != s) {
                                return Err(bad("by-ID reference does not name this section"));
                            }
                            s
                        }
                        Source::Height {
                            stream,
                            first,
                            last,
                            height,
                        } => {
                            if stream != info.stream || low > first || high < last {
                                return Err(bad("applied row outside physical frame interval"));
                            }
                            let Some(slot) = found else { continue };
                            let p = &parts[slot];
                            if p.section.height != height || p.section.kind == 0 {
                                return Err(bad("wrong applied section height or kind"));
                            }
                            p.section
                        }
                    };
                    if q.expected
                        .is_some_and(|expected| expected != (section.height, section.kind))
                    {
                        return Err(bad("block does not own requested section"));
                    }
                    let slot = found.expect("checked by source");
                    for i in slots {
                        answers[i].cover(slot, &frame, &queries[i])?;
                    }
                }
            }
        }
        Ok(answers)
    }
}
