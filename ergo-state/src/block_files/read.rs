use super::*;
use crate::store::SECTION_HEIGHT_INDEX;
use ergo_storage::block::{Assembly, Decoder, Part};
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
    Data(Section, Assembly),
    Covered(Section, u32),
}

impl Answer {
    fn cover(&mut self, part: &Part) -> Result<()> {
        match self {
            Self::Legacy if part.offset == 0 && part.section.length <= 64 << 20 => {}
            Self::Covered(section, end)
                if *section == part.section && *end == part.offset && part.length != 0 => {}
            _ => return Err(bad("inconsistent section coverage")),
        }
        // The part parser has already bounded the sum by section.length.
        *self = Self::Covered(part.section, part.offset + part.length);
        Ok(())
    }

    fn presence(self) -> Result<Option<bool>> {
        match self {
            Self::Deleted => Ok(Some(false)),
            Self::Legacy => Ok(None),
            Self::Covered(s, end) if end == s.length => Ok(Some(true)),
            _ => Err(bad("incomplete section coverage")),
        }
    }

    fn finish(self) -> Result<Lookup> {
        match self {
            Self::Deleted => Ok(Lookup::Deleted),
            Self::Legacy => Ok(Lookup::Legacy),
            Self::Data(section, assembly) => {
                Ok(Lookup::Stored(section, decode(assembly.finish())?))
            }
            Self::Covered(..) => Err(bad("missing assembly")),
        }
    }
}

enum Mode {
    Presence,
    Data { verify: bool },
}

enum Source {
    Id(Section),
    Height(Applied, u32),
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
        let mut frames: BTreeMap<Location, Vec<(usize, Source)>> = BTreeMap::new();
        let mut rows = BTreeMap::new();
        let removed = prune::intervals(tx)?;
        let hidden = |height| removed.iter().any(|r| r.contains(&height));
        for (i, q) in queries.iter().enumerate() {
            match catalog::by_id(tx, &q.id)? {
                Some(ById::Deleted) => answers[i] = Answer::Deleted,
                Some(ById::Present {
                    section,
                    frames: refs,
                }) => {
                    if hidden(section.height) {
                        answers[i] = Answer::Deleted;
                        continue;
                    }
                    for at in refs {
                        frames.entry(at).or_default().push((i, Source::Id(section)));
                    }
                }
                None => {
                    let Some(heights) = tx.table(SECTION_HEIGHT_INDEX)? else {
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
                        answers[i] = Answer::Deleted;
                        continue;
                    }
                    if q.expected.is_some_and(|(expected, _)| expected != height) {
                        return Err(bad("requested section belongs to another height"));
                    }
                    let known = match q.expected {
                        Some((_, kind)) => Some(kind),
                        None => crate::store::sections::tag_of(tx, &q.id)?,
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
                                e.insert(catalog::at_height(tx, stream, height)?)
                            }
                        };
                        for row in entries {
                            frames
                                .entry(row.at)
                                .or_default()
                                .push((i, Source::Height(*row, height)));
                        }
                    }
                }
            }
        }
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
                    let (i, source) = &targets[0];
                    let height = match source {
                        Source::Id(s) => s.height,
                        Source::Height(_, h) => *h,
                    };
                    self.note_damage(at, info, height, queries[*i].id, e);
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
                    Some((decoder, verify)) => Some(
                        reader
                            .read(*info, at, decoder, *verify)
                            .inspect_err(damage)
                            .at(reader.path(), "read frame")?,
                    ),
                    None => None,
                };
                let table;
                let parts = match &frame {
                    Some(frame) => frame.parts(),
                    None => {
                        table = reader
                            .read_parts(*info, at)
                            .inspect_err(damage)
                            .at(reader.path(), "read frame table")?;
                        &table
                    }
                };
                let low = parts.iter().map(|p| p.section.height).min().unwrap();
                let high = parts.iter().map(|p| p.section.height).max().unwrap();
                for (i, source) in targets {
                    let q = &queries[i];
                    let found = parts.iter().find(|p| p.section.id == q.id);
                    let section = match source {
                        Source::Id(s) => {
                            if found.is_none_or(|part| part.section != s) {
                                return Err(bad("by-ID reference does not name this section"));
                            }
                            s
                        }
                        Source::Height(row, height) => {
                            if row.stream != info.stream || low > row.first || high < row.last {
                                return Err(bad("applied row outside physical frame interval"));
                            }
                            let Some(p) = found else { continue };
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
                    let answer = &mut answers[i];
                    let Some(frame) = &frame else {
                        answer.cover(found.expect("checked by source"))?;
                        continue;
                    };
                    if matches!(answer, Answer::Legacy) {
                        let wanted = q.range.clone().unwrap_or(0..section.length);
                        // Neither the request nor an original length is used for
                        // preallocation. Assembly grows only as pieces arrive.
                        *answer = Answer::Data(
                            section,
                            decode(Assembly::new(section, wanted, 64 << 20))?,
                        );
                    }
                    let Answer::Data(_, assembly) = answer else {
                        return Err(bad("inconsistent section references"));
                    };
                    decode(assembly.add(frame))?;
                }
            }
        }
        Ok(answers)
    }
}
