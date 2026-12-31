use super::*;
use crate::store::SECTION_HEIGHT_INDEX;
use ergo_storage::block::{Assembly, Decoder};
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
struct Answer {
    deleted: bool,
    section: Option<Section>,
    assembly: Option<Assembly>,
}

impl Answer {
    fn finish(self) -> Result<Lookup> {
        match (self.deleted, self.section, self.assembly) {
            (true, None, None) => Ok(Lookup::Deleted),
            (false, None, None) => Ok(Lookup::Legacy),
            (false, Some(section), Some(assembly)) => {
                Ok(Lookup::Stored(section, decode(assembly.finish())?))
            }
            _ => Err(bad("inconsistent section references")),
        }
    }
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
        let mut answers: Vec<_> = queries.iter().map(|_| Answer::default()).collect();
        let mut frames: BTreeMap<Location, Vec<(usize, Source)>> = BTreeMap::new();
        let mut rows = BTreeMap::new();
        for (i, q) in queries.iter().enumerate() {
            match catalog::by_id(tx, &q.id)? {
                Some(ById::Deleted) => answers[i].deleted = true,
                Some(ById::Present {
                    section,
                    frames: refs,
                }) => {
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
            let mut decoder = Decoder::new(&self.dictionary).at(&self.dir, "initialize decoder")?;
            let mut file = None;
            for (at, targets) in frames {
                if file.as_ref().is_none_or(|(num, _, _)| *num != at.number) {
                    file = Some((
                        at.number,
                        self.reader(at.number)?,
                        catalog::info(tx, at.number)?,
                    ));
                }
                let (_, reader, info) = file.as_ref().unwrap();
                let frame = reader
                    .read(*info, at, &mut decoder, verify)
                    .at(reader.path(), "read frame")?;
                let parts = frame.parts();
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
                    if answer.assembly.is_none() {
                        let wanted = q.range.clone().unwrap_or(0..section.length);
                        // Neither the request nor an original length is used for
                        // preallocation. Assembly grows only as pieces arrive.
                        answer.assembly = Some(decode(Assembly::new(section, wanted, 64 << 20))?);
                        answer.section = Some(section);
                    }
                    decode(answer.assembly.as_mut().unwrap().add(&frame))?;
                }
            }
        }
        answers.into_iter().map(Answer::finish).collect()
    }
}
