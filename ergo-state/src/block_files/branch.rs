//! Rollback changes the catalog, never the bytes of a shared frame.
use super::*;
use ergo_storage::block::Decoder;
use redb::WriteTransaction;

struct Displaced {
    section: Section,
    end: u32,
    frames: Vec<Location>,
}

impl BlockFiles {
    /// Visit only the displaced suffix. The key contains the last height,
    /// so shortening a straddling interval removes it from the next scan.
    pub(crate) fn rollback(&self, tx: &WriteTransaction, target: u32) -> Result<()> {
        let Some(start) = target.checked_add(1) else {
            return Ok(());
        };
        let mut decoder = Decoder::new(&self.dictionary).at(&self.dir, "initialize decoder")?;
        for stream in [Stream::Body, Stream::Proof] {
            let mut pending: BTreeMap<Id, Displaced> = BTreeMap::new();
            let seek = Applied::seek(stream, start);
            loop {
                let mut rows = Vec::new();
                {
                    let frames = tx.open_table(catalog::FRAMES)?;
                    for pair in frames.range(seek.as_slice()..)?.take(256) {
                        let (k, v) = pair?;
                        let row = decode(Applied::decode(k.value(), v.value()))?;
                        if row.stream != stream {
                            break;
                        }
                        rows.push(row);
                    }
                }
                if rows.is_empty() {
                    break;
                }
                for row in rows {
                    let file = self.reader(row.at.number)?;
                    let info = catalog::info(tx, row.at.number)?;
                    let frame = file
                        .read(info, row.at, &mut decoder, true)
                        .at(file.path(), "read displaced frame")?;
                    let parts = frame.parts();
                    if info.stream != stream
                        || parts.first().is_none_or(|p| p.section.height > row.first)
                        || parts.last().is_none_or(|p| p.section.height < row.last)
                    {
                        return Err(bad("invalid displaced frame interval"));
                    }
                    for p in parts {
                        let s = p.section;
                        if s.height <= target || s.height < row.first || s.height > row.last {
                            continue;
                        }
                        if catalog::by_id(tx, &s.id)?.is_some() {
                            // Explicit deletions and newer replacements win.
                            continue;
                        }
                        let d = pending.entry(s.id).or_insert_with(|| Displaced {
                            section: s,
                            end: 0,
                            frames: vec![],
                        });
                        if d.section != s || d.end != p.offset || s.kind == 0 {
                            return Err(bad("invalid displaced section continuation"));
                        }
                        d.frames.push(row.at);
                        d.end += p.length;
                        if d.end == s.length {
                            let d = pending.remove(&s.id).expect("section just filled");
                            catalog::put_id(
                                tx,
                                &s.id,
                                &ById::Present {
                                    section: s,
                                    frames: d.frames,
                                },
                            )?;
                        }
                    }
                    let (key, _) = decode(row.encode())?;
                    tx.open_table(catalog::FRAMES)?.remove(key.as_slice())?;
                    if row.first <= target {
                        catalog::put_applied(
                            tx,
                            Applied {
                                last: target,
                                ..row
                            },
                        )?;
                    }
                }
            }
            if !pending.is_empty() {
                return Err(bad("missing continuation on rollback"));
            }
        }
        Ok(())
    }
}
