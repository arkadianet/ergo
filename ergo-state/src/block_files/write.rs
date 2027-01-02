use super::*;
use ergo_storage::block::{Encoder, Packed};
use redb::WriteTransaction;
use std::sync::MutexGuard;

/// One checked section. Keep the original bytes including any preamble.
#[derive(Clone, Copy)]
pub(crate) struct Input<'a> {
    pub id: Id,
    pub kind: u8,
    pub height: u32,
    pub bytes: &'a [u8],
}

/// Held across the state commit. Any early return after touching a file
/// stops the writer. An uncertain database commit cannot be rolled back
/// by guessing how much of that file is still referenced.
pub(crate) struct Batch<'a> {
    files: &'a BlockFiles,
    writer: MutexGuard<'a, Writer>,
    started: bool,
}

impl BlockFiles {
    /// The caller must already own the redb writer.
    pub(crate) fn batch(&self) -> Result<Batch<'_>> {
        Ok(Batch {
            files: self,
            writer: self.lock()?,
            started: false,
        })
    }
}

impl Batch<'_> {
    fn save(tx: &WriteTransaction, number: u64, info: FileInfo) -> Result<()> {
        let bytes = decode(info.encode())?;
        tx.open_table(FILES)?.insert(number, bytes.as_slice())?;
        Ok(())
    }

    fn create(&mut self, tx: &WriteTransaction, stream: Stream) -> Result<()> {
        let files = self.files;
        let mut meta = catalog::meta(tx)?.ok_or_else(|| bad("missing block store identity"))?;
        if meta.id != files.id || meta.dictionary != files.dictionary.hash() {
            return Err(bad("block writer belongs to a different state"));
        }
        let number = decode(meta.allocate())?;
        let dir = &files.dir;
        if !dir.try_exists().at(dir, "check")? {
            fs::create_dir(dir).at(dir, "create directory")?;
        }
        self.writer.claim(dir)?;
        // The directory may have survived an interrupted first creation.
        let parent = dir
            .parent()
            .ok_or_else(|| bad("missing block store parent"))?;
        fs::sync_dir(parent).at(parent, "sync block directory entry")?;
        let active = ActiveFile::create(dir, files.id, number, stream, &files.dictionary)
            .at(dir, "create file")?;
        tx.open_table(STATE_META)?
            .insert(META, decode(meta.encode())?.as_slice())?;
        files
            .readers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .add(&active.reader())?;
        self.writer.active.insert(stream, active);
        Ok(())
    }

    fn append(&mut self, tx: &WriteTransaction, packed: &Packed) -> Result<Location> {
        self.started = true;
        let stream = packed.stream;
        loop {
            if !self.writer.active.contains_key(&stream) {
                self.create(tx, stream)?;
            }
            #[cfg(test)]
            let rollover = self.writer.rollover.take_if(|s| *s == stream).is_some();
            #[cfg(not(test))]
            let rollover = false;
            let active = self.writer.active.get_mut(&stream).expect("active file");
            let reader = active.reader();
            if !rollover {
                if let Some(location) = active.append(packed).at(reader.path(), "append")? {
                    Self::save(tx, location.number, active.info())?;
                    active::record(tx, location, decode(packed.recovery_prefix())?)?;
                    return Ok(location);
                }
            }
            let full = self.writer.active.remove(&stream).expect("full file");
            let info = active::seal(tx, full, self.files.id, &self.files.dictionary)?;
            Self::save(tx, reader.number(), info)?;
        }
    }

    /// Apply in increasing height order. Transaction and extension parts
    /// can share frames. An AD proof never shares a frame with its neighbor.
    pub(crate) fn applied(&mut self, tx: &WriteTransaction, sections: &[Input<'_>]) -> Result<()> {
        let files = self.files;
        // A single applied height (tip) keeps the ordinary split target.
        let batched = matches!(sections, [first, .., last] if first.height != last.height);
        for stream in [Stream::Body, Stream::Proof] {
            let mut encoder = None;
            let mut previous = None;
            let mut failure = None;
            let mut emit = |packed: Packed| {
                let result = self.append(tx, &packed).and_then(|at| {
                    catalog::put_applied(
                        tx,
                        Applied {
                            stream,
                            first: packed.first,
                            last: packed.last,
                            at,
                        },
                    )
                });
                result.map_err(|error| {
                    failure = Some(error);
                    std::io::Error::other("failed to publish applied frame")
                })
            };
            let mut write = || -> std::io::Result<()> {
                for s in sections {
                    if Stream::for_kind(s.kind)? != stream {
                        continue;
                    }
                    if s.kind == 0
                        || s.height == 0
                        || previous.is_some_and(|p| p >= (s.height, s.kind))
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "unordered applied block sections",
                        ));
                    }
                    if encoder.is_none() {
                        encoder = Some(Encoder::new(&files.dictionary, stream, stream.target())?);
                    }
                    let e = encoder.as_mut().unwrap();
                    if batched
                        && stream == Stream::Body
                        && previous.is_none_or(|(h, _)| h != s.height)
                    {
                        // Body order is transactions then extension. Either can
                        // already be stored by ID and missing from this batch.
                        let len = if s.kind == ergo_ser::modifier_id::TYPE_BLOCK_TRANSACTIONS {
                            s.bytes.len()
                        } else {
                            0
                        };
                        e.begin_batched_body(len, &mut emit)?;
                    }
                    previous = Some((s.height, s.kind));
                    e.push(s.id, s.kind, s.height, s.bytes, &mut emit)?;
                    if stream == Stream::Proof {
                        e.flush(&mut emit)?;
                    }
                }
                if let Some(e) = &mut encoder {
                    e.flush(&mut emit)?;
                }
                Ok(())
            };
            let result = write();
            if let Some(e) = failure {
                return Err(e);
            }
            result.at(&self.files.dir, "encode applied block")?;
        }
        Ok(())
    }

    /// An override names only this section's frames. It neither advances
    /// the applied chain nor alters the physical bytes of a shared frame.
    pub(crate) fn by_id(&mut self, tx: &WriteTransaction, input: Input<'_>) -> Result<()> {
        let stream = decode(Stream::for_kind(input.kind))?;
        let mut encoder = decode(Encoder::new(
            &self.files.dictionary,
            stream,
            stream.target(),
        ))?;
        let mut locations = vec![];
        let mut failure = None;
        let mut emit = |packed: Packed| match self.append(tx, &packed) {
            Ok(at) => {
                locations.push(at);
                Ok(())
            }
            Err(e) => {
                failure = Some(e);
                Err(std::io::Error::other("failed to publish section"))
            }
        };
        let result = encoder
            .push(input.id, input.kind, input.height, input.bytes, &mut emit)
            .and_then(|_| encoder.flush(&mut emit));
        if let Some(e) = failure {
            return Err(e);
        }
        result.at(&self.files.dir, "encode block section")?;
        let section = Section {
            id: input.id,
            kind: input.kind,
            height: input.height,
            length: input.bytes.len() as u32,
        };
        catalog::put_id(
            tx,
            &section.id,
            &ById::Present {
                section,
                frames: locations,
            },
        )
    }

    /// Sync before making any state rows durable, including rows of
    /// previous light commits.
    pub(crate) fn prepare(&mut self, durable: bool) -> Result<()> {
        if durable {
            if let Err(error) = self.writer.sync() {
                self.writer.stopped = Some(error.to_string());
                return Err(error);
            }
        }
        Ok(())
    }

    pub(crate) fn committed(mut self) {
        self.started = false;
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if self.started && self.writer.stopped.is_none() {
            self.writer.stopped = Some("file append without a confirmed state commit".into());
        }
    }
}

impl Batch<'_> {
    /// A previously submitted or displaced section already has a stable
    /// reference. Preserve it unless the verified bytes differ. For example,
    /// a version-one transactions root does not cover signatures.
    pub(crate) fn apply_checked(
        &mut self,
        tx: &WriteTransaction,
        inputs: &[Input<'_>],
    ) -> Result<()> {
        let mut shared = Vec::new();
        for &s in inputs {
            if let Some(entry) = catalog::by_id(tx, &s.id)? {
                if matches!(entry, ById::Present { section, .. } if section.kind == s.kind
                    && section.height == s.height && section.length as usize == s.bytes.len())
                    && matches!(self.files.read(tx, &s.id)?, Lookup::Stored(_, bytes) if bytes == s.bytes)
                {
                    continue;
                }
                self.by_id(tx, s)?;
            } else if s.height == 0 {
                self.by_id(tx, s)?;
            } else {
                shared.push(s);
            }
        }
        self.applied(tx, &shared)
    }
}

impl BlockFiles {
    /// A tombstone hides all earlier sources, even in a frame shared with
    /// other sections or while the legacy source is still attached.
    pub(crate) fn hide(&self, tx: &WriteTransaction, id: &Id, legacy: bool) -> Result<bool> {
        match catalog::by_id(tx, id)? {
            Some(ById::Deleted) => return Ok(false),
            None => match self.presence(tx, &[*id])?[0] {
                None if !self.previously_present(id)? => return Ok(legacy),
                None => {}
                Some(false) => return Ok(false),
                Some(true) => {}
            },
            Some(ById::Present { .. }) => {}
        }
        catalog::put_id(tx, id, &ById::Deleted)?;
        Ok(true)
    }
}
