//! A failed read still returns the error. It may queue a hint for
//! foreground maintenance, which rechecks a current catalog row before
//! requesting anything and again before installing a replacement.
//! Never acquire a database or file writer while holding the inbox.
use super::*;
use ergo_storage::block::{Decoder, Part, RecoveryPlan};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const LIMIT: usize = 128;
const REQUEST: usize = 32;
const BACKOFF: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
struct Ticket {
    at: Location,
    stream: Stream,
    height: u32,
    id: Id,
}

impl Ticket {
    fn current(self, tx: &impl Tables) -> Result<Option<FileInfo>> {
        let present = matches!(catalog::by_id(tx, &self.id)?,
            Some(ById::Present { frames, .. }) if frames.contains(&self.at));
        if !present
            && (self.height == 0
                || !catalog::at_height(tx, self.stream, self.height)?
                    .iter()
                    .any(|r| r.at == self.at))
        {
            return Ok(None);
        }
        let info = catalog::info(tx, self.at.number)?;
        if info.stream != self.stream {
            return Err(bad("repair refers to the wrong stream"));
        }
        Ok(Some(info))
    }
}

struct Job {
    ticket: Ticket,
    plan: RecoveryPlan,
    missing: BTreeMap<(u8, Id), Part>,
    payload: Vec<u8>,
    progress: Instant,
}

impl Job {
    fn new(ticket: Ticket, plan: RecoveryPlan, now: Instant) -> Result<Self> {
        let mut missing = BTreeMap::new();
        for &part in plan.parts() {
            let s = part.section;
            if !matches!(s.kind, 102 | 104 | 108) || s.length == 0 || s.length > 64 << 20 {
                return Err(bad("active frame requires an offline backup"));
            }
            missing.insert((s.kind, s.id), part);
        }
        Ok(Self {
            ticket,
            payload: vec![0; plan.raw_size()],
            plan,
            missing,
            progress: now,
        })
    }

    fn receive(&mut self, kind: u8, id: Id, bytes: &[u8]) -> bool {
        let Some(part) = self.missing.get(&(kind, id)) else {
            // A retry in flight must not turn into a new by-ID override.
            return self
                .plan
                .parts()
                .iter()
                .any(|p| p.section.kind == kind && p.section.id == id);
        };
        if bytes.len() == part.section.length as usize {
            let n = part.length as usize;
            self.payload[part.position as usize..][..n]
                .copy_from_slice(&bytes[part.offset as usize..][..n]);
            self.missing.remove(&(kind, id));
            self.progress = Instant::now();
        }
        true
    }

    fn requests(&self) -> Vec<(u8, Id)> {
        self.missing.keys().take(REQUEST).copied().collect()
    }
}

#[derive(Default)]
pub(super) struct Repairs {
    queue: VecDeque<Ticket>,
    job: Option<Job>,
    retry: Option<Instant>,
}

impl Repairs {
    fn enqueue(&mut self, ticket: Ticket) {
        if self.queue.len() < LIMIT
            && !self.queue.iter().any(|t| t.at == ticket.at)
            && self.job.as_ref().is_none_or(|j| j.ticket.at != ticket.at)
        {
            self.queue.push_back(ticket);
        }
    }
}

fn recoverable(info: FileInfo, e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    // A sealed file has its own independent parity, including its dictionary.
    // A device read error here can be a recoverable erasure.
    matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof)
        || (info.seal.is_some()
            && e.raw_os_error().is_some()
            && !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied))
}

impl BlockFiles {
    pub(super) fn note_damage(
        &self,
        at: Location,
        info: FileInfo,
        height: u32,
        id: Id,
        e: &std::io::Error,
    ) {
        if !recoverable(info, e) {
            return;
        }
        if let Some(queue) = &self.repairs {
            queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .enqueue(Ticket {
                    at,
                    stream: info.stream,
                    height,
                    id,
                });
        }
    }

    /// Only sections already verified by the network admission path are
    /// offered here. Keep the requested slice, never the full delivery.
    pub(crate) fn repair_delivery(&self, kind: u8, id: Id, bytes: &[u8]) -> bool {
        self.repairs.as_ref().is_some_and(|q| {
            q.lock()
                .unwrap_or_else(|e| e.into_inner())
                .job
                .as_mut()
                .is_some_and(|job| job.receive(kind, id, bytes))
        })
    }

    pub(crate) fn repair_tick(&self, db: &Database, now: Instant) -> Result<Vec<(u8, Id)>> {
        let Some(q) = &self.repairs else {
            return Ok(vec![]);
        };
        let (ticket, job) = {
            let mut inbox = q.lock().unwrap_or_else(|e| e.into_inner());
            if inbox
                .retry
                .is_some_and(|t| now.saturating_duration_since(t) < BACKOFF)
            {
                return Ok(vec![]);
            }
            inbox.retry = None;
            if let Some(job) = inbox.job.take() {
                if !job.missing.is_empty()
                    && !inbox.queue.is_empty()
                    && now.saturating_duration_since(job.progress) >= BACKOFF * 6
                {
                    inbox.enqueue(job.ticket);
                    return Ok(vec![]);
                }
                (job.ticket, Some(job))
            } else if let Some(ticket) = inbox.queue.pop_front() {
                (ticket, None)
            } else {
                return Ok(vec![]);
            }
        };
        let result = self.advance(db, ticket, job, now);
        let mut inbox = q.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(None) => Ok(vec![]),
            Ok(Some(job)) => {
                let requests = job.requests();
                inbox.job = Some(job);
                Ok(requests)
            }
            Err(e) => {
                inbox.retry = Some(now);
                inbox.enqueue(ticket);
                Err(e)
            }
        }
    }

    fn advance(
        &self,
        db: &Database,
        ticket: Ticket,
        job: Option<Job>,
        now: Instant,
    ) -> Result<Option<Job>> {
        let at = ticket.at;
        let _pin = self.pin();
        let read = db.begin_read()?;
        let Some(info) = ticket.current(&read)? else {
            return Ok(None);
        };
        if info.seal.is_none() {
            match job {
                Some(job) if !job.missing.is_empty() => return Ok(Some(job)),
                Some(job) => {
                    let bytes = decode(job.plan.rebuild(&self.dictionary, job.payload, at.hash))?;
                    drop(read);
                    let tx = crate::begin_write_qr(db)?;
                    let Some(info) = ticket.current(&tx)? else {
                        return Ok(None);
                    };
                    if info.seal.is_none() {
                        let mut writer = self.lock()?;
                        self.install(&mut writer, info, at, &bytes)?;
                        return Ok(None);
                    }
                    // A concurrent rollover verified the bytes itself.
                    return Ok(None);
                }
                None => {}
            }
        }
        let mut decoder = decode(Decoder::new(&self.dictionary))?;
        match self.reader(at.number).and_then(|file| {
            file.read(info, at, &mut decoder, true)
                .at(file.path(), "recheck damaged frame")
        }) {
            Ok(_) => return Ok(None),
            Err(StateError::BlockFilesIo { error, .. }) if recoverable(info, &error) => {}
            Err(e) => return Err(e),
        }
        let Some(seal) = info.seal else {
            return Job::new(ticket, active::plan(&read, at, ticket.stream)?, now).map(Some);
        };
        // A seal covers the complete file. The pin keeps its name alive
        // and no writer can append to it, so parity needs no write lock.
        let path = self.dir.join(info.stream.name(at.number));
        repair::replace_sealed(&path, seal)?;
        let reopened =
            BlockFile::open(&self.dir, self.id, at.number, info.stream, &self.dictionary)
                .at(&path, "reopen restored file")?;
        reopened
            .read(info, at, &mut decoder, true)
            .at(&path, "read back restored frame")?;
        self.readers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .replace(Arc::new(reopened));
        Ok(None)
    }
}
