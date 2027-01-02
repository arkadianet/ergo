use super::*;

#[derive(Default)]
struct Notifications(std::sync::Mutex<Vec<(u32, Digest32)>>);

impl crate::IndexerObserver for Notifications {
    fn on_committed(&self, changes: crate::BlockChanges) {
        self.0
            .lock()
            .unwrap()
            .push((changes.height, changes.header_id))
    }
}

fn observed(path: &std::path::Path, chain: &Branch, obs: &Arc<Notifications>) -> Result<Follower> {
    Ok(Follower::open(
        path,
        chain,
        vec![*token_id().as_bytes()],
        200,
        0,
        Feed::new(0),
    )?
    .with_observer(obs.clone(), 0))
}

fn notification(at: Anchor) -> (u32, Digest32) {
    (at.height, Digest32::from_bytes(at.head))
}

#[test]
fn spill_retry_after_a_failed_snapshot_does_not_need_a_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let obs = Arc::new(Notifications::default());
    let mut task = observed(dir.path(), &chain, &obs)?;
    assert_eq!(task.step(&chain, 1)?.applied, 1);
    for _ in 0..2 {
        crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
        let first = task.step(&chain, 1).unwrap_err();
        assert!(first
            .to_string()
            .contains("injected spill snapshot failure"));
        assert_eq!(task.tip(), chain.at(1));
        assert!(!task.publication().available());
    }
    assert!(task.step(&chain, 2)?.caught_up);
    assert_eq!(task.tip(), chain.at(3));
    assert_eq!(
        *obs.0.lock().unwrap(),
        (1..=3)
            .map(|h| notification(chain.at(h)))
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn only_a_committed_rollback_publishes_retractions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let old = chain.clone();
    let obs = Arc::new(Notifications::default());
    let mut task = observed(dir.path(), &chain, &obs)?;
    assert!(task.step(&chain, 3)?.caught_up);
    obs.0.lock().unwrap().clear();
    chain.anchors.truncate(1);
    chain.durable = 1;
    crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
    let first = task.step(&chain, 3).unwrap_err();
    assert!(first
        .to_string()
        .contains("injected spill snapshot failure"));
    assert_eq!(task.tip(), old.at(3));
    assert!(obs.0.lock().unwrap().is_empty());
    assert!(task.step(&chain, 3)?.caught_up);
    assert_eq!(
        *obs.0.lock().unwrap(),
        vec![notification(old.at(3)), notification(old.at(2))]
    );
    Ok(())
}

#[test]
fn retraction_payload_retry_preserves_order_and_never_repeats_a_callback() -> Result<()> {
    retry_retractions(false)?;
    retry_retractions(true)
}

fn retry_retractions(lose_spill: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(4, TREE_A);
    let old = chain.clone();
    let obs = Arc::new(Notifications::default());
    let mut task = observed(dir.path(), &chain, &obs)?;
    let fail = lose_spill.then(failing_spill).transpose()?;
    assert!(task.step(&chain, 4)?.caught_up);
    obs.0.lock().unwrap().clear();
    chain.anchors.truncate(1);
    chain.extend(3, TREE_B);
    // Block 4 can be reversed, then reading the input of block 3 fails.
    let damaged = &mut chain.blocks.get_mut(&old.at(2).head).unwrap().transactions;
    let saved = std::mem::take(damaged);
    assert!(task.step(&chain, 4).is_err());
    assert_eq!(task.tip(), old.at(1));
    assert_eq!(*obs.0.lock().unwrap(), vec![notification(old.at(4))]);
    // Both the current window and the displaced view may need to be
    // rebuilt. A failed replay must leave the outstanding events intact.
    if let Some(fail) = fail {
        fail()?;
    }
    assert!(task.step(&chain, 4).is_err());
    assert!(!task.publication().available());
    assert_eq!(*obs.0.lock().unwrap(), vec![notification(old.at(4))]);
    chain.blocks.get_mut(&old.at(2).head).unwrap().transactions = saved;
    assert!(task.step(&chain, 4)?.caught_up);
    let expected = [old.at(4), old.at(3), old.at(2), chain.at(2), chain.at(3)].map(notification);
    assert_eq!(*obs.0.lock().unwrap(), expected);
    Ok(())
}

#[test]
fn retry_failed_compensation_before_following_either_branch() -> Result<()> {
    for fork in [false, true] {
        let dir = tempfile::tempdir()?;
        let mut chain = Branch::default();
        chain.extend(3, TREE_A);
        let obs = Arc::new(Notifications::default());
        let mut task = observed(dir.path(), &chain, &obs)?;
        task.step(&chain, 1)?;
        // Only reconstruction of the spent box needs the old transaction.
        let old = chain.at(1).head;
        let saved = std::mem::take(&mut chain.blocks.get_mut(&old).unwrap().transactions);
        // Accept the next append, fail opening the compensating trim's snapshot.
        crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(1));
        let first = task.step(&chain, 1).unwrap_err();
        assert!(
            first
                .to_string()
                .contains("injected spill snapshot failure"),
            "{first}"
        );
        assert_eq!(task.tip(), chain.at(2));
        chain.blocks.get_mut(&old).unwrap().transactions = saved;
        if fork {
            chain.anchors.truncate(1);
            chain.extend(3, TREE_B);
        }
        crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
        assert!(task.step(&chain, 3).is_err());
        assert_eq!(*obs.0.lock().unwrap(), vec![notification(chain.at(1))]);
        assert!(task.step(&chain, 3)?.caught_up);
        assert_eq!(task.tip(), chain.tip());
        assert_eq!(
            *obs.0.lock().unwrap(),
            (1..=3)
                .map(|h| notification(chain.at(h)))
                .collect::<Vec<_>>()
        );
    }
    Ok(())
}

fn failing_spill() -> Result<impl FnOnce() -> Result<()>> {
    use redb::{
        backends::InMemoryBackend, Database, StorageBackend, StorageError, TransactionError,
    };
    use std::io::{Error, ErrorKind};
    use std::sync::atomic::AtomicBool;

    #[derive(Debug)]
    struct Disk {
        inner: InMemoryBackend,
        fail_sync: Arc<AtomicBool>,
    }
    impl StorageBackend for Disk {
        fn len(&self) -> Result<u64> {
            self.inner.len()
        }
        fn read(&self, offset: u64, data: &mut [u8]) -> Result<()> {
            self.inner.read(offset, data)
        }
        fn set_len(&self, len: u64) -> Result<()> {
            self.inner.set_len(len)
        }
        fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
            self.inner.write(offset, data)
        }
        fn sync_data(&self) -> Result<()> {
            if self.fail_sync.swap(false, Relaxed) {
                return Err(ErrorKind::StorageFull.into());
            }
            self.inner.sync_data()
        }
    }

    let fail_sync = Arc::new(AtomicBool::new(false));
    let db = Arc::new(
        Database::builder()
            .create_with_backend(Disk {
                inner: InMemoryBackend::new(),
                fail_sync: fail_sync.clone(),
            })
            .map_err(Error::other)?,
    );
    crate::files::spill::NEXT_DATABASE.set(Some(db.clone()));
    Ok(move || {
        // Fail an actual backend operation. The one-shot fault is gone but
        // this particular redb handle will reject all further writes.
        let tx = db.begin_write().map_err(Error::other)?;
        fail_sync.store(true, Relaxed);
        assert!(tx.commit().is_err());
        assert!(!fail_sync.load(Relaxed));
        assert!(matches!(
            db.try_begin_write(),
            Err(TransactionError::Storage(StorageError::PreviousIo))
        ));
        Ok(())
    })
}

#[test]
fn a_failed_trim_republishes_a_recovered_private_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(4, TREE_A);
    let feed = Feed::new(0);
    let mut task = chain.follower(dir.path(), &feed)?;
    task.step(&chain, 4)?;
    let before = task.publication().pin(&chain, 0)?.unwrap();
    let fail = failing_spill()?;
    feed.lower_memory_limit(before.layers().last().unwrap().memory());
    task.step(&chain, 0)?;
    assert!(task.memory() > 0);
    fail()?;
    feed.lower_memory_limit(0);
    assert!(task.step(&chain, 0)?.caught_up);
    let recovered = task.publication().pin(&chain, 0)?.unwrap();
    assert_eq!(recovered.layers().len(), 1);
    assert_eq!(
        recovered.lookup().transaction(0)?,
        before.lookup().transaction(0)?
    );
    Ok(())
}

#[test]
fn an_io_failure_latched_by_redb_replays_only_the_private_layers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let obs = Arc::new(Notifications::default());
    let mut task = observed(dir.path(), &chain, &obs)?;
    let fail = failing_spill()?;
    assert!(task.step(&chain, 3)?.caught_up);
    fail()?;
    chain.extend(4, TREE_A);
    assert!(task.step(&chain, 1).is_err());
    assert_eq!(task.tip(), chain.at(3));
    assert!(task.step(&chain, 1)?.caught_up);
    assert_eq!(task.tip(), chain.at(4));
    assert_eq!(
        *obs.0.lock().unwrap(),
        (1..=4)
            .map(|h| notification(chain.at(h)))
            .collect::<Vec<_>>()
    );
    Ok(())
}
