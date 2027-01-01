use super::*;
use ergo_storage::power::{Fault, Watch};

fn seed(path: &Path) {
    drop(crate::IndexerStore::open(path).unwrap());
}

#[test]
fn the_plan_precedes_removal_and_each_interruption_resumes() -> Result<()> {
    for fault in [
        Fault::Create(".new", 0),
        Fault::Write(".new", 0),
        Fault::Sync(".new", 0),
        Fault::Rename(".rebuild", 0),
        Fault::SyncDir("", 0),
        Fault::Remove(".redb", 0),
        Fault::SyncDir("", 1),
        Fault::Remove(".rebuild", 0),
        Fault::SyncDir("", 2),
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("indexer.redb");
        let marker = sibling(&path, ".rebuild");
        seed(&path);
        let watch = Watch::start(dir.path());
        watch.fail(fault);
        assert!(reclaim(&path, Ok).is_err(), "{fault:?}");
        assert_eq!(watch.faults_left(), 0, "{fault:?}");
        drop(watch);
        if !matches!(
            fault,
            Fault::SyncDir(_, 1 | 2) | Fault::Remove(".rebuild", _)
        ) {
            assert!(path.exists(), "{fault:?}");
        }
        if path.exists() && marker.exists() {
            let wrong = Anchor {
                height: 100,
                head: [4; 32],
            };
            assert!(reclaim(&path, |_| Ok(wrong)).is_err());
            assert!(path.exists());
        }
        reclaim(&path, Ok)?;
        assert!(!path.exists());
        assert!(!marker.exists());
        assert!(!reclaim(&path, |_| unreachable!())?);
    }
    Ok(())
}

#[test]
fn an_incomplete_source_an_unknown_table_or_a_damaged_record_keep_the_old_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("indexer.redb");
    let marker = sibling(&path, ".rebuild");
    seed(&path);
    let stamp = identity(&path)?;
    assert!(reclaim(&path, |_| Err(invalid("missing transactions"))).is_err());
    assert_eq!(identity(&path)?, stamp);
    assert!(!marker.exists());
    let mut plan = plan(stamp, Anchor::default(), Anchor::default());
    for i in 0..plan.len() {
        plan[i] ^= 1;
        std::fs::write(&marker, &plan)?;
        assert!(reclaim(&path, Ok).is_err());
        assert_eq!(identity(&path)?, stamp);
        plan[i] ^= 1;
    }
    std::fs::remove_file(&marker)?;
    {
        let db = Database::open(&path).unwrap();
        let tx = db.begin_write().unwrap();
        tx.open_table(TableDefinition::<u64, u64>::new("unrelated"))
            .unwrap();
        tx.commit().unwrap();
    }
    assert!(reclaim(&path, |_| unreachable!()).is_err());
    assert!(path.exists());
    Ok(())
}

#[test]
fn substituting_another_database_never_transfers_permission_to_remove_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("indexer.redb");
    let other = dir.path().join("other.redb");
    seed(&path);
    seed(&other);
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Remove(".redb", 0));
    assert!(reclaim(&path, Ok).is_err());
    assert_eq!(watch.faults_left(), 0);
    drop(watch);
    let saved = dir.path().join("saved");
    std::fs::rename(&path, &saved)?;
    std::fs::rename(&other, &path)?;
    assert!(reclaim(&path, Ok).is_err());
    assert!(path.exists());
    std::fs::rename(&path, &other)?;
    std::fs::rename(&saved, &path)?;
    assert!(reclaim(&path, Ok)?);
    assert!(other.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_link_is_not_a_disposable_index() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("indexer.redb");
    let alias = dir.path().join("alias.redb");
    seed(&path);
    std::os::unix::fs::symlink(&path, &alias)?;
    assert!(reclaim(&alias, Ok).is_err());
    std::fs::remove_file(&alias)?;
    std::fs::hard_link(&path, &alias)?;
    assert!(reclaim(&alias, Ok).is_err());
    assert!(path.exists());
    assert!(alias.exists());
    Ok(())
}
