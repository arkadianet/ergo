//! Persistent read faults in the calling thread. Match the original inode
//! across reopens, without also faulting its replacement after a rename.
use std::{
    cell::RefCell,
    fs::File,
    io::{Error, Result},
    os::unix::fs::MetadataExt,
};

struct Damage {
    dev: u64,
    ino: u64,
    bytes: Vec<u64>,
}

thread_local! {
    static DAMAGE: RefCell<Option<Damage>>=const { RefCell::new(None) };
}

pub fn during<T>(file: &File, bytes: &[u64], f: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            DAMAGE.set(None);
        }
    }
    let meta = file.metadata()?;
    DAMAGE.with_borrow_mut(|slot| {
        assert!(slot.is_none());
        *slot = Some(Damage {
            dev: meta.dev(),
            ino: meta.ino(),
            bytes: bytes.to_vec(),
        });
    });
    let _reset = Reset;
    f()
}

pub(crate) fn check(file: &File, at: u64, len: usize) -> Result<()> {
    DAMAGE.with_borrow(|slot| {
        if let Some(bad) = slot {
            if bad.bytes.iter().any(|p| (at..at + len as u64).contains(p)) {
                let meta = file.metadata()?;
                if (meta.dev(), meta.ino()) == (bad.dev, bad.ino) {
                    // EIO on Unix.
                    return Err(Error::from_raw_os_error(5));
                }
            }
        }
        Ok(())
    })
}
