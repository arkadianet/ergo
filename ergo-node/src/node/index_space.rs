//! Protect the live write reserve on the configured index volume.
use std::{io, path::Path};

pub(super) const RESERVE: u64 = 2_000_000_000;

// A first open may need to create multiple directories. Account for
// the volume of the deepest existing parent until the index exists.
fn available(mut path: &Path) -> io::Result<u64> {
    loop {
        match fs4::available_space(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => path = parent,
                Some(_) => return fs4::available_space("."),
                None => return Err(e),
            },
            result => return result,
        }
    }
}

/// A seal and a background merge can both be in flight. Count the
/// merge inputs separately and preserve a margin for the next batch.
pub(super) fn room(volume: &Path, temporary: u64) -> io::Result<()> {
    check_space(volume, available(volume)?, temporary)
}

fn check_space(volume: &Path, available: u64, temporary: u64) -> std::io::Result<()> {
    let required = RESERVE.saturating_add(32 << 20).saturating_add(temporary);
    if available < required {
        return Err(std::io::Error::new(std::io::ErrorKind::StorageFull, format!(
            "index volume {} has {available} available bytes, needs {required} including {temporary} temporary bytes, short by {} bytes. Free space to resume.",
            volume.display(), required - available
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_a_custom_index_path_without_creating_it() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let index = dir.path().join("missing").join("index.files");
        available(&index)?;
        assert_eq!(
            room(&index, u64::MAX).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        assert!(!dir.path().join("missing").try_exists()?);
        Ok(())
    }

    #[test]
    fn reserve_accounts_for_an_extra_output_on_the_index_volume() {
        let path = Path::new("/index-volume");
        let spare = RESERVE + (32 << 20);
        check_space(path, spare, 0).unwrap();
        for (free, extra, deficit) in [(spare - 1, 0, 1), (spare + 20, 100, 80)] {
            let err = check_space(path, free, extra).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
            assert!(err
                .to_string()
                .contains(&format!("short by {deficit} bytes")));
        }
        check_space(path, spare + 100, 100).unwrap();
    }
}
