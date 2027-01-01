//! Shared operations that publish files to disk. The tests record these, and build
//! from them what a power cut can leave (`power.rs`).

use std::fs::{self, File, OpenOptions};
use std::io::Result;
use std::path::Path;

/// Do `real`, or let the test that watches this path do it.
macro_rules! change {
    ($path:expr, $op:expr, $real:expr) => {{
        #[cfg(any(test, feature = "power-cuts"))]
        if let Some(watch) = super::power::watch($path) {
            return watch.change($op, || $real);
        }
        let _: &Path = $path;
        $real
    }};
}
#[cfg(any(test, feature = "power-cuts"))]
use super::power::Op;

/// An empty file that only this user can read, as `state.redb` is.
pub fn create(path: &Path) -> Result<File> {
    change!(path, Op::Create(path.into()), {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path)
    })
}

/// Reserve a new name. In particular, never truncate a previous immutable file.
pub fn create_new(path: &Path) -> Result<File> {
    change!(path, Op::Create(path.into()), {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path)
    })
}

fn check_end(at: u64, count: usize) -> Result<()> {
    at.checked_add(count as u64)
        .map(|_| ())
        .ok_or_else(|| std::io::ErrorKind::InvalidInput.into())
}

pub fn write_all_at(file: &File, path: &Path, bytes: &[u8], at: u64) -> Result<()> {
    check_end(at, bytes.len())?;
    #[cfg(any(test, feature = "power-cuts"))]
    if let Some(watch) = super::power::watch(path) {
        return watch.write(path, bytes, at, |bytes| write_all(file, bytes, at));
    }
    let _ = path;
    write_all(file, bytes, at)
}

fn write_all(file: &File, bytes: &[u8], at: u64) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_all_at(file, bytes, at)
    }
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < bytes.len() {
            let n =
                std::os::windows::fs::FileExt::seek_write(file, &bytes[done..], at + done as u64)?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            done += n;
        }
        Ok(())
    }
}

pub fn read_exact_at(file: &File, buffer: &mut [u8], at: u64) -> Result<()> {
    check_end(at, buffer.len())?;
    #[cfg(all(unix, any(test, feature = "power-cuts")))]
    super::power::unreadable::check(file, at, buffer.len())?;
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_exact_at(file, buffer, at)
    }
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < buffer.len() {
            let read = std::os::windows::fs::FileExt::seek_read(
                file,
                &mut buffer[done..],
                at + done as u64,
            )?;
            if read == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            done += read;
        }
        Ok(())
    }
}

pub fn set_len(file: &File, path: &Path, len: u64) -> Result<()> {
    change!(path, Op::SetLen(path.into(), len), file.set_len(len))
}

/// Contents and length of a file.
pub fn sync(file: &File, path: &Path) -> Result<()> {
    change!(path, Op::Sync(path.into()), file.sync_all())
}

/// Flush the file contents and length. On Windows request a full file
/// flush, including metadata. This does not flush the parent directory.
pub fn sync_data(file: &File, path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        sync(file, path)
    }
    #[cfg(not(windows))]
    change!(path, Op::Sync(path.into()), file.sync_data())
}

/// Persist directory entries on Unix. An empty path is the current directory.
///
/// On Windows this is a publication checkpoint for the fault model only.
/// A successful file flush does not establish the durability of a new name
/// relative to a later database commit. See the Windows recovery limitation
/// in `docs/storage-format.md`.
pub fn sync_dir(path: &Path) -> Result<()> {
    change!(path, Op::SyncDir(path.into()), {
        #[cfg(unix)]
        {
            let empty = path.as_os_str().is_empty();
            File::open(if empty { Path::new(".") } else { path })?.sync_all()
        }
        #[cfg(not(unix))]
        Ok(())
    })
}

pub fn rename(from: &Path, to: &Path) -> Result<()> {
    change!(to, Op::Rename(from.into(), to.into()), fs::rename(from, to))
}

pub fn remove_file(path: &Path) -> Result<()> {
    change!(path, Op::Remove(path.into()), fs::remove_file(path))
}

/// Create a directory that only this user can use, unless it is there.
pub fn create_dir(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    change!(path, Op::CreateDir(path.into()), {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(path)
    })
}

/// Remove an empty directory.
pub fn remove_dir(path: &Path) -> Result<()> {
    change!(path, Op::Remove(path.into()), fs::remove_dir(path))
}
