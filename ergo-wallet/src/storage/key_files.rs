//! Choosing the key file of a wallet directory that holds several.
//!
//! Only one of them belongs to the wallet database beside the directory. Which
//! one shows after a password has opened it, so the caller judges each opened
//! file ([`Fit`]). No file is changed, moved or deleted here.

use std::path::{Path, PathBuf};

use super::{SecretStorage, UnlockedMaster};
use crate::error::WalletError;

/// A key a wallet derived: its public key and path.
pub type TrackedKey = ([u8; 33], Vec<u32>);

/// How well an opened key file fits the wallet database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// It is the database's own key file. No other file is looked at.
    Sure,
    /// Its keys are the wallet's, or nothing speaks against it. The first such
    /// file, by name, is used when none is [`Fit::Sure`].
    Possible,
    /// It belongs to another wallet.
    No,
}

/// A key file the password opened.
pub struct OpenedKeyFile {
    path: PathBuf,
    data_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    master: UnlockedMaster,
}

impl OpenedKeyFile {
    /// Where the file is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The wallet database key sealed in it.
    pub fn data_key(&self) -> Option<&[u8; 32]> {
        self.data_key.as_deref()
    }

    /// Whether its seed derives every `(public key, path)` of a wallet, in
    /// either way [`SecretStorage::bind_tracked_keys`] accepts.
    pub fn derives(&self, tracked: &[TrackedKey]) -> Result<bool, WalletError> {
        if self.master.first_mismatch(tracked)?.is_none() {
            return Ok(true);
        }
        match self.master.legacy_rust_trimmed() {
            Some(trimmed) => Ok(trimmed.first_mismatch(tracked)?.is_none()),
            None => Ok(false),
        }
    }
}

/// The key file to use and, for the log, what is known about the others.
pub struct KeyFileChoice {
    /// The chosen file.
    pub file: OpenedKeyFile,
    /// The other key files of the directory, each with why it is not used.
    pub others: Vec<(PathBuf, String)>,
}

impl SecretStorage {
    /// The files of `secret_dir` that can hold the wallet's secret, in order of
    /// name. A single file counts whatever it is called, as in Scala
    /// (`JsonSecretStorage.scala:133-144`); of several, those named `.json`.
    /// Never empty: a directory without one is
    /// [`WalletError::WalletUninitialized`].
    pub fn key_files(secret_dir: &Path) -> Result<Vec<PathBuf>, WalletError> {
        if !secret_dir
            .try_exists()
            .map_err(|e| WalletError::SecretFile(format!("inspect {secret_dir:?}: {e}")))?
        {
            return Err(WalletError::WalletUninitialized);
        }
        let entries = std::fs::read_dir(secret_dir)
            .map_err(|e| WalletError::SecretFile(format!("read_dir {secret_dir:?}: {e}")))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| WalletError::SecretFile(format!("read_dir entry {secret_dir:?}: {e}")))?;
        select_key_files(secret_dir, entries.into_iter().filter(|p| p.is_file()))
    }

    /// Open the key file that belongs to the wallet database. With a single
    /// file that is the one, and `fit` is not asked. Of several, the files the
    /// password opens are judged by `fit` in order of name.
    ///
    /// When none fits: [`WalletError::Decryption`] if the password did not open
    /// one of them, so that another password may help, and otherwise a
    /// [`WalletError::SecretFile`] that names them all.
    pub fn choose_key_file(
        secret_dir: &Path,
        password: &str,
        fit: impl FnMut(&OpenedKeyFile) -> Result<Fit, WalletError>,
    ) -> Result<KeyFileChoice, WalletError> {
        choose(
            secret_dir,
            Self::key_files(secret_dir)?,
            |path| open(path, password),
            fit,
        )
    }

    /// Whether the directory holds several key files and none is chosen yet.
    pub fn key_file_undecided(&self) -> bool {
        self.cached_secret_path.is_none()
            && Self::key_files(&self.secret_dir).is_ok_and(|files| files.len() > 1)
    }

    /// Use the key file at `path` from now on.
    pub fn use_key_file(&mut self, path: PathBuf) -> Result<(), WalletError> {
        self.cached_secret_file = Some(Self::read_secret_file(&path)?);
        self.cached_secret_path = Some(path);
        Ok(())
    }
}

fn select_key_files(
    secret_dir: &Path,
    files: impl Iterator<Item = PathBuf>,
) -> Result<Vec<PathBuf>, WalletError> {
    let mut files: Vec<PathBuf> = files
        .filter(|p| {
            !p.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".ergo-wallet-pending-"))
        })
        .collect();
    match files.len() {
        0 => return Err(WalletError::WalletUninitialized),
        1 => return Ok(files),
        _ => {}
    }
    files.retain(|p| p.extension().and_then(|s| s.to_str()) == Some("json"));
    if files.is_empty() {
        return Err(WalletError::SecretFile(format!(
            "multiple files in {secret_dir:?} but none have .json extension"
        )));
    }
    // The order a file system lists them in is not fixed.
    files.sort_unstable();
    Ok(files)
}

fn open(path: &Path, password: &str) -> Result<OpenedKeyFile, WalletError> {
    let file = SecretStorage::read_secret_file(path)?;
    let opened = file.open_secret(password)?;
    Ok(OpenedKeyFile {
        path: path.to_path_buf(),
        master: SecretStorage::master_of(&opened.seed, file.use_pre_1627())?,
        data_key: opened.data_key,
    })
}

fn choose(
    secret_dir: &Path,
    files: Vec<PathBuf>,
    open: impl Fn(&Path) -> Result<OpenedKeyFile, WalletError>,
    mut fit: impl FnMut(&OpenedKeyFile) -> Result<Fit, WalletError>,
) -> Result<KeyFileChoice, WalletError> {
    if let [path] = files.as_slice() {
        return Ok(KeyFileChoice {
            file: open(path)?,
            others: Vec::new(),
        });
    }
    let mut chosen: Option<(OpenedKeyFile, Fit)> = None;
    let mut others: Vec<(PathBuf, String)> = Vec::new();
    let mut other_password = false;
    for path in files {
        if matches!(chosen, Some((_, Fit::Sure))) {
            others.push((path, "not needed".to_owned()));
            continue;
        }
        let file = match open(&path) {
            Ok(file) => file,
            Err(WalletError::Decryption) => {
                other_password = true;
                others.push((path, "the password does not open it".to_owned()));
                continue;
            }
            Err(error) => {
                others.push((path, format!("cannot be read: {error}")));
                continue;
            }
        };
        match fit(&file)? {
            Fit::No => others.push((path, "belongs to another wallet".to_owned())),
            Fit::Possible if chosen.is_some() => others.push((path, "not needed".to_owned())),
            found => {
                if let Some((other, _)) = chosen.replace((file, found)) {
                    others.push((other.path, "not needed".to_owned()));
                }
            }
        }
    }
    others.sort_unstable();
    match chosen {
        Some((file, _)) => Ok(KeyFileChoice { file, others }),
        None if other_password => Err(WalletError::Decryption),
        None => Err(WalletError::SecretFile(format!(
            "no key file in {secret_dir:?} fits the wallet database ({})",
            others
                .iter()
                .map(|(path, why)| format!(
                    "{}: {why}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ))
                .collect::<Vec<_>>()
                .join("; ")
        ))),
    }
}

#[cfg(test)]
#[path = "key_files_tests.rs"]
mod tests;
