use super::*;
use crate::storage::{KeystoreFile, LockState};

const PASSWORD: &str = "pw";
const PHRASES: [&str; 2] = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
];

/// The key file of wallet `phrase` as text, sealing `data_key` if given.
fn key_file(phrase: usize, password: &str, data_key: Option<[u8; 32]>) -> String {
    let dir = tempfile::tempdir().unwrap();
    let mut storage = SecretStorage::open(dir.path().join("wallet"));
    if let Some(key) = data_key {
        storage.set_new_wallet_data_key(key);
    }
    storage
        .restore(PHRASES[phrase], "", password, false)
        .unwrap();
    let path = SecretStorage::find_secret_file(&dir.path().join("wallet")).unwrap();
    std::fs::read_to_string(path).unwrap()
}

/// The first key a wallet tracks.
fn tracked(phrase: usize) -> Vec<TrackedKey> {
    let seed = crate::mnemonic::Mnemonic::import(PHRASES[phrase])
        .unwrap()
        .to_seed("");
    let master = SecretStorage::master_of(&seed, false).unwrap();
    let path = crate::DerivationPath::eip3_first_address();
    vec![(
        master.derive_pubkey_at_path(&path).unwrap(),
        path.components().to_vec(),
    )]
}

fn directory(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    dir
}

fn contents(dir: &tempfile::TempDir) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
        .collect();
    files.sort();
    files
}

fn name(path: &Path) -> String {
    path.file_name().unwrap().to_str().unwrap().to_owned()
}

/// Choose for a wallet with these keys; gives the used and unused names.
fn choose_for(
    dir: &tempfile::TempDir,
    database_key: Option<[u8; 32]>,
    tracked: &[TrackedKey],
) -> Result<(String, Vec<(String, String)>), WalletError> {
    let mut storage = SecretStorage::open(dir.path().to_path_buf());
    if let Some(key) = database_key {
        storage.set_database_key(key);
    }
    assert!(storage.key_file_undecided());
    let choice = storage.choose_for(PASSWORD, tracked)?.unwrap();
    assert!(!storage.key_file_undecided());
    storage.unlock(PASSWORD).unwrap();
    if !tracked.is_empty() {
        storage.bind_tracked_keys(tracked).unwrap();
    }
    Ok((
        name(choice.file.path()),
        choice
            .others
            .iter()
            .map(|(path, why)| (name(path), why.clone()))
            .collect(),
    ))
}

// ----- happy path -----

#[test]
fn the_listing_order_does_not_matter() {
    let dir = Path::new("wallet");
    let files = [
        "b.json",
        "a.json",
        "note.txt",
        ".ergo-wallet-pending-x.json",
    ];
    let select = |names: &[&str]| {
        select_key_files(dir, names.iter().map(|name| dir.join(name)))
            .unwrap()
            .iter()
            .map(|path| name(path))
            .collect::<Vec<_>>()
    };
    let mut reversed = files;
    reversed.reverse();
    assert_eq!(select(&files), ["a.json", "b.json"]);
    assert_eq!(select(&reversed), ["a.json", "b.json"]);
    // A single file counts whatever it is called.
    assert_eq!(select(&["note.txt"]), ["note.txt"]);
}

#[test]
fn the_file_of_the_wallet_is_used_whichever_name_it_has() {
    let (own, other) = (key_file(0, PASSWORD, None), key_file(1, PASSWORD, None));
    for (own_name, other_name) in [("a.json", "b.json"), ("b.json", "a.json")] {
        let dir = directory(&[(own_name, &own), (other_name, &other)]);
        let before = contents(&dir);
        let (used, others) = choose_for(&dir, None, &tracked(0)).unwrap();
        assert_eq!(used, own_name);
        assert_eq!(
            others,
            [(
                other_name.to_owned(),
                "belongs to another wallet".to_owned()
            )]
        );
        assert_eq!(contents(&dir), before, "no file is changed");
    }
}

#[test]
fn the_file_that_holds_the_database_key_wins_over_a_copy_without_it() {
    let key = [7; 32];
    let own = key_file(0, PASSWORD, Some(key));
    for copy in [
        key_file(0, PASSWORD, None),
        key_file(0, PASSWORD, Some([8; 32])),
    ] {
        for (own_name, copy_name) in [("a.json", "b.json"), ("b.json", "a.json")] {
            let dir = directory(&[(own_name, &own), (copy_name, &copy)]);
            let (used, others) = choose_for(&dir, Some(key), &tracked(0)).unwrap();
            assert_eq!(used, own_name);
            assert_eq!(others, [(copy_name.to_owned(), "not needed".to_owned())]);
        }
    }
}

/// Two equal copies: the first by name, every time.
#[test]
fn a_copy_with_the_same_key_changes_nothing() {
    let key = [7; 32];
    let own = key_file(0, PASSWORD, Some(key));
    let dir = directory(&[("b.json", &own), ("a.json", &own)]);
    let (used, others) = choose_for(&dir, Some(key), &tracked(0)).unwrap();
    assert_eq!(used, "a.json");
    assert_eq!(others, [("b.json".to_owned(), "not needed".to_owned())]);
}

#[test]
fn files_that_cannot_be_read_or_opened_are_passed_over() {
    let own = key_file(0, PASSWORD, None);
    let locked = key_file(0, "another password", None);
    let dir = directory(&[("a.json", "{"), ("b.json", &locked), ("c.json", &own)]);
    // The flag is known before a password is.
    assert!(!SecretStorage::open(dir.path().to_path_buf())
        .load_metadata()
        .unwrap());
    let (used, others) = choose_for(&dir, None, &tracked(0)).unwrap();
    assert_eq!(used, "c.json");
    assert!(others[0].1.starts_with("cannot be read"), "{others:?}");
    assert_eq!(others[1].1, "the password does not open it");
}

/// A new wallet has no rows to compare, and a tool may have no database.
#[test]
fn without_a_database_the_first_file_the_password_opens_is_used() {
    let locked = key_file(1, "another password", None);
    let (first, second) = (key_file(0, PASSWORD, None), key_file(1, PASSWORD, None));
    let dir = directory(&[("a.json", &locked), ("c.json", &second), ("b.json", &first)]);
    assert_eq!(choose_for(&dir, None, &[]).unwrap().0, "b.json");

    let mut storage = SecretStorage::open(dir.path().to_path_buf());
    storage.unlock(PASSWORD).unwrap();
    assert_eq!(storage.lock_state(), LockState::Unlocked);
    storage.bind_tracked_keys(&tracked(0)).unwrap();
}

// ----- error paths -----

#[test]
fn a_directory_where_no_file_fits_is_refused() {
    let other = key_file(1, PASSWORD, None);
    let locked = key_file(0, "another password", None);
    // The file with another password can be the right one.
    let dir = directory(&[("a.json", &other), ("b.json", &locked)]);
    assert!(matches!(
        choose_for(&dir, None, &tracked(0)),
        Err(WalletError::Decryption)
    ));

    let dir = directory(&[("a.json", &other), ("b.json", "{")]);
    let before = contents(&dir);
    let Err(WalletError::SecretFile(message)) = choose_for(&dir, None, &tracked(0)) else {
        panic!("no file belongs to the wallet")
    };
    assert!(
        message.contains("a.json: belongs to another wallet"),
        "{message}"
    );
    assert!(message.contains("b.json: cannot be read"), "{message}");
    assert_eq!(contents(&dir), before);
}

#[test]
fn a_single_file_is_opened_as_before() {
    let other = key_file(1, PASSWORD, None);
    let dir = directory(&[("a.json", &other)]);
    let mut storage = SecretStorage::open(dir.path().to_path_buf());
    assert!(!storage.key_file_undecided());
    assert!(storage.choose_for(PASSWORD, &tracked(0)).unwrap().is_none());
    storage.unlock(PASSWORD).unwrap();
    assert!(matches!(
        storage.bind_tracked_keys(&tracked(0)),
        Err(WalletError::TrackedKeyMismatch(_))
    ));
    assert!(matches!(
        KeystoreFile::parse(&std::fs::read(dir.path().join("a.json")).unwrap()),
        Ok(KeystoreFile::V2(_))
    ));
}
