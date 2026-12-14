//! File helpers shared by the persistence layers.

use anyhow::{Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// The file was replaced, but syncing its parent directory failed on Unix.
/// The new contents are visible; their durability across a crash is unknown.
/// Check `error.is::<matc::devman::DurabilityUnconfirmed>()` to distinguish
/// this outcome from a failure before the rename.
#[derive(Debug)]
pub struct DurabilityUnconfirmed;

impl std::fmt::Display for DurabilityUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("file replaced but parent directory sync failed")
    }
}

impl std::error::Error for DurabilityUnconfirmed {}

fn create_temp(path: &str) -> io::Result<(String, File)> {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);

    // Independent writers and leftovers from an earlier process must never
    // share a file. Only a successful exclusive open gives us cleanup rights.
    for _ in 0..100 {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let tmp = format!("{path}.tmp{}-{id}", std::process::id());
        match options.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary file",
    ))
}

fn write_and_sync(
    mut file: File,
    data: &[u8],
    permissions: Option<fs::Permissions>,
) -> io::Result<()> {
    if let Some(permissions) = permissions {
        file.set_permissions(permissions)?;
    }
    file.write_all(data)?;
    sync_all(&file)
}

/// Replace one state file, not a transaction across the entire fabric.
/// On Unix every replacement is private, even if a legacy file was not.
pub(crate) fn write_atomically(path: &str, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    let parent = {
        let dir = std::path::Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        File::open(dir).context("opening parent directory")?
    };
    #[cfg(unix)]
    let permissions = Some(fs::Permissions::from_mode(0o600));
    #[cfg(not(unix))]
    let permissions = match fs::metadata(path) {
        Ok(meta) => Some(meta.permissions()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };

    let (tmp, file) = create_temp(path).context("creating temporary state file")?;
    // Close the synced file before rename. Never run cleanup after a successful rename.
    let result = write_and_sync(file, data, permissions).and_then(|()| fs::rename(&tmp, path));
    if let Err(error) = result {
        if let Err(cleanup) = fs::remove_file(&tmp) {
            if cleanup.kind() != io::ErrorKind::NotFound {
                return Err(error)
                    .context(format!("also failed to remove temporary file: {cleanup}"));
            }
        }
        return Err(error.into());
    }

    #[cfg(unix)]
    sync_all(&parent).context(DurabilityUnconfirmed)?;
    Ok(())
}

fn sync_all(file: &File) -> io::Result<()> {
    #[cfg(test)]
    if let Some(target) = FAIL_SYNC.get() {
        let current = if file.metadata()?.is_dir() {
            SyncTarget::Directory
        } else {
            SyncTarget::File
        };
        if target == current {
            FAIL_SYNC.set(None);
            return Err(io::Error::other("injected sync failure"));
        }
    }
    file.sync_all()
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum SyncTarget {
    File,
    Directory,
}

#[cfg(test)]
thread_local! {
    // Fail one actual sync on this test thread, never a parallel writer's.
    pub(crate) static FAIL_SYNC: std::cell::Cell<Option<SyncTarget>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_existing_file() {
        let dir = std::env::temp_dir().join(format!("matc-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let path = path.to_str().unwrap();

        write_atomically(path, b"first").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"first");
        write_atomically(path, b"second").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"second");

        // no temporary file is left behind
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files left: {:?}",
            leftovers
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn keeps_private_permissions_of_existing_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("matc-atomic-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let path = path.to_str().unwrap();

        write_atomically(path, b"first").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_atomically(path, b"second").unwrap();
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_device_state_replacements_leave_one_complete_version() {
        let dir = std::env::temp_dir().join(format!("matc-writers-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("device_state.json");
        let path = path.to_str().unwrap();
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for byte in 1..=4 {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    write_atomically(path, &[byte; 8192]).unwrap();
                });
            }
        });
        let data = fs::read(path).unwrap();
        assert!((1..=4).any(|byte| data == [byte; 8192]));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_rename_cleans_up_only_the_new_file() {
        let dir = std::env::temp_dir().join(format!("matc-rename-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("device_state.json");
        fs::create_dir(&path).unwrap();
        let sentinel = path.join("keep");
        fs::write(&sentinel, b"old").unwrap();

        let err = write_atomically(path.to_str().unwrap(), b"new").unwrap_err();
        assert!(!err.is::<DurabilityUnconfirmed>());
        assert_eq!(fs::read(sentinel).unwrap(), b"old");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn does_not_overwrite_or_clean_up_an_existing_temp_file() {
        let dir = std::env::temp_dir().join(format!("matc-atomic-fail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let path = path.to_str().unwrap();
        write_atomically(path, b"original").unwrap();

        let tmp_path = format!("{}.tmp{}", path, std::process::id());
        std::fs::write(&tmp_path, b"unrelated").unwrap();
        write_atomically(path, b"replacement").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"replacement");
        assert_eq!(std::fs::read(tmp_path).unwrap(), b"unrelated");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
