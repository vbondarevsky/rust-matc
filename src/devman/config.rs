use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagerConfig {
    pub fabric_id: u64,
    pub controller_id: u64,
    pub local_address: String,
}

pub(crate) fn config_path(base: &str) -> String {
    format!("{}/config.json", base)
}

pub(crate) fn pem_path(base: &str) -> String {
    format!("{}/pem", base)
}

pub(crate) fn devices_path(base: &str) -> String {
    format!("{}/devices.json", base)
}

/// A caller may prepare an empty directory with its own permissions.
/// Never infer a fresh installation from a missing config alone.
pub(crate) fn prepare_empty_directory(base: &str) -> Result<()> {
    use std::{fs, io, path::Path};

    // Drop trailing separators so symlink_metadata checks the entry itself.
    let path: std::path::PathBuf = Path::new(base).components().collect();
    fs::create_dir_all(&path).with_context(|| format!("creating base directory {base}"))?;
    let entry = fs::symlink_metadata(&path).with_context(|| format!("checking {base}"))?;
    anyhow::ensure!(
        entry.is_dir(),
        "expected a directory, not a file or symlink: {base}"
    );
    let mut entries = fs::read_dir(&path).with_context(|| format!("reading {base}"))?;
    if entries.next().transpose()?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("cannot initialize non-empty device manager directory {base}"),
        )
        .into());
    }
    Ok(())
}

pub(crate) fn load_config(base: &str) -> Result<ManagerConfig> {
    let path = config_path(base);
    let data = std::fs::read_to_string(&path).context(format!("reading config from {}", path))?;
    serde_json::from_str(&data).context("parsing config.json")
}

pub(crate) fn save_config(base: &str, config: &ManagerConfig) -> Result<()> {
    let path = config_path(base);
    let data = serde_json::to_string_pretty(config)?;
    crate::util::fileutil::write_atomically(&path, data.as_bytes())
        .with_context(|| format!("writing config to {}", path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn failed_config_sync_does_not_allow_reinitializing_created_credentials() {
        use crate::devman::{DeviceManager, DurabilityUnconfirmed};
        use crate::util::fileutil::{SyncTarget, FAIL_SYNC};

        for (stage, fault, published) in [
            ("file", SyncTarget::File, false),
            #[cfg(unix)]
            ("directory", SyncTarget::Directory, true),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "matc-create-{stage}-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            fs::create_dir(&dir).unwrap();
            let base = dir.to_str().unwrap();
            let mut config = ManagerConfig {
                fabric_id: 1,
                controller_id: 2,
                local_address: String::new(),
            };
            FAIL_SYNC.set(Some(fault));
            let err = DeviceManager::create(base, config.clone())
                .await
                .err()
                .unwrap();
            assert!(err.is::<std::io::Error>());
            assert_eq!(err.is::<DurabilityUnconfirmed>(), published);
            assert!(FAIL_SYNC.take().is_none());
            assert!(dir.join("pem/metadata.json").is_file());
            let path = dir.join("config.json");
            assert_eq!(path.exists(), published);

            let original = serde_json::to_vec_pretty(&config).unwrap();
            config.fabric_id = 3;
            let err = DeviceManager::create(base, config).await.err().unwrap();
            assert_eq!(
                err.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::AlreadyExists
            );
            if published {
                assert_eq!(fs::read(path).unwrap(), original);
            } else {
                assert!(!path.exists());
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn config_replaces_the_file_without_truncating_the_previous_version() {
        let dir = std::env::temp_dir().join(format!("matc-config-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let base = dir.to_str().unwrap();
        let path = dir.join("config.json");
        let mut config = ManagerConfig {
            fabric_id: 1,
            controller_id: 2,
            local_address: "[::1]:0".into(),
        };
        save_config(base, &config).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let previous = fs::File::open(&path).unwrap();
        config.controller_id = 3;
        save_config(base, &config).unwrap();

        let old: ManagerConfig = serde_json::from_reader(previous).unwrap();
        assert_eq!(old.controller_id, 2);
        assert_eq!(load_config(base).unwrap().controller_id, 3);
        assert_eq!(
            fs::read(path).unwrap(),
            serde_json::to_vec_pretty(&config).unwrap()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
