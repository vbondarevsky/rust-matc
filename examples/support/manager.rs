//! Startup policy shared by the device manager examples.
use anyhow::{ensure, Context, Result};
use matc::devman::{DeviceManager, ManagerConfig};
use std::{fs, io::ErrorKind, path::Path};

/// Only the process that created the data directory may bootstrap it.
pub async fn initialize(dir: &str, config: ManagerConfig) -> Result<DeviceManager> {
    if let Some(parent) = Path::new(dir).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(dir).with_context(|| format!("creating new manager directory '{dir}'"))?;
    DeviceManager::create(dir, config).await
}

/// With no defaults, leave first-time setup to an explicit shell command.
pub async fn open(dir: &str, defaults: Option<ManagerConfig>) -> Result<DeviceManager> {
    // A trailing separator would make symlink_metadata follow a directory link.
    let path: std::path::PathBuf = Path::new(dir).components().collect();
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                meta.is_dir(),
                "expected a directory, not a file or symlink: {dir}"
            );
            DeviceManager::load(dir)
                .await
                .with_context(|| format!("loading device manager from '{dir}'"))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => match defaults {
            Some(config) => initialize(dir, config).await,
            None => Err(e).with_context(|| {
                format!("manager directory '{dir}' is missing; use --run init for first-time setup")
            }),
        },
        Err(e) => Err(e).with_context(|| format!("checking manager directory '{dir}'")),
    }
}
